"""Report firewall manager state or evidence of INPUT filtering on the target."""

import json

from lib.models import Finding


def _nft_state(output):
    """Return True, False, or None if a ruleset could not be evaluated."""
    try:
        items = json.loads(output)["nftables"]
        if not isinstance(items, list):
            return None
        chains = set()
        rules = set()
        for item in items:
            if "chain" in item:
                chain = item["chain"]
                if chain.get("hook") == "input" and chain.get("type") == "filter":
                    if chain.get("policy") == "drop":
                        return True
                    chains.add((chain["family"], chain["table"], chain["name"]))
            elif "rule" in item:
                rule = item["rule"]
                rules.add((rule["family"], rule["table"], rule["chain"]))
        return bool(chains & rules)
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def _iptables_state(output):
    lines = output.splitlines()
    if "-P INPUT DROP" in lines or any(line.startswith("-A INPUT ") for line in lines):
        return True
    return False if "-P INPUT ACCEPT" in lines else None


def run(host, config):
    # An active manager is evidence about its status, not about rule coverage.
    ufw = host.run(["ufw", "status"])
    state = ufw.stdout.strip().splitlines()[:1]
    if ufw.code == 0 and state == ["Status: active"]:
        return [Finding("PASS", "UFW state", "Active. Rule coverage was not evaluated.")]

    firewalld = host.run(["firewall-cmd", "--state"])
    if firewalld.code == 0 and firewalld.stdout.strip() == "running":
        return [Finding("PASS", "firewalld state", "Running. Rule coverage was not evaluated.")]

    checked = []
    if ufw.code == 0 and state == ["Status: inactive"]:
        checked.append("UFW inactive")
    if firewalld.stdout.strip() == "not running" or firewalld.stderr.strip() == "not running":
        checked.append("firewalld inactive")

    # Inactive managers can coexist with rules installed directly by other tools.
    backends = [
        (["nft", "-j", "list", "ruleset"], _nft_state),
        (["iptables", "-S", "INPUT"], _iptables_state),
        (["ip6tables", "-S", "INPUT"], _iptables_state),
    ]
    for argv, evaluate in backends:
        result = host.run(argv)
        if result.code != 0 or result.truncated:
            continue
        present = evaluate(result.stdout)
        if present:
            return [Finding(
                "INFO", "Firewall input rules",
                f"{argv[0]} has input rules or a default drop policy. Rule effectiveness was not evaluated.",
            )]
        if present is False:
            checked.append(f"{argv[0]} has no input rules or default drop policy")

    if checked:
        return [Finding(
            "WARN", "No active firewall observed", ". ".join(checked) + ".",
            "Check other backends and verify host firewall policy for IPv4 and IPv6.",
        )]
    return [Finding(
        "UNKNOWN", "Firewall state", "No supported manager or ruleset was readable.",
        "Check firewall tools and read permissions on the target.",
    )]
