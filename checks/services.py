"""Check runtime state of configured systemd units."""

import re

from lib.models import Finding

DEFAULT_FORBIDDEN = ["telnet.socket", "rsh.socket", "rlogin.socket"]


def _unit(host, name, policy):
    title = f"{name} ({policy})"
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_@.:-]*", name):
        return Finding("UNKNOWN", title, "Invalid unit name.")
    result = host.run(["systemctl", "show", "--no-pager", "--property=LoadState",
                       "--property=ActiveState", "--", name])
    if result.code != 0 or result.truncated:
        return Finding("UNKNOWN", title, "Unable to query systemd on this target.")
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    loaded, active = fields.get("LoadState"), fields.get("ActiveState")
    detail = f"LoadState={loaded}, ActiveState={active}"
    if not loaded or active not in ("active", "reloading", "inactive", "failed"):
        return Finding("UNKNOWN", title, f"Incomplete or transitional unit state. {detail}")
    if policy == "observed":
        return Finding("INFO", title, detail)
    required = policy == "required"
    running = active in ("active", "reloading")
    if running == required:
        return Finding("PASS", title, detail)
    advice = ("Check the installation and service logs." if required else
              "Review dependencies and disable unnecessary services and socket activation.")
    return Finding("FAIL", title, detail, advice)


def run(host, config):
    policy = config.get("checks", {}).get("services", {})
    required = policy.get("required", [])
    forbidden = policy.get("forbidden", DEFAULT_FORBIDDEN)
    findings = [_unit(host, name, "required") for name in required]
    findings.extend(_unit(host, name, "forbidden") for name in forbidden)
    enforced = set(required) | set(forbidden)
    findings.extend(_unit(host, name, "observed") for name in policy.get("observed", [])
                    if name not in enforced)
    return findings or [Finding("INFO", "Service state", "No systemd units configured.")]
