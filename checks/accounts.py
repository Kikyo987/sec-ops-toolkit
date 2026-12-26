"""Review local accounts, administrative groups and common sudoers grants."""

import re
from collections import defaultdict
from pathlib import PurePosixPath

from lib.models import Finding


def _names(values):
    return ", ".join(sorted(values)) or "none"


def _account_info(host):
    findings = []
    try:
        data = host.read_text("/etc/passwd")
    except OSError:
        return [Finding("UNKNOWN", "Local accounts", "Cannot read /etc/passwd.")], {}

    uids = defaultdict(list)
    primary = defaultdict(set)
    interactive, empty = set(), set()
    invalid = 0
    for line in data.splitlines():
        if not line or line.startswith(("#", "+", "-")):
            continue
        fields = line.split(":")
        if len(fields) != 7 or not all(re.fullmatch(r"[0-9]{1,10}", x) for x in fields[2:4]):
            invalid += 1
            continue
        user, password, uid, gid, _, _, shell = fields
        uids[int(uid)].append(user)
        primary[int(gid)].add(user)
        if not password:
            empty.add(user)
        if PurePosixPath(shell).name not in {"false", "nologin", "sync", "halt", "shutdown", "true"}:
            interactive.add(user)

    if invalid or not uids:
        findings.append(Finding("UNKNOWN", "Local accounts", f"Found {invalid} invalid rows. Check /etc/passwd."))
    if not uids:
        return findings, primary

    root_ok = uids.get(0) == ["root"]
    findings.append(Finding(
        "PASS" if root_ok else "FAIL", "UID 0 accounts", _names(uids.get(0, [])),
        "" if root_ok else "Verify that only the intended root account has UID 0.",
    ))
    for uid, users in sorted(uids.items()):
        if uid and len(users) > 1:
            findings.append(Finding("WARN", f"Shared UID {uid}", _names(users),
                                    "Review file ownership before assigning distinct UIDs."))
    findings.append(Finding(
        "INFO", "Accounts with potentially interactive shells", _names(interactive),
        "Verify the need for each shell. Account locks and remote access rules apply separately.",
    ))

    # Request password status flags only. Never collect /etc/shadow or hash values.
    users = {user for group in uids.values() for user in group}
    known = set()
    try:
        result = host.run(["passwd", "-S", "-a"])
    except OSError:
        result = None
    if result and result.code == 0:
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) >= 2 and fields[0] in users and fields[1] in ("P", "PS", "L", "LK", "NP"):
                known.add(fields[0])
                if fields[1] == "NP":
                    empty.add(fields[0])
    if empty:
        findings.append(Finding("FAIL", "Accounts with empty password fields", _names(empty),
                                "Review and lock or secure any account with an empty password."))
    if users != known or (result and result.truncated):
        findings.append(Finding("UNKNOWN", "Local password status",
                                f"passwd -S -a did not confirm status for all {len(users)} accounts.",
                                "Check command support and permissions."))
    elif not empty:
        findings.append(Finding("PASS", "Local password status", "No empty password fields detected."))
    return findings, primary


def _groups(host, primary, requested):
    try:
        data = host.read_text("/etc/group")
    except OSError:
        return [Finding("UNKNOWN", "Administrative groups", "Cannot read /etc/group.")]
    groups = defaultdict(set)
    for line in data.splitlines():
        fields = line.split(":")
        if len(fields) == 4 and fields[0] in requested and re.fullmatch(r"[0-9]{1,10}", fields[2]):
            members = groups[fields[0]]
            members.update(filter(None, fields[3].split(",")))
            members.update(primary.get(int(fields[2]), ()))
    return [Finding(
        "INFO", f"Local group {name}",
        _names(groups[name]) if name in groups else "No matching entry in /etc/group.",
        "Confirm each member needs these privileges. Group membership alone does not imply sudo access.",
    ) for name in requested]


_INCLUDE = re.compile(r"^[@#]include(dir)?\s+(.+)$")
_RULE = re.compile(r"^([\w.%+@-]+(?:\s*,\s*[\w.%+@-]+)*)\s+[^=\s]+\s*=\s*(.+)$")
_ALL = re.compile(r"^(?:\([^)]*\)\s*)?(?:(?:NO)?PASSWD:\s*)?ALL\s*$")


def _dropins(host):
    # Sudo ignores editor backups and names containing a dot in an includedir.
    result = host.run(["find", "/etc/sudoers.d", "-maxdepth", "1", "-type", "f", "-print0"])
    if result.code or result.truncated:
        raise OSError("cannot enumerate sudoers.d")
    paths = []
    for path in result.stdout.split("\x00"):
        if not path or "." in PurePosixPath(path).name or path.endswith("~"):
            continue
        if not re.fullmatch(r"/etc/sudoers\.d/[\w%@+-]+", path) or len(paths) >= 64:
            raise OSError("unsupported path or too many sudoers files")
        paths.append(path)
    return sorted(paths)


def _sudoers(host):
    findings = [Finding(
        "INFO", "Sudoers review scope",
        "Static review of common local grants. Aliases, negations, rule order, host matching and "
        "external policies require separate verification.",
    )]
    pending = ["/etc/sudoers"]
    seen = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        seen.add(path)
        try:
            data = host.read_text(path)
        except OSError:
            findings.append(Finding("UNKNOWN", "Sudoers access", "Cannot read " + path + "."))
            continue
        for number, line in enumerate(re.sub(r"\\\n", " ", data).splitlines(), start=1):
            line = line.strip()
            include = _INCLUDE.match(line)
            if include:
                directory = include[2].partition("#")[0].strip().strip('"').rstrip("/")
                if include[1] and directory == "/etc/sudoers.d":
                    try:
                        pending.extend(_dropins(host))
                    except OSError:
                        findings.append(Finding("UNKNOWN", "Sudoers includes",
                                                "Could not fully enumerate /etc/sudoers.d."))
                else:
                    findings.append(Finding("UNKNOWN", "Sudoers includes",
                                            f"Custom include in {path} requires manual review."))
                continue

            # Report principals and tag types only, never the command arguments.
            match = _RULE.match(line.partition("#")[0].strip())
            if not match:
                continue
            principal, rule = match.groups()
            tags = []
            if re.search(r"\bNOPASSWD\s*:", rule):
                tags.append("NOPASSWD")
            if "ALL" in re.split(r"\s*,\s*", principal):
                tags.append("all users")
            if _ALL.fullmatch(rule):
                scope = "ALL commands"
            else:
                scope = "command specification"
            findings.append(Finding(
                "WARN" if tags else "INFO", f"Sudoers grant for {principal}",
                f"{path} (logical line {number}) — " + ", ".join([scope] + tags) + ".",
                "Review whether this broad or passwordless rule is needed." if tags else "",
            ))
    return findings


def run(host, config):
    settings = config.get("checks", {}).get("accounts", {})
    findings, primary = _account_info(host)
    findings.extend(_groups(host, primary, settings.get("admin_groups", ["sudo", "wheel"])))
    findings.extend(_sudoers(host))
    return findings
