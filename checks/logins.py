"""Summarize failed authentication records without copying log lines to reports."""

import ipaddress
import re
from collections import Counter

from lib.models import Finding


_SSH = re.compile(
    r"\bFailed [\w./-]+ for (?:invalid user )?(?P<user>.{0,256}?) from (?P<ip>\S+)",
    re.IGNORECASE,
)
_PAM = re.compile(r"\bpam_\w+\([^)]*\):\s+authentication failure\b", re.IGNORECASE)


def _count(counter, user, address):
    counter["records"] += 1
    # Log fields can be attacker-controlled. Report only short account names and IPs.
    if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}\$?", user):
        counter["users"][user] += 1
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return
    counter["sources"][str(ip)] += 1


def _top(counter, limit):
    return ", ".join(f"{key} ({count})" for key, count in counter.most_common(limit)) or "none"


def run(host, config):
    settings = config.get("checks", {}).get("logins", {})
    paths = settings.get("paths", ["/var/log/secure", "/var/log/auth.log"])
    limit = settings.get("max_lines", 10000)
    top_n = settings.get("top_n", 5)
    warn_at = settings.get("warn_at", 10)
    for path in paths:
        try:
            result = host.run(["tail", "-n", str(limit), "--", path])
        except OSError:
            continue
        if result.truncated and not result.stdout:
            return [Finding(
                "UNKNOWN", "Authentication log sample too large",
                f"The sample from {path} exceeded the command output limit.",
                "Reduce max_lines and run the check again.",
            )]
        if result.code == 0 and result.stdout.strip():
            break
    else:
        return [Finding(
            "UNKNOWN", "Authentication logs unavailable",
            "No readable, nonempty log was found at " + ", ".join(paths) + ".",
            "Check file permissions and logging settings. Journald-only hosts need a file export.",
        )]

    lines = result.stdout.splitlines()
    stats = {kind: {"records": 0, "users": Counter(), "sources": Counter()}
             for kind in ("SSH", "PAM")}
    for line in lines:
        match = _SSH.search(line)
        if match:
            _count(stats["SSH"], match["user"], match["ip"])
        elif _PAM.search(line):
            values = dict(re.findall(r"(?:^|\s)(user|rhost)=(\S*)", line))
            _count(stats["PAM"], values.get("user", ""), values.get("rhost", ""))

    findings = [Finding(
        "UNKNOWN" if result.truncated else "INFO", "Authentication log sample",
        f"Read {len(lines)} lines from {path} with a limit of {limit} lines. "
        "SSH and PAM records can describe the same attempt. Counts are separate."
        + (" Partial output due to truncation." if result.truncated else ""),
        "Reduce max_lines to fit the output limit." if result.truncated else "",
    )]
    for kind, counts in stats.items():
        n = counts["records"]
        status = "WARN" if n >= warn_at else "INFO" if n or result.truncated else "PASS"
        findings.append(Finding(
            status, f"{kind} failure records",
            f"{n} matched in sample (warning threshold {warn_at}). "
            f"Most frequent source IPs — {_top(counts['sources'], top_n)}. "
            f"Most frequent users — {_top(counts['users'], top_n)}.",
            "Review the log on the host for repeated failures." if status == "WARN" else "",
        ))
    return findings
