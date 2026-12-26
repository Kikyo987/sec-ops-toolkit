"""Inspect declared account defaults. PAM and individual accounts may override these."""

import re

from lib.models import Finding


def _declarations(host, path, rules):
    try:
        contents = host.read_text(path)
    except OSError:
        return [Finding("UNKNOWN", path, "Policy file missing or unreadable.")]

    values = {}
    for line in contents.splitlines():
        line = line.partition("#")[0].strip()
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        if len(parts) == 2:
            values.setdefault(parts[0], set()).add(parts[1])

    findings = []
    for key, minimum, maximum in rules:
        declared = values.get(key, set())
        if len(declared) != 1 or not re.fullmatch(r"-?\d{1,10}", next(iter(declared))):
            findings.append(Finding(
                "UNKNOWN", key, f"Missing, conflicting or invalid declaration in {path}.",
                "Review other policy sources, including PAM arguments and configuration fragments.",
            ))
            continue
        value = int(next(iter(declared)))
        ok = minimum <= value and (maximum is None or value <= maximum)
        target = f"{minimum} to {maximum}" if maximum is not None else f"at least {minimum}"
        findings.append(Finding(
            "PASS" if ok else "WARN", key, f"{value} (expected {target}, {path})",
            "" if ok else "Review this default against your account and password policy.",
        ))
    return findings


def run(host, config):
    policy = config.get("checks", {}).get("password", {})
    findings = [Finding(
        "INFO", "Password policy scope",
        "login.defs specifies new account defaults. The pwquality main file is checked separately. "
        "PAM enforcement, drop-ins and existing account settings may differ.",
    )]
    findings.extend(_declarations(host, "/etc/login.defs", [
        ("PASS_MAX_DAYS", 1, policy.get("max_days", 90)),
        ("PASS_MIN_DAYS", policy.get("min_days", 1), None),
        ("PASS_WARN_AGE", policy.get("warn_days", 7), None),
    ]))
    findings.extend(_declarations(host, "/etc/security/pwquality.conf", [
        ("minlen", policy.get("min_length", 12), None),
    ]))
    return findings
