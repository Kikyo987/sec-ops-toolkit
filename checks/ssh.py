"""Check global SSH daemon settings without changing the running daemon."""

import re

from lib.models import Finding


def _values(text):
    values = {}
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        key = parts[0].lower()
        # A Match starts conditional settings. An Include can supply earlier
        # values, so after either directive the static fallback stops guessing.
        if key in ("match", "include"):
            break
        if len(parts) == 2:
            values.setdefault(key, parts[1].strip().strip('"').lower())
    return values


def _normalize_root(value):
    return "prohibit-password" if value == "without-password" else value


def run(host, config):
    policy = config.get("checks", {}).get("ssh", {})
    root = policy.get("permit_root_login", ["no", "prohibit-password", "without-password"])
    password = policy.get("password_authentication", "no")
    tries = policy.get("max_auth_tries", 4)

    result = host.run(["sshd", "-T"])
    findings = []
    if result.code == 0 and not result.truncated and result.stdout.strip():
        values = _values(result.stdout)
        source = "global settings from sshd -T"
    else:
        source = "/etc/ssh/sshd_config"
        try:
            values = _values(host.read_text(source))
        except OSError:
            return [Finding("UNKNOWN", "SSH daemon configuration",
                            "Neither sshd -T nor the primary configuration was available.",
                            "Check whether OpenSSH server is installed and readable.")]
        findings.append(Finding(
            "UNKNOWN", "Effective SSH settings",
            "sshd -T was unavailable. Only explicit settings before the first Include or Match are shown.",
            "Review the effective daemon configuration under an authorized account.",
        ))

    rules = [
        ("PermitRootLogin", "one of " + ", ".join(root),
         lambda x: _normalize_root(x) in {_normalize_root(v) for v in root}, "FAIL"),
        ("PermitEmptyPasswords", "no", lambda x: x == "no", "FAIL"),
        ("PasswordAuthentication", password, lambda x: x == password, "WARN"),
        ("MaxAuthTries", f"1 to {tries}",
         lambda x: x.isdecimal() and len(x) <= 10 and 0 < int(x) <= tries, "WARN"),
    ]
    for key, expected, matches, severity in rules:
        actual = values.get(key.lower())
        if actual is None:
            findings.append(Finding("UNKNOWN", key, f"No reliable value from {source}."))
            continue
        ok = matches(actual)
        findings.append(Finding(
            "PASS" if ok else severity, key, f"{actual} (expected {expected}) · {source}",
            "" if ok else "Review the SSH policy and verify alternate access before changing it.",
        ))
    return findings
