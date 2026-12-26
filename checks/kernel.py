"""Compare live kernel parameters with configured values."""

import re

from lib.models import Finding


DEFAULTS = {
    "kernel.randomize_va_space": 2,
    "net.ipv4.conf.all.accept_redirects": 0,
    "net.ipv4.conf.all.send_redirects": 0,
    "net.ipv4.conf.all.accept_source_route": 0,
}


def run(host, config):
    parameters = config.get("checks", {}).get("kernel", {}).get("parameters", DEFAULTS)
    findings = []
    for name, expected in parameters.items():
        if not re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+", name):
            findings.append(Finding("UNKNOWN", name, "Invalid sysctl name."))
            continue
        path = "/proc/sys/" + name.replace(".", "/")
        try:
            value = " ".join(host.read_text(path).split())
        except OSError:
            value = ""
        if not value:
            findings.append(Finding("UNKNOWN", name, f"No readable value at {path}."))
            continue
        ok = value == " ".join(str(expected).split())
        findings.append(Finding(
            "PASS" if ok else "WARN", name, f"{value} (expected {expected})",
            "" if ok else "Review the runtime value and persistent sysctl configuration for this host.",
        ))
    return findings or [Finding("INFO", "Kernel parameters", "No parameters configured.")]
