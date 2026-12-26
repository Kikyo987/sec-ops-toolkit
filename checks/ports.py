"""Inventory local TCP listeners and unconnected UDP sockets without probing."""

import ipaddress
import re
from collections import defaultdict

from lib.models import Finding


def _services(host):
    # A conventional port name is a hint, never a verified service identity.
    names = {}
    try:
        data = host.read_text("/etc/services")
    except OSError:
        return names
    for line in data.splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) >= 2 and re.fullmatch(r"[\w.+-]+", fields[0]):
            names.setdefault(fields[1], fields[0])
    return names


def _parse_line(line, source):
    fields = line.split()
    protocol = fields[0].rstrip("46")
    if protocol not in ("tcp", "udp"):
        raise ValueError("unsupported protocol")
    if source == "ss":
        address = fields[4]
        # Keep program names only. Process titles may include arguments.
        programs = re.findall(r'\("([\w.+@-]+)', " ".join(fields[6:]))
    else:
        address = fields[3]
        programs = re.findall(r"\b\d+/([\w.+@-]+)", " ".join(fields[5:]))
    ip, _, port = address.rpartition(":")
    if not ip or not port.isdigit() or not 0 < int(port) <= 65535:
        raise ValueError("invalid endpoint")
    return (protocol, ip.replace("[", "").replace("]", ""), int(port)), programs


def _proc_rows(host):
    """Linux prints each 32-bit address word in the target's native byte order."""
    rows = {}
    issues = []
    try:
        result = host.run(["od", "-An", "-tu1", "-j", "5", "-N", "1", "/proc/self/exe"])
        elf_data = result.stdout.strip() if result.code == 0 else ""
    except OSError:
        elf_data = ""
    if elf_data not in ("1", "2"):
        issues.append("Could not verify byte order. Addresses assume little-endian Linux.")
    byteorder = "big" if elf_data == "2" else "little"
    for table in ("tcp", "tcp6", "udp", "udp6"):
        path = "/proc/net/" + table
        try:
            text = host.read_text(path)
        except OSError:
            issues.append("Could not read " + path + ".")
            continue
        for line in text.splitlines()[1:]:
            try:
                fields = line.split()
                proto = table[:3]
                if fields[3] != ("0A" if proto == "tcp" else "07"):
                    continue
                raw, port = fields[1].split(":")
                data = b"".join(
                    int(raw[i:i+8], 16).to_bytes(4, byteorder)
                    for i in range(0, len(raw), 8)
                )
                rows[proto, str(ipaddress.ip_address(data)), int(port, 16)] = set()
            except (IndexError, ValueError):
                issues.append("Unrecognized entry in " + path + ".")
                break
    return rows, issues, "/proc/net"


def _inventory(host):
    for argv in (["ss", "-H", "-lntup"], ["netstat", "-lntup"]):
        try:
            result = host.run(argv)
        except OSError:
            continue
        if result.code != 0:
            continue
        rows = defaultdict(set)
        issues = []
        if result.truncated:
            issues.append("Command output was truncated.")
        skipped = 0
        for line in result.stdout.splitlines():
            if not line.strip() or line.startswith(("Active Internet", "Proto ")):
                continue
            try:
                endpoint, programs = _parse_line(line, argv[0])
                rows[endpoint].update(programs)
            except (IndexError, ValueError):
                skipped += 1
        if skipped:
            issues.append(f"Could not parse {skipped} lines.")
        return rows, issues, argv[0]
    return _proc_rows(host)


def run(host, config):
    rows, issues, source = _inventory(host)
    named = sum(bool(programs) for programs in rows.values())
    findings = [Finding(
        "UNKNOWN" if issues else "INFO", "Local listening endpoints",
        f"{len(rows)} TCP listeners and UDP bindings in total from {source}. "
        f"Process names visible for {named}. External reachability is untested."
        + (" " + " ".join(issues) if issues else ""),
        "Review bindings against the host's intended role.",
    )]
    names = _services(host) if rows else {}
    for (proto, ip, port), programs in sorted(rows.items()):
        address = f"[{ip}]" if ":" in ip else ip
        program = ", ".join(sorted(programs)) or "unavailable"
        hint = names.get(f"{port}/{proto}", "unknown")
        findings.append(Finding(
            "INFO", f"{proto.upper()} {address}:{port}",
            f"Processes — {program}. Port name from /etc/services — {hint}.",
        ))
    return findings
