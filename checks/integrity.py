"""Maintain explicit controller-side SHA-256 baselines, keyed by target name."""

import json
import re
import stat
from datetime import datetime, timezone

from lib.models import Finding
from lib.storage import write_new

DEFAULT_FILES = ["/etc/passwd", "/etc/group", "/etc/hosts"]


class BaselineError(Exception):
    pass


def _files(config):
    return config.get("checks", {}).get("integrity", {}).get("files", DEFAULT_FILES)


def _identity(host):
    # A changed endpoint or SSH user must not silently inherit a previous baseline.
    keys = ("name", "connection", "host", "port", "user")
    return {key: host.target[key] for key in keys if key in host.target}


def _path(host, config):
    return config["baseline_dir"] / (host.target["name"] + ".json")


def _stat(host, path):
    result = host.run(["stat", "-Lc", "%f %u %g %d %i %s %y %z", "--", path])
    if result.code or result.truncated:
        if result.code == 1 and result.stderr.rstrip().endswith("No such file or directory"):
            raise FileNotFoundError("File or symlink destination is missing.")
        raise OSError("Cannot read file metadata. Check stat and permissions.")
    fields = result.stdout.split()
    if (len(fields) < 8 or not re.fullmatch("[0-9a-fA-F]+", fields[0])
            or not all(x.isdecimal() for x in fields[1:6])):
        raise OSError("Unexpected stat output.")
    mode = int(fields[0], 16)
    if not stat.S_ISREG(mode):
        raise IsADirectoryError("Expected a regular file.")
    return result.stdout, {"mode": format(stat.S_IMODE(mode), "04o"),
                            "uid": int(fields[1]), "gid": int(fields[2])}


def _snapshot(host, path):
    # Hash on the target. The file contents never cross the SSH connection.
    before, metadata = _stat(host, path)
    result = host.run(["sha256sum", "--", path])
    match = re.fullmatch(r"\\?([a-f0-9]{64}) [ *][^\n]+\n?", result.stdout)
    if result.code or result.truncated or not match:
        raise OSError("Cannot hash file. Check sha256sum, permissions and command timeout.")
    after, _ = _stat(host, path)
    if before != after:
        raise OSError("File changed while being read. Retry when it is stable.")
    return dict(metadata, sha256=match[1])


def initialize(host, config):
    destination = _path(host, config)
    if destination.exists():
        raise BaselineError(f"Baseline already exists at {destination}. Refusing to overwrite.")
    records = {}
    for path in _files(config):
        try:
            records[path] = _snapshot(host, path)
        except OSError as exc:
            raise BaselineError(f"{path}: {exc} No baseline written.") from exc
    data = {"version": 1, "target": _identity(host),
            "created_at": datetime.now(timezone.utc).isoformat(), "files": records}
    write_new(destination, json.dumps(data, indent=2, sort_keys=True) + "\n")
    return destination


def _valid_record(record):
    return (isinstance(record, dict) and set(record) == {"sha256", "mode", "uid", "gid"}
            and isinstance(record["sha256"], str)
            and bool(re.fullmatch("[a-f0-9]{64}", record["sha256"]))
            and isinstance(record["mode"], str)
            and bool(re.fullmatch("[0-7]{4}", record["mode"]))
            and all(type(record[k]) is int and record[k] >= 0 for k in ("uid", "gid")))


def _read_baseline(host, path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("version") != 1
            or data.get("target") != _identity(host)
            or not isinstance(data.get("files"), dict) or not data["files"]
            or not all(p.startswith("/") and _valid_record(r) for p, r in data["files"].items())):
        raise ValueError("Invalid baseline")
    return data["files"]


def run(host, config):
    findings = []
    files = _files(config)
    try:
        baseline = _read_baseline(host, _path(host, config))
    except FileNotFoundError:
        baseline = {}
        findings.append(Finding(
            "UNKNOWN", "No file integrity baseline", "Current hashes are observations only.",
            "Verify these files on a trusted system, then run --init-baseline for this target.",
        ))
    except (ValueError, OSError, RecursionError):
        return [Finding("UNKNOWN", "Invalid or unreadable integrity baseline",
                        "The stored baseline could not be validated against this target.",
                        "Check the target identity, file format and local access permissions.")]

    for path in files:
        previous = baseline.get(path)
        try:
            current = _snapshot(host, path)
        except OSError as exc:
            changed = previous and isinstance(exc, (FileNotFoundError, IsADirectoryError))
            findings.append(Finding("FAIL" if changed else "UNKNOWN", path, str(exc),
                                    "Verify the target path and access permissions."))
            continue
        if not previous:
            findings.append(Finding("UNKNOWN" if baseline else "INFO", path,
                                    "No reference hash. Current SHA-256 is " + current["sha256"]))
            continue
        changes = ["content (SHA-256)" if k == "sha256" else f"{k} {previous[k]} → {v}"
                   for k, v in current.items() if previous[k] != v]
        if changes:
            findings.append(Finding("FAIL", path, "Changed " + ", ".join(changes) + ".",
                                    "Check the change record and compare against a trusted copy."))
        else:
            findings.append(Finding("PASS", path, "SHA-256, mode, UID and GID match the baseline."))
    for omitted in sorted(baseline.keys() - set(files)):
        findings.append(Finding("WARN", omitted, "Baseline entry omitted from the current file list."))
    return findings
