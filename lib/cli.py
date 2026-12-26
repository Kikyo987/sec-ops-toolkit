"""Command-line entry point and multi-target check orchestration."""

import argparse
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from checks import accounts, firewall, integrity, kernel, logins, password, ports, services, ssh
from lib.config import ConfigError, controller_path, load_config
from lib.host import Host, HostError
from lib.models import STATUSES, Finding, Report, TargetResult
from lib.report import render_html, render_markdown
from lib.storage import write_new


CHECKS = {
    "ssh": ssh, "password": password, "firewall": firewall, "services": services,
    "kernel": kernel, "ports": ports, "logins": logins, "accounts": accounts,
    "integrity": integrity,
}
DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "config.yaml"


def _parser():
    parser = argparse.ArgumentParser(
        prog="sec-ops", description="Read-only Linux security checks for authorized hosts.",
        epilog="Try bin/sec-ops --check ssh,ports --target localhost")
    parser.add_argument("-c", "--config", type=Path, default=DEFAULT_CONFIG,
                        help="YAML configuration (default: project config.yaml)")
    parser.add_argument("--check", action="append", metavar="NAME",
                        help="all (default) or comma-separated check names. May be repeated.")
    parser.add_argument("--list-checks", action="store_true", help="Show check names and exit.")
    parser.add_argument("--target", action="append", metavar="NAME",
                        help="Run only this configured target. May be repeated.")
    parser.add_argument("--output-dir", type=Path, help="Report directory relative to the current directory.")
    parser.add_argument("--format", choices=["both", "html", "markdown"], default="both")
    parser.add_argument("--init-baseline", action="store_true",
                        help="Create a new file baseline per selected target and exit. Never overwrite.")
    parser.add_argument("--strict", action="store_true",
                        help="Exit 1 if any finding is FAIL, WARN or UNKNOWN.")
    return parser


def _selection(args, config):
    requested = [key.strip() for group in args.check or [] for key in group.split(",")]
    if args.init_baseline:
        if requested and set(requested) != {"integrity"}:
            raise ConfigError("--init-baseline can only be used with the integrity check")
        requested = ["integrity"]
    unknown = set(requested) - {"all"} - CHECKS.keys()
    if unknown:
        raise ConfigError(f"Invalid check {sorted(unknown)!r}. See --list-checks.")
    keys = list(CHECKS) if not requested or "all" in requested else list(dict.fromkeys(requested))
    targets = config["targets"]
    if args.target:
        missing = set(args.target) - {target["name"] for target in targets}
        if missing:
            raise ConfigError(f"Unknown target(s): {', '.join(sorted(missing))}")
        targets = [target for target in targets if target["name"] in args.target]
    return targets, keys


def _initialize(targets, config):
    failed = False
    for target in targets:
        try:
            with Host(target, config["timeout"]) as host:
                host.probe()
                path = integrity.initialize(host, config)
            print(f"[{target['name']}] Created baseline at {path}")
        except (HostError, OSError, integrity.BaselineError) as exc:
            failed = True
            print(f"[{target['name']}] {exc}", file=sys.stderr)
    return 2 if failed else 0


def _audit(targets, keys, config):
    results = []
    failed = False
    counts = Counter()
    for target in targets:
        name = target["name"]
        groups = {}
        results.append(TargetResult(name, target["connection"], groups))
        try:
            with Host(target, config["timeout"]) as host:
                host.probe()
                for key in keys:
                    try:
                        groups[key] = CHECKS[key].run(host, config)
                    except HostError:
                        raise
                    except Exception as exc:
                        # Isolate failed checks without copying arbitrary command
                        # output or exception details into the audit report.
                        failed = True
                        groups[key] = [Finding(
                            "UNKNOWN", "Check could not finish",
                            f"Unexpected {type(exc).__name__} in the {key} check.",
                        )]
                        print(f"[{name}] {key} raised {type(exc).__name__}", file=sys.stderr)
        except (HostError, OSError) as exc:
            failed = True
            groups["connection"] = [Finding("UNKNOWN", "Target unavailable", str(exc),
                                            "Remaining checks were skipped for this target.")]
            print(f"[{name}] {exc}", file=sys.stderr)
        totals = Counter(f.status for group in groups.values() for f in group)
        counts.update(totals)
        print(f"[{name}] " + "  ".join(f"{s}={totals[s]}" for s in STATUSES))
    now = datetime.now(timezone.utc)
    report = Report(now.isoformat(timespec="seconds"), results)
    prefix = now.strftime("sec-ops-%Y%m%dT%H%M%S.%fZ")
    return report, prefix, failed, counts


def main(argv=None):
    args = _parser().parse_args(argv)
    if args.list_checks:
        for key, module in CHECKS.items():
            print(f"{key:12} {module.__doc__}")
        return 0
    try:
        config = load_config(args.config)
        targets, keys = _selection(args, config)
        if args.init_baseline:
            return _initialize(targets, config)
        directory = controller_path(args.output_dir or config["output_dir"], "output_dir")
        report, prefix, failed, counts = _audit(targets, keys, config)
        for kind, suffix, render in (("markdown", ".md", render_markdown),
                                     ("html", ".html", render_html)):
            if args.format in ("both", kind):
                path = directory / (prefix + suffix)
                write_new(path, render(report))
                print(f"{kind.upper()}  {path}")
        if failed:
            return 2
        if args.strict and any(counts[s] for s in ("FAIL", "WARN", "UNKNOWN")):
            return 1
        return 0
    except (ConfigError, OSError, UnicodeError, RecursionError) as exc:
        print(f"sec-ops: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("sec-ops: interrupted", file=sys.stderr)
        return 130
