"""Load a small, strict YAML schema before executing any checks."""

import ipaddress
import re
from pathlib import Path, PurePosixPath

import yaml

from checks.services import DEFAULT_FORBIDDEN

FIELDS = {
    "ssh": {"permit_root_login", "password_authentication", "max_auth_tries"},
    "password": {"max_days", "min_days", "warn_days", "min_length"},
    "firewall": set(),
    "services": {"required", "forbidden", "observed"},
    "kernel": {"parameters"},
    "ports": set(),
    "logins": {"paths", "max_lines", "top_n", "warn_at"},
    "accounts": {"admin_groups"},
    "integrity": {"files"},
}


class ConfigError(ValueError):
    pass


class _Loader(yaml.SafeLoader):
    """Catch duplicate keys instead of silently discarding the first value."""

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ConfigError(f"Expected a text key on line {key_node.start_mark.line + 1}")
            if key in result:
                raise ConfigError(f"Duplicate key {key!r} on line {key_node.start_mark.line + 1}")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _require(ok, message):
    if not ok:
        raise ConfigError(message)


def _mapping(value, label, allowed):
    _require(isinstance(value, dict), f"{label} must be a mapping")
    extra = value.keys() - set(allowed)
    _require(not extra, f"Unrecognized keys in {label}: {', '.join(sorted(extra))}")


def _integer(value, label, low, high):
    _require(type(value) is int and low <= value <= high,
             f"{label} must be an integer from {low} to {high}")


def _text(value):
    return isinstance(value, str) and value.strip() and value.isprintable()


def _strings(value, label, allow_empty=False):
    _require(isinstance(value, list) and (allow_empty or value)
             and all(_text(v) for v in value), f"{label} must be a list of strings")
    _require(len(set(value)) == len(value), f"{label} contains duplicate entries")


def controller_path(value, label, base=None):
    _require(_text(str(value)) and isinstance(value, (str, Path)), f"{label} must be a path")
    try:
        return ((base or Path.cwd()) / Path(value).expanduser()).absolute()
    except RuntimeError as exc:
        raise ConfigError(f"Cannot expand {label}") from exc


def _host(value):
    if not _text(value):
        return False
    try:
        ipaddress.ip_address(value)
        return "%" not in value
    except ValueError:
        return (len(value) <= 254 and
                all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}", part)
                    for part in value.rstrip(".").split(".")))


def _targets(items, base):
    _require(isinstance(items, list) and items, "targets must be a nonempty list")
    names = set()
    output = []
    for index, item in enumerate(items):
        label = f"targets[{index}]"
        _mapping(item, label, {"name", "connection", "host", "user", "port",
                               "identity_file", "known_hosts_file"})
        target = dict(item)
        name = target.get("name")
        _require(_text(name) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name),
                 f"{label}.name must be a simple identifier of 1-64 characters")
        _require(name not in names, f"Duplicate target name: {name}")
        names.add(name)
        method = target.get("connection")
        _require(method in ("local", "ssh"), f"{name}.connection must be local or ssh")
        if method == "local":
            _mapping(target, label, {"name", "connection"})
        else:
            _require(_host(target.get("host")), f"Invalid {name}.host")
            user = target.get("user")
            _require(_text(user) and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*[$]?", user),
                     f"Invalid {name}.user")
            _integer(target.setdefault("port", 22), f"{name}.port", 1, 65535)
            for key in ("identity_file", "known_hosts_file"):
                if key in target:
                    path = str(controller_path(target[key], key, base))
                    _require(not any(ch in path for ch in '%$"\\') and path.isprintable(),
                             f"Unsupported character in {key}")
                    target[key] = path
        output.append(target)
    return output


def _validate_checks(checks):
    _mapping(checks, "checks", FIELDS)
    for name, settings in checks.items():
        _mapping(settings, f"checks.{name}", FIELDS[name])

    ssh = checks.get("ssh", {})
    if "permit_root_login" in ssh:
        roots = ssh["permit_root_login"]
        _strings(roots, "permit_root_login")
        _require(set(roots) <= {"yes", "no", "prohibit-password", "without-password",
                               "forced-commands-only"}, "Invalid permit_root_login policy")
    _require(ssh.get("password_authentication", "no") in ("yes", "no"),
             'password_authentication must be quoted "yes" or "no"')
    _integer(ssh.get("max_auth_tries", 4), "max_auth_tries", 1, 1000)
    for key, value in checks.get("password", {}).items():
        _integer(value, key, 1 if key in ("max_days", "min_length") else 0, 99999)
    services = checks.get("services", {})
    for key, units in services.items():
        _strings(units, key, allow_empty=True)
        _require(all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_@.:-]*", u) for u in units),
                 f"{key} must contain simple systemd unit names")
    _require(set(services.get("required", [])).isdisjoint(services.get("forbidden", DEFAULT_FORBIDDEN)),
             "A service cannot be both required and forbidden")
    kernel = checks.get("kernel", {})
    if "parameters" in kernel:
        params = kernel["parameters"]
        _require(isinstance(params, dict) and params, "parameters must be a nonempty mapping")
        for key, value in params.items():
            _require(re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+", key)
                     and type(value) is int, "Use dotted kernel keys and integer values")
    logins = checks.get("logins", {})
    for key, limit in (("max_lines", 100000), ("top_n", 100), ("warn_at", 100000)):
        if key in logins:
            _integer(logins[key], key, 1, limit)
    accounts = checks.get("accounts", {})
    if "admin_groups" in accounts:
        _strings(accounts["admin_groups"], "admin_groups")
    for section, key in ((logins, "paths"), (checks.get("integrity", {}), "files")):
        if key in section:
            _strings(section[key], key)
            for path in section[key]:
                _require(path.startswith("/") and ".." not in PurePosixPath(path).parts,
                         f"{key} requires absolute target paths without '..'")


def load_config(path: Path) -> dict:
    path = controller_path(path, "config")
    try:
        raw = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    except ConfigError:
        raise
    except (yaml.YAMLError, ValueError, OverflowError) as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise ConfigError(f"Invalid YAML{where}") from exc
    _mapping(raw, "config", {"targets", "checks", "timeout", "output_dir", "baseline_dir"})
    cfg = dict(raw)
    cfg["targets"] = _targets(cfg.get("targets"), path.parent)
    _integer(cfg.setdefault("timeout", 15), "timeout", 1, 600)
    for key, default in (("output_dir", "reports"), ("baseline_dir", "baselines")):
        cfg[key] = controller_path(cfg.get(key, default), key, path.parent)
    _validate_checks(cfg.setdefault("checks", {}))
    return cfg
