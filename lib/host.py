"""Bounded read-only command transport for local Linux and OpenSSH targets."""

import os
import selectors
import shlex
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
MAX_BYTES = 4 * 1024 * 1024


class HostError(RuntimeError):
    """The target is unavailable, unsupported, or rejected the connection."""


@dataclass(frozen=True)
class Result:
    code: int
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False


def _capture(argv, timeout):
    """Drain both pipes concurrently and bound time and memory for large logs."""
    env = dict(os.environ, LC_ALL="C", PATH=SYSTEM_PATH, SYSTEMD_COLORS="0")
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, start_new_session=True)
    except OSError as exc:
        return Result(127, stderr=exc.strerror or "Cannot start command")

    end = time.monotonic() + timeout
    buffers = [bytearray(), bytearray()]
    with proc, selectors.DefaultSelector() as streams:
        streams.register(proc.stdout, selectors.EVENT_READ, buffers[0])
        streams.register(proc.stderr, selectors.EVENT_READ, buffers[1])
        try:
            while streams.get_map():
                ready = streams.select(max(0, end - time.monotonic()))
                if not ready or time.monotonic() >= end:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in ready:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        streams.unregister(key.fileobj)
                    elif len(key.data) + len(chunk) > MAX_BYTES:
                        return Result(125, stderr="Output limit exceeded", truncated=True)
                    else:
                        key.data.extend(chunk)
            code = proc.wait(timeout=max(0, end - time.monotonic()))
            return Result(code, *(b.decode("utf-8", errors="replace") for b in buffers))
        except subprocess.TimeoutExpired:
            return Result(124, stderr="Command timed out")
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def _ssh_failure(message):
    """Do not copy server-provided diagnostics or banners to reports."""
    message = message.lower()
    if "host key verification failed" in message or "host identification has changed" in message:
        return "Host key verification failed. Confirm the host key using a trusted channel."
    if "permission denied" in message:
        return "SSH authentication failed. Verify the account, key and agent."
    if "connection refused" in message:
        return "SSH connection refused. Check the host and port."
    if "resolve hostname" in message:
        return "SSH could not resolve the hostname."
    return "SSH connection failed. Check connectivity, client setup and trusted host keys."


class Host:
    def __init__(self, target, timeout=15):
        self.target = target
        self.timeout = timeout
        self._directory = None
        self._ssh = []

    def __enter__(self):
        if self.target["connection"] == "ssh":
            self._directory = tempfile.TemporaryDirectory(prefix="sot-", dir="/tmp")
            self._ssh = self._ssh_options(str(Path(self._directory.name) / "ctl"))
        return self

    def __exit__(self, *_):
        if self._directory:
            try:
                _capture(self._ssh + ["-O", "exit", self.target["host"]], min(self.timeout, 3))
            finally:
                self._directory.cleanup()
                self._ssh = []
                self._directory = None

    def _ssh_options(self, socket):
        t = self.target
        args = [
            "ssh", "-F", "/dev/null", "-T", "-S", socket,
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "ControlMaster=auto",
            "-o", "ControlPersist=30", "-o", f"ConnectTimeout={self.timeout}",
            "-p", str(t["port"]), "-l", t["user"],
        ]
        if "known_hosts_file" in t:
            args.extend(["-o", 'UserKnownHostsFile="' + t["known_hosts_file"] + '"'])
        if "identity_file" in t:
            args.extend(["-o", "IdentitiesOnly=yes", "-i", t["identity_file"]])
        return args

    def probe(self):
        if self.target["connection"] == "ssh":
            for key in ("identity_file", "known_hosts_file"):
                path = self.target.get(key)
                if path and not Path(path).is_file():
                    raise HostError(f"Configured {key} is missing or inaccessible.")
        result = self.run(["uname", "-s"])
        if result.code == 124:
            raise HostError("The Linux connection check timed out.")
        if result.code != 0 or result.stdout.strip() != "Linux":
            raise HostError("Could not confirm Linux with uname -s. Check login shell output and tools.")

    def run(self, argv):
        if self.target["connection"] == "local":
            return _capture(argv, self.timeout)
        if not self._ssh:
            raise HostError("SSH transport is not open.")
        # OpenSSH passes one command to a login shell. Quote every argument,
        # including file paths, as a single POSIX shell word.
        remote = shlex.join(["/usr/bin/env", "LC_ALL=C", f"PATH={SYSTEM_PATH}",
                             "SYSTEMD_COLORS=0", *argv])
        result = _capture(self._ssh + [self.target["host"], remote], self.timeout)
        if result.code == 255:
            raise HostError(_ssh_failure(result.stderr))
        if result.code == 127 and result.stderr == "No such file or directory":
            raise HostError("OpenSSH client is unavailable on the controller.")
        return result

    def read_text(self, path):
        result = self.run(["cat", "--", path])
        if result.code != 0 or result.truncated:
            raise OSError(f"Cannot read {path}")
        return result.stdout
