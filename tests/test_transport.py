"""Local command integration tests and an offline OpenSSH boundary."""

import shlex
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.host import Host, HostError, Result, SYSTEM_PATH


class LocalTransport(unittest.TestCase):
    def setUp(self):
        self.host = Host({"connection": "local"}, timeout=5)

    def test_local_probe_and_file_arguments(self):
        with self.host, tempfile.TemporaryDirectory() as temp:
            self.host.probe()
            file = Path(temp) / "operator's notes $HOME"
            file.write_text("line 1\nline 2\n", encoding="utf-8")
            self.assertEqual(self.host.read_text(str(file)), "line 1\nline 2\n")
            with self.assertRaises(OSError):
                self.host.read_text(str(file) + ".absent")

    def test_environment_and_stderr_are_separate(self):
        script = ("import os,sys; print(os.environ['PATH']); print(os.environ['LC_ALL']); "
                  "sys.stderr.write('e'*100000); sys.exit(9)")
        result = self.host.run([sys.executable, "-c", script])
        self.assertEqual(result.code, 9)
        self.assertEqual(result.stdout.splitlines(), [SYSTEM_PATH, "C"])
        self.assertEqual(result.stderr, "e" * 100000)

    @patch("lib.host.MAX_BYTES", 64)
    def test_output_limit_rejects_partial_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "data"
            path.write_bytes(b"x" * 64)
            self.assertEqual(self.host.read_text(str(path)), "x" * 64)
            path.write_bytes(b"x" * 65)
            with self.assertRaises(OSError):
                self.host.read_text(str(path))
            result = self.host.run([sys.executable, "-c", "import sys; sys.stderr.write('y'*65)"])
            self.assertTrue(result.truncated)
            self.assertNotEqual(result.code, 0)

    def test_command_timeout_and_missing_executable(self):
        host = Host({"connection": "local"}, timeout=0.1)
        result = host.run(["sleep", "2"])
        self.assertEqual(result.code, 124)
        self.assertEqual(host.run(["/nonexistent-sec-ops-toolkit/file"]).code, 127)


class SSHTransport(unittest.TestCase):
    def setUp(self):
        self.target = {"connection": "ssh", "host": "host.example", "user": "audit", "port": 2222}
        # Mock the entire subprocess boundary, including control-socket shutdown.
        capture = patch("lib.host._capture", return_value=Result(0, "Linux\n"))
        self.capture = capture.start()
        self.addCleanup(capture.stop)

    def test_strict_options_quoted_arguments_and_cleanup(self):
        with tempfile.TemporaryDirectory() as temp:
            for key in ("known_hosts_file", "identity_file"):
                path = Path(temp) / ("test " + key)
                path.touch()
                self.target[key] = str(path)
            with Host(self.target, timeout=7) as host:
                host.probe()
                argv = ["cat", "--", "/etc/owner's notes $HOME ; (draft)"]
                host.run(argv)
                command, timeout = self.capture.call_args.args
                self.assertEqual(timeout, 7)
                self.assertEqual(command[0], "ssh")
                self.assertEqual(command[command.index("-F") + 1], "/dev/null")
                self.assertEqual(command[command.index("-i") + 1], self.target["identity_file"])
                for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
                               "ForwardAgent=no", "ClearAllForwardings=yes", "IdentitiesOnly=yes",
                               "ConnectTimeout=7", f'UserKnownHostsFile="{self.target["known_hosts_file"]}"'):
                    self.assertIn(option, command)
                self.assertEqual(command[command.index("-p") + 1], "2222")
                self.assertEqual(command[command.index("-l") + 1], "audit")
                self.assertEqual(command[-2], self.target["host"])
                remote = shlex.split(command[-1])
                self.assertEqual(remote[-len(argv):], argv)
                self.assertIn("PATH=" + SYSTEM_PATH, remote)
                control_dir = Path(command[command.index("-S") + 1]).parent
                self.assertTrue(control_dir.is_dir())
            self.assertFalse(control_dir.exists())
            self.assertEqual(self.capture.call_args.args[0][-3:], ["-O", "exit", self.target["host"]])
            with self.assertRaises(HostError):
                host.run(["uname", "-s"])

    def test_no_ssh_probe_for_missing_local_files(self):
        with tempfile.TemporaryDirectory() as temp:
            for key in ("identity_file", "known_hosts_file"):
                target = dict(self.target, **{key: str(Path(temp) / "missing")})
                with self.subTest(key=key), Host(target) as host:
                    self.capture.reset_mock()
                    with self.assertRaisesRegex(HostError, key):
                        host.probe()
                    self.capture.assert_not_called()

    def test_ssh_diagnostics_are_sanitized(self):
        cases = [
            (255, "Host key verification failed", "Host key verification"),
            (255, "Permission denied", "authentication failed"),
            (255, "Connection refused", "connection refused"),
            (255, "Could not resolve hostname", "resolve the hostname"),
            (255, "Unrecognized server banner", "connection failed"),
            (127, "No such file or directory", "OpenSSH client"),
        ]
        for code, reason, expected in cases:
            with self.subTest(reason=reason), Host(self.target) as host:
                message = reason if code == 127 else reason + " PRIVATE_TEXT"
                self.capture.return_value = Result(code, stderr=message)
                with self.assertRaisesRegex(HostError, expected) as exc:
                    host.run(["uname", "-s"])
                self.assertNotIn("PRIVATE_TEXT", str(exc.exception))

    def test_reject_bad_linux_probes(self):
        for result in (Result(124), Result(1, "Linux"), Result(0, "Darwin"), Result(0, "banner\nLinux")):
            with self.subTest(probe=result), Host(self.target) as host:
                self.capture.return_value = result
                with self.assertRaises(HostError):
                    host.probe()


if __name__ == "__main__":
    unittest.main()
