"""Controller integration tests using temporary files and a local Linux target."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from checks import integrity
from lib.cli import CHECKS, main
from lib.config import ConfigError, FIELDS, load_config
from lib.host import Host, Result
from lib.storage import write_new

ROOT = Path(__file__).resolve().parents[1]


class ControllerTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.folder = Path(work.name)
        self.path = self.folder / "local.yaml"
        self.sample = self.folder / "a file's name $variable; 雪"
        self.sample.write_text("test contents", encoding="utf-8")
        self.config = {
            "targets": [{"name": "testing", "connection": "local"}],
            "checks": {"integrity": {"files": [str(self.sample)]}},
        }
        self.baseline = self.folder / "baselines" / "testing.json"
        self.reports = self.folder / "reports"
        self.save()

    def save(self):
        self.path.write_text(yaml.safe_dump(self.config), encoding="utf-8")

    def cli(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            actual = main(["-c", str(self.path), *args])
        self.assertEqual(actual, code, out.getvalue() + err.getvalue())
        return out.getvalue(), err.getvalue()

    def test_shipped_configs_and_registry_agree(self):
        self.assertEqual(set(CHECKS), set(FIELDS))
        local = load_config(ROOT / "config.yaml")
        self.assertEqual(set(local["checks"]), set(CHECKS))
        self.assertEqual([x["connection"] for x in local["targets"]], ["local"])
        remote = load_config(ROOT / "examples/config-ssh.yaml")
        self.assertEqual(remote["targets"][1]["connection"], "ssh")

    def test_executable_works_outside_checkout(self):
        result = subprocess.run(
            [sys.executable, ROOT / "bin/sec-ops", "--config", self.path, "--target", "testing",
             "--check", "integrity", "--format", "markdown", "--output-dir", "relative"],
            cwd=self.folder, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("UNKNOWN=1", result.stdout)
        self.assertEqual([f.suffix for f in (self.folder / "relative").iterdir()], [".md"])
        self.assertFalse(self.baseline.exists())

    def test_compare_never_replaces_and_strict_status(self):
        self.cli("--init-baseline")
        original = self.baseline.read_bytes()
        record = json.loads(original)["files"][str(self.sample)]
        self.assertEqual(len(record["sha256"]), 64)
        self.assertNotIn(b"test contents", original)
        self.assertEqual(self.baseline.stat().st_mode & 0o777, 0o600)
        self.assertIn("PASS=1", self.cli("--check", "integrity", "--strict")[0])
        reports = list(self.reports.iterdir())
        self.assertEqual(sorted(f.suffix for f in reports), [".html", ".md"])
        self.assertTrue(all(f.stat().st_mode & 0o777 == 0o600 for f in reports))
        self.sample.write_text("new content")
        self.sample.chmod(0o700)
        self.assertIn("FAIL=1", self.cli("--check", "integrity", "--strict", code=1)[0])
        self.assertIn("FAIL=1", self.cli("--check", "integrity")[0])
        self.assertIn("Refusing to overwrite", self.cli("--init-baseline", code=2)[1])
        self.assertEqual(self.baseline.read_bytes(), original)
        self.sample.unlink()
        self.assertIn("FAIL=1", self.cli("--check", "integrity")[0])

    def test_file_list_change_and_invalid_baseline(self):
        self.cli("--init-baseline")
        self.config["checks"]["integrity"]["files"] = [str(self.path)]
        self.save()
        out, _ = self.cli("--check", "integrity")
        self.assertIn("WARN=1  UNKNOWN=1", out)
        data = json.loads(self.baseline.read_text())
        data["target"]["connection"] = "ssh"
        for invalid in (json.dumps(data), "{", "null"):
            self.baseline.write_text(invalid)
            self.assertIn("UNKNOWN=1", self.cli("--check", "integrity", "--strict", code=1)[0])

    def test_init_fails_closed_for_incomplete_or_nonregular_input(self):
        files = self.config["checks"]["integrity"]["files"]
        for path in (self.folder, self.folder / "missing"):
            files.append(str(path))
            self.save()
            self.cli("--init-baseline", code=2)
            self.assertFalse(self.baseline.exists())
            files.pop()

    def test_missing_stat_is_unknown_and_moving_file_rejected(self):
        self.cli("--init-baseline")
        cfg = load_config(self.path)
        host = Host(cfg["targets"][0])
        with patch.object(host, "run", return_value=Result(127, stderr=os.strerror(2))):
            self.assertEqual(integrity.run(host, cfg)[0].status, "UNKNOWN")
        commands = [Result(0, "81a4 0 0 1 1 123 1 1"), Result(0, "f" * 64 + "  name\n"),
                    Result(0, "81a4 0 0 1 1 124 2 2")]
        with patch.object(host, "run", side_effect=commands):
            result = integrity.run(host, cfg)[0]
            self.assertEqual(result.status, "UNKNOWN")
            self.assertIn("changed while being read", result.detail)

    def test_reports_survive_an_unavailable_target(self):
        self.config["targets"].insert(0, {"name": "absent", "connection": "ssh",
                                          "host": "192.0.2.1", "user": "test",
                                          "identity_file": "missing.key"})
        self.save()
        with patch.object(Host, "_ssh_options", return_value=["true"]):
            out, _ = self.cli("--check", "integrity", "--format", "html", code=2)
        self.assertIn("[testing]", out)
        self.assertIn("[absent]", out)
        report = next(self.reports.glob("*.html")).read_text()
        self.assertIn("Target unavailable", report)
        self.assertIn("No file integrity baseline", report)
        self.assertFalse(list(self.reports.glob("*.md")))
        self.cli("--check", "integrity", "--target", "testing")

    def test_invalid_inputs_fail_before_running(self):
        for args in [("--check", "oops"), ("--target", "missing"),
                     ("--init-baseline", "--check", "all")]:
            with self.subTest(args=args):
                self.cli(*args, code=2)
        self.assertFalse(self.reports.exists())
        self.assertFalse(self.baseline.exists())

    def test_malformed_or_dangerous_settings_rejected(self):
        base = "targets: [{name: local, connection: local}]\n"
        for cfg in [
            "", "targets: []", "targets: [{name: 2025-02-31, connection: local}]",
            base + base, base + "timeout: true", base + "checks: {port: {}}",
            base + "checks: {integrity: {files: [relative]}}",
            base + "checks: {ssh: {password_authentication: no}}",
            base + "checks: {services: {required: [rsh.socket]}}",
            base + "checks: {kernel: {parameters: {../passwd: 0}}}",
            base + "output_dir: !!python/object:os.system {}",
            "targets: [{name: ../unsafe, connection: local}]",
            "targets: [{name: test, connection: ssh, user: test, host: '-bad'}]",
            "targets: [{name: local, connection: local}, {name: local, connection: local}]",
        ]:
            with self.subTest(cfg=cfg), self.assertRaises(ConfigError):
                self.path.write_text(cfg, encoding="utf-8")
                load_config(self.path)

    def test_publish_refuses_symlinks_and_collisions(self):
        destination = self.folder / "link"
        destination.symlink_to(self.sample)
        for path in [destination, self.sample]:
            with self.assertRaises(FileExistsError):
                write_new(path, "replacement")
            self.assertEqual(self.sample.read_text(), "test contents")
        self.assertFalse(list(self.folder.glob(".sec-ops-*")))


if __name__ == "__main__":
    unittest.main()
