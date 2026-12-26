"""Offline fixtures for baseline checks. No real services or privileges needed."""

import unittest
from types import SimpleNamespace

from checks import firewall, kernel, password, services, ssh


def output(stdout="", code=0, truncated=False):
    return SimpleNamespace(code=code, stdout=stdout, stderr="", truncated=truncated)


class Host:
    def __init__(self, files=None, commands=None):
        self.files = files or {}
        self.commands = commands or {}
        self.calls = []

    def read_text(self, path):
        self.calls.append(path)
        if path not in self.files:
            raise OSError(path)
        return self.files[path]

    def run(self, argv):
        self.calls.append(argv)
        return self.commands.get(tuple(argv), output(code=127))


def statuses(findings):
    return {item.title: item.status for item in findings}


class BaselineTests(unittest.TestCase):
    def test_ssh_effective_settings(self):
        host = Host(commands={("sshd", "-T"): output(
            "permitrootlogin without-password\npermitemptypasswords yes\n"
            "passwordauthentication yes\nmaxauthtries 5\n"
        )})
        policy = {"permit_root_login": ["prohibit-password"], "max_auth_tries": 5}
        self.assertEqual(statuses(ssh.run(host, {"checks": {"ssh": policy}})), {
            "PermitRootLogin": "PASS", "PermitEmptyPasswords": "FAIL",
            "PasswordAuthentication": "WARN", "MaxAuthTries": "PASS",
        })
        self.assertEqual(host.calls, [["sshd", "-T"]])

    def test_ssh_fallback_respects_precedence(self):
        for boundary in ("Match User tester", "Include /etc/ssh/sshd_config.d/*.conf"):
            with self.subTest(boundary=boundary):
                host = Host({"/etc/ssh/sshd_config":
                             f"PermitRootLogin = yes # unsafe\nPermitRootLogin no\n"
                             f"{boundary}\nPasswordAuthentication no\n"})
                results = statuses(ssh.run(host, {}))
                self.assertEqual(results["Effective SSH settings"], "UNKNOWN")
                self.assertEqual(results["PermitRootLogin"], "FAIL")
                self.assertEqual(results["PasswordAuthentication"], "UNKNOWN")

    def test_password_declarations(self):
        host = Host({
            "/etc/login.defs": "# PASS_MAX_DAYS 30\nPASS_MAX_DAYS 99999\n"
                               "PASS_MIN_DAYS 2\nPASS_WARN_AGE 7\nPASS_WARN_AGE 0\n",
            "/etc/security/pwquality.conf": "minlen = 10 # local policy\n",
        })
        results = statuses(password.run(host, {"checks": {"password": {"min_length": 10}}}))
        self.assertEqual(results["PASS_MAX_DAYS"], "WARN")
        self.assertEqual(results["PASS_MIN_DAYS"], "PASS")
        self.assertEqual(results["PASS_WARN_AGE"], "UNKNOWN")
        self.assertEqual(results["minlen"], "PASS")

    def test_unavailable_data_does_not_pass(self):
        for module in (ssh, password, services, firewall, kernel):
            with self.subTest(module=module):
                results = module.run(Host(), {})
                self.assertIn("UNKNOWN", [item.status for item in results])
                self.assertNotIn("PASS", [item.status for item in results])

    def test_kernel_reads_live_value_only(self):
        host = Host({"/proc/sys/kernel/randomize_va_space": "1\n"})
        params = {"kernel.randomize_va_space": 2, "../secret": "invalid"}
        results = statuses(kernel.run(host, {"checks": {"kernel": {"parameters": params}}}))
        self.assertEqual(results, {"kernel.randomize_va_space": "WARN", "../secret": "UNKNOWN"})
        self.assertEqual(host.calls, ["/proc/sys/kernel/randomize_va_space"])

    def test_systemd_required_forbidden_and_unknown(self):
        base = ("systemctl", "show", "--no-pager", "--property=LoadState",
                "--property=ActiveState", "--")
        host = Host(commands={
            base + ("ssh.service",): output("LoadState=loaded\nActiveState=active\n"),
            base + ("rsh.socket",): output("LoadState=loaded\nActiveState=active\n"),
            base + ("rlogin.socket",): output("LoadState=not-found\nActiveState=inactive\n"),
        })
        policy = {"required": ["ssh.service", "other.service"],
                  "forbidden": ["rsh.socket", "rlogin.socket"]}
        results = services.run(host, {"checks": {"services": policy}})
        self.assertEqual([x.status for x in results], ["PASS", "UNKNOWN", "FAIL", "PASS"])

    def test_observed_service_never_overrides_enforced_policy(self):
        prefix = ("systemctl", "show", "--no-pager", "--property=LoadState",
                  "--property=ActiveState", "--")
        host = Host(commands={prefix + (name,): output("LoadState=loaded\nActiveState=inactive\n")
                              for name in ["ssh.service", "cron.service"]})
        policy = {"observed": ["ssh.service", "cron.service"], "required": ["ssh.service"],
                  "forbidden": []}
        results = services.run(host, {"checks": {"services": policy}})
        self.assertEqual([x.status for x in results], ["FAIL", "INFO"])

    def test_active_firewall_manager(self):
        host = Host(commands={("ufw", "status"): output("Status: active\n")})
        self.assertEqual(firewall.run(host, {})[0].status, "PASS")
        self.assertEqual(host.calls, [["ufw", "status"]])

    def test_firewall_manager_inactive_with_nft_filter(self):
        nft = ('{"nftables":[{"chain":{"family":"inet","table":"main","name":"input",'
               '"type":"filter","hook":"input","policy":"drop"}}]}')
        host = Host(commands={
            ("ufw", "status"): output("Status: inactive\n"),
            ("nft", "-j", "list", "ruleset"): output(nft),
        })
        finding = firewall.run(host, {})[0]
        self.assertEqual(finding.status, "INFO")
        self.assertIn("nft", finding.detail)

    def test_empty_and_truncated_firewalls(self):
        nft = ("nft", "-j", "list", "ruleset")
        empty = Host(commands={nft: output('{"nftables":[]}'),
                               ("iptables", "-S", "INPUT"): output("-P INPUT ACCEPT\n")})
        self.assertEqual(firewall.run(empty, {})[0].status, "WARN")
        partial = Host(commands={nft: output('{"nftables":[]}', truncated=True)})
        self.assertEqual(firewall.run(partial, {})[0].status, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
