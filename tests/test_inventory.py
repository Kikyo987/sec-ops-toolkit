"""Offline fixtures. Tests never contact a host or access live system logs."""

import unittest
from types import SimpleNamespace

from checks import accounts, logins, ports


def output(text, code=0, truncated=False):
    return SimpleNamespace(code=code, stdout=text, stderr="", truncated=truncated)


class Host:
    def __init__(self, files=None, commands=None):
        self.files = files or {}
        self.commands = commands or {}
        self.calls = []

    def run(self, argv):
        self.calls.append(argv)
        key = argv[-1] if argv[0] == "tail" else argv[0]
        return self.commands.get(key, output("", code=127))

    def read_text(self, path):
        if path not in self.files:
            raise OSError("unavailable")
        return self.files[path]


def by_title(findings):
    return {f.title: f for f in findings}


class PortChecks(unittest.TestCase):
    def test_tcp_udp_process_visibility_and_endpoint_deduplication(self):
        host = Host({"/etc/services": "ssh 22/tcp\ndomain 53/udp # DNS\n"}, {"ss": output(
            'tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=43,fd=3))\n'
            'tcp LISTEN 0 128 [::]:22 [::]:* users:(("systemd",pid=1,fd=3))\n'
            'udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n'
        )})
        result = by_title(ports.run(host, {}))
        self.assertEqual(len(result), 3)
        self.assertIn("sshd, systemd", result["TCP [::]:22"].detail)
        self.assertIn("unavailable", result["UDP 127.0.0.1:53"].detail)
        self.assertIn("domain", result["UDP 127.0.0.1:53"].detail)

    def test_netstat_fallback_and_partial_output(self):
        host = Host(commands={"netstat": output(
            "Active Internet connections (only servers)\n"
            "Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name\n"
            "tcp6 0 0 :::443 :::* LISTEN 123/nginx: secret\n"
            "udp 0 0 0.0.0.0:53 0.0.0.0:* 36/dns\n",
            truncated=True,
        )})
        result = by_title(ports.run(host, {}))
        self.assertEqual(result["Local listening endpoints"].status, "UNKNOWN")
        self.assertIn("nginx", result["TCP [::]:443"].detail)
        self.assertNotIn("secret", str(result))
        self.assertIn("dns", result["UDP 0.0.0.0:53"].detail)

    def test_proc_state_filter_and_endianness(self):
        host = Host({
            "/proc/net/tcp": "header\n0: 0100007F:0016 unused 0A\n1: 0100007F:1000 unused 01\n",
            "/proc/net/udp6": "header\n0: 00000000000000000000000001000000:0035 unused 07\n",
            "/proc/net/udp": "header\n", "/proc/net/tcp6": "header\n",
        }, {"od": output("  1\n")})
        result = by_title(ports.run(host, {}))
        self.assertEqual(result["Local listening endpoints"].status, "INFO")
        self.assertIn("TCP 127.0.0.1:22", result)
        self.assertIn("UDP [::1]:53", result)
        self.assertNotIn("TCP 127.0.0.1:4096", result)

    def test_missing_tools_and_procfs(self):
        self.assertEqual(ports.run(Host(), {})[0].status, "UNKNOWN")


class LoginChecks(unittest.TestCase):
    def test_ordered_fallback_sample_and_independent_counts(self):
        host = Host(commands={"/var/log/auth.log": output(
            "sshd[1]: Failed password for invalid user pat from 192.0.2.5 port 1 ssh2\n"
            "sshd[2]: Failed publickey for pat from 192.0.2.5 port 2 ssh2\n"
            "sshd[2]: pam_unix(sshd:auth): authentication failure; rhost=192.0.2.5 user=pat\n"
            "sshd[3]: Failed password for <script> from 2001:db8::1 port 3 ssh2\n"
            "sshd[4]: Accepted publickey for pat from 192.0.2.5 port 4 ssh2\n"
        )})
        cfg = {"checks": {"logins": {"max_lines": 12, "top_n": 1, "warn_at": 3}}}
        result = by_title(logins.run(host, cfg))
        self.assertEqual(host.calls[0], ["tail", "-n", "12", "--", "/var/log/secure"])
        self.assertEqual(host.calls[1][-1], "/var/log/auth.log")
        self.assertEqual(result["SSH failure records"].status, "WARN")
        self.assertIn("3 matched", result["SSH failure records"].detail)
        self.assertIn("pat (2)", result["SSH failure records"].detail)
        self.assertIn("192.0.2.5 (2)", result["SSH failure records"].detail)
        self.assertIn("1 matched", result["PAM failure records"].detail)
        self.assertNotIn("<script>", str(result))
        self.assertNotIn("2001:db8", str(result))

    def test_truncated_log_never_passes(self):
        host = Host(commands={"/a b": output("an incomplete sample", truncated=True)})
        cfg = {"checks": {"logins": {"paths": ["/a b"]}}}
        result = logins.run(host, cfg)
        self.assertEqual(len(host.calls), 1)
        self.assertEqual(result[0].status, "UNKNOWN")
        self.assertNotIn("PASS", {item.status for item in result})

    def test_empty_or_inaccessible_log(self):
        host = Host(commands={"/var/log/secure": output("")})
        self.assertEqual(logins.run(host, {})[0].status, "UNKNOWN")

    def test_oversized_log_recommends_smaller_sample(self):
        host = Host(commands={"/var/log/secure": output("", code=125, truncated=True)})
        result = logins.run(host, {})[0]
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIn("max_lines", result.recommendation)


class AccountChecks(unittest.TestCase):
    def test_privileged_accounts_groups_and_sudo_dropins(self):
        host = Host({
            "/etc/passwd": "root:x:0:0::/root:/bin/bash\nextra:x:0:42::/:/bin/false\n"
                           "dev:x:101:42::/:/bin/bash\nservice:x:101:51::/:/sbin/nologin\n",
            "/etc/group": "admin:x:42:root,dev\n",
            "/etc/sudoers": "root ALL=(ALL) ALL\n%admin ALL=(ALL:ALL) ALL\n"
                            "@includedir /etc/sudoers.d\n",
            "/etc/sudoers.d/dev": "dev ALL=(root) NOPASSWD: /bin/foo secret-arg\n",
            "/etc/sudoers.d/old.bak": "ignored ALL=(ALL) ALL\n",
        }, {
            "passwd": output("root P\nextra L\ndev NP\nservice LK\n"),
            "find": output("/etc/sudoers.d/old.bak\0/etc/sudoers.d/dev\0"),
        })
        cfg = {"checks": {"accounts": {"admin_groups": ["admin"]}}}
        result = by_title(accounts.run(host, cfg))
        self.assertEqual(result["UID 0 accounts"].status, "FAIL")
        self.assertEqual(result["Shared UID 101"].status, "WARN")
        self.assertEqual(result["Local group admin"].detail, "dev, extra, root")
        self.assertEqual(result["Accounts with empty password fields"].detail, "dev")
        self.assertIn("ALL commands", result["Sudoers grant for %admin"].detail)
        self.assertEqual(result["Sudoers grant for dev"].status, "WARN")
        self.assertNotIn("secret-arg", str(result))
        self.assertNotIn("ignored", str(result))

    def test_missing_coverage_and_empty_password(self):
        host = Host({
            "/etc/passwd": "root::0:0::/root:/bin/bash\n",
            "/etc/sudoers": "#includedir /etc/sudoers.d\n",
        })
        result = by_title(accounts.run(host, {}))
        self.assertEqual(result["UID 0 accounts"].status, "PASS")
        self.assertEqual(result["Accounts with empty password fields"].status, "FAIL")
        for title in ("Administrative groups", "Local password status", "Sudoers includes"):
            self.assertEqual(result[title].status, "UNKNOWN")

    def test_no_access_never_passes(self):
        findings = accounts.run(Host(), {})
        self.assertNotIn("PASS", {item.status for item in findings})
        self.assertEqual(by_title(findings)["Sudoers access"].status, "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
