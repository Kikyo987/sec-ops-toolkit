# Sec Ops Toolkit — Linux security report

Generated 2026-12-26T08:45:33+00:00

1 target · 9 checks · 42 findings

| FAIL | WARN | UNKNOWN | PASS | INFO |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 4 | 0 | 20 | 17 |

UNKNOWN means evidence was incomplete. INFO records observations for review.

## Review first

| Status | Target | Check | Finding |
| --- | --- | --- | --- |
| FAIL | demo-web-01 | File integrity | /etc/hosts |
| WARN | demo-web-01 | SSH configuration | MaxAuthTries |
| WARN | demo-web-01 | Kernel parameters | net.ipv4.conf.all.send\_redirects |
| WARN | demo-web-01 | Failed logins | SSH failure records |
| WARN | demo-web-01 | Accounts and sudo | Sudoers grant for ops |

## demo-web-01 · SSH

### SSH configuration

**PASS** · **PermitRootLogin**

**Evidence** · no (expected one of no, prohibit-password, without-password) · global settings from sshd -T

**PASS** · **PermitEmptyPasswords**

**Evidence** · no (expected no) · global settings from sshd -T

**PASS** · **PasswordAuthentication**

**Evidence** · no (expected no) · global settings from sshd -T

**WARN** · **MaxAuthTries**

**Evidence** · 6 (expected 1 to 4) · global settings from sshd -T

**Next step** · Review the SSH policy and verify alternate access before changing it.

### Password policy

**INFO** · **Password policy scope**

**Evidence** · login.defs specifies new account defaults. The pwquality main file is checked separately. PAM enforcement, drop-ins and existing account settings may differ.

**PASS** · **PASS\_MAX\_DAYS**

**Evidence** · 90 (expected 1 to 90, /etc/login.defs)

**PASS** · **PASS\_MIN\_DAYS**

**Evidence** · 1 (expected at least 1, /etc/login.defs)

**PASS** · **PASS\_WARN\_AGE**

**Evidence** · 7 (expected at least 7, /etc/login.defs)

**PASS** · **minlen**

**Evidence** · 12 (expected at least 12, /etc/security/pwquality.conf)

### Firewall

**PASS** · **UFW state**

**Evidence** · Active. Rule coverage was not evaluated.

### Critical services

**PASS** · **ssh.service (required)**

**Evidence** · LoadState=loaded, ActiveState=active

**PASS** · **nginx.service (required)**

**Evidence** · LoadState=loaded, ActiveState=active

**PASS** · **telnet.socket (forbidden)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**PASS** · **rsh.socket (forbidden)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**PASS** · **rlogin.socket (forbidden)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**INFO** · **sshd.service (observed)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**INFO** · **cron.service (observed)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**INFO** · **crond.service (observed)**

**Evidence** · LoadState=not-found, ActiveState=inactive

**INFO** · **rsyslog.service (observed)**

**Evidence** · LoadState=not-found, ActiveState=inactive

### Kernel parameters

**PASS** · **kernel.randomize\_va\_space**

**Evidence** · 2 (expected 2)

**PASS** · **net.ipv4.conf.all.accept\_redirects**

**Evidence** · 0 (expected 0)

**PASS** · **net.ipv4.conf.all.accept\_source\_route**

**Evidence** · 0 (expected 0)

**WARN** · **net.ipv4.conf.all.send\_redirects**

**Evidence** · 1 (expected 0)

**Next step** · Review the runtime value and persistent sysctl configuration for this host.

### Listening sockets

**INFO** · **Local listening endpoints**

**Evidence** · 3 TCP listeners and UDP bindings in total from ss. Process names visible for 3. External reachability is untested.

**Next step** · Review bindings against the host's intended role.

**INFO** · **TCP 0.0.0.0:22**

**Evidence** · Processes — sshd. Port name from /etc/services — ssh.

**INFO** · **TCP \[::\]:443**

**Evidence** · Processes — nginx. Port name from /etc/services — https.

**INFO** · **UDP 127.0.0.53:53**

**Evidence** · Processes — systemd-resolve. Port name from /etc/services — domain.

### Failed logins

**INFO** · **Authentication log sample**

**Evidence** · Read 14 lines from /var/log/auth.log with a limit of 10000 lines. SSH and PAM records can describe the same attempt. Counts are separate.

**WARN** · **SSH failure records**

**Evidence** · 12 matched in sample (warning threshold 10). Most frequent source IPs — 192.0.2.45 (12). Most frequent users — deploy (12).

**Next step** · Review the log on the host for repeated failures.

**INFO** · **PAM failure records**

**Evidence** · 1 matched in sample (warning threshold 10). Most frequent source IPs — 192.0.2.45 (1). Most frequent users — deploy (1).

### Accounts and sudo

**PASS** · **UID 0 accounts**

**Evidence** · root

**INFO** · **Accounts with potentially interactive shells**

**Evidence** · ops, root

**Next step** · Verify the need for each shell. Account locks and remote access rules apply separately.

**PASS** · **Local password status**

**Evidence** · No empty password fields detected.

**INFO** · **Local group sudo**

**Evidence** · ops

**Next step** · Confirm each member needs these privileges. Group membership alone does not imply sudo access.

**INFO** · **Local group wheel**

**Evidence** · No matching entry in /etc/group.

**Next step** · Confirm each member needs these privileges. Group membership alone does not imply sudo access.

**INFO** · **Sudoers review scope**

**Evidence** · Static review of common local grants. Aliases, negations, rule order, host matching and external policies require separate verification.

**INFO** · **Sudoers grant for root**

**Evidence** · /etc/sudoers (logical line 1) — ALL commands.

**INFO** · **Sudoers grant for %sudo**

**Evidence** · /etc/sudoers (logical line 2) — ALL commands.

**WARN** · **Sudoers grant for ops**

**Evidence** · /etc/sudoers.d/ops (logical line 1) — command specification, NOPASSWD.

**Next step** · Review whether this broad or passwordless rule is needed.

### File integrity

**PASS** · **/etc/passwd**

**Evidence** · SHA-256, mode, UID and GID match the baseline.

**PASS** · **/etc/group**

**Evidence** · SHA-256, mode, UID and GID match the baseline.

**FAIL** · **/etc/hosts**

**Evidence** · Changed content (SHA-256).

**Next step** · Check the change record and compare against a trusted copy.
