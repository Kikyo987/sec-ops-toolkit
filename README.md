# sec-ops-toolkit

Run Linux security checks on the local machine or on authorized hosts over SSH. One invocation produces a consolidated Markdown report and a standalone HTML report with links to the evidence. Checks read system state. The toolkit writes reports and explicitly requested integrity baselines on the controller.

[Example HTML report](examples/sample-report.html) · [Example Markdown report](examples/sample-report.md) · [Local configuration](config.yaml) · [SSH configuration](examples/config-ssh.yaml)

## Quick start

Use a Linux controller with Python 3.9 or later, `venv` and `pip`. Run these commands from the unpacked project directory.

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
./bin/sec-ops --check all
```

The shipped [config.yaml](config.yaml) selects only `localhost`. Open the printed HTML path in a browser or read the Markdown file in `reports/`. If your archive utility dropped executable permissions, run `chmod +x bin/sec-ops` or use `python3 bin/sec-ops`.

**On the first run**, file integrity shows `UNKNOWN` and lists the current hashes for readable files. Verify the files against a trusted source before establishing a baseline. Other checks run immediately. The toolkit never runs sudo automatically. Use an authorized account with the read access your audit needs.

## What gets checked

| Check | Evidence and interpretation |
| --- | --- |
| `ssh` | Reads global settings from `sshd -T`. Reviews root login, empty passwords, password authentication and maximum attempts. The fallback reads explicit settings up to the first `Include` or `Match` and flags incomplete coverage. Conditional rules need separate review. |
| `password` | Checks age and warning defaults in `/etc/login.defs` and the declared `minlen` in `/etc/security/pwquality.conf`. Existing accounts, PAM options and drop-ins can differ. |
| `firewall` | Checks UFW and firewalld status, then looks for input rules or a drop policy in nftables and iptables. A running manager gives no assurance about rule effectiveness. |
| `services` | Queries systemd load and runtime state for required, forbidden and observed units. Observed units are informational. Required and forbidden lists take precedence. |
| `kernel` | Compares live values in `/proc/sys` with the configured integer values. The shipped settings cover ASLR, redirects and IPv4 source routing. |
| `ports` | Lists TCP listeners and unconnected UDP bindings via `ss`, `netstat` or `/proc/net`. Shows process names when visible and conventional port names from `/etc/services`. No network probes are sent. External reachability and application versions remain unverified. |
| `logins` | Reads the last 10,000 lines of the first readable, nonempty file in the configured order, starting with `/var/log/secure` and then `/var/log/auth.log`. Counts SSH failures and PAM authentication failures separately, with top users and source IPs. Both may describe the same attempt. |
| `accounts` | Reviews local UID 0 accounts, duplicate UIDs, interactive shells, empty password fields, `passwd -S -a` status and primary or supplementary admin group members. Flags common broad and passwordless sudoers rules. |
| `integrity` | Compares file SHA-256, mode, UID and GID with a per-target JSON baseline on the controller. Reports changes, missing files, omitted paths and unreadable evidence. |

The sudoers check covers common local grants in `/etc/sudoers` and up to 64 regular drop-ins when `/etc/sudoers.d` is explicitly included. Verify effective privileges separately for aliases, negations, host-specific rules, rule ordering, custom includes and directory services.

## CLI examples

```bash
./bin/sec-ops --help
./bin/sec-ops --list-checks
./bin/sec-ops --check ssh
./bin/sec-ops --check ssh,ports --check logins --format markdown
./bin/sec-ops --check accounts,services --target localhost --format html
./bin/sec-ops --config config.yaml --check all --output-dir ./daily --strict
```

| Option | Behavior |
| --- | --- |
| `-c FILE`, `--config FILE` | Defaults to the project's `config.yaml` regardless of the current directory. |
| `--check NAME` | Defaults to `all`. Repeat the flag or supply comma-separated names. |
| `--target NAME` | Select a configured name. Repeat for multiple targets. Omitting it selects every configured target in file order. |
| `--format both\|markdown\|html` | Defaults to both formats. HTML includes all styles and works offline. |
| `--output-dir DIR` | Overrides the report directory. Relative CLI paths start in the current directory. |
| `--init-baseline` | Creates new integrity baselines for the selected targets and exits without producing a report. |
| `--strict` | Returns exit code 1 when any finding is `FAIL`, `WARN` or `UNKNOWN`. |

### Example output

The bundled demo uses a synthetic SSH host with a changed hosts file, elevated login failure counts and example policy deviations. The 42 findings come from nine checks. Output paths vary with the controller and run time.

```text
[demo-web-01] FAIL=1  WARN=4  UNKNOWN=0  PASS=20  INFO=17
MARKDOWN  /srv/sec-ops-toolkit/reports/sec-ops-20261226T084533.402608Z.md
HTML  /srv/sec-ops-toolkit/reports/sec-ops-20261226T084533.402608Z.html
```

| Status | How to interpret it |
| --- | --- |
| FAIL | A configured requirement failed or a monitored file changed. Investigate the evidence. |
| WARN | A policy deviation, threshold or privilege warrants review. |
| UNKNOWN | Evidence was missing, inaccessible, incomplete or ambiguous. |
| PASS | The specific observation met the configured expectation. |
| INFO | An inventory item, scope note or other observation. |

A completed audit returns **0** by default, including when it reports findings. Strict mode enables **1** for flagged results. **2** indicates invalid arguments or configuration, connection failure, an unexpected check error, a baseline creation failure or a write error. The toolkit continues with other targets after a connection failure and includes the error in the available report. Interrupting a running check returns **130**.

## Configuration

Start with `cp config.yaml config.local.yaml` and use `--config config.local.yaml`. Configuration files are trusted operator input. Keep SSH keys, reports and baselines in locations controlled by the audit account. Controller paths in YAML are relative to that YAML file and support `~`. Paths for target logs and monitored files must be absolute.

All selected targets share one policy. Use separate YAML files for hosts with different roles. Omitting a check section applies its built-in settings. Use `--check` to limit the run. Edit the existing `checks` mapping for your environment. The following excerpt requires an SSH service, applies a lower login warning threshold and adds a file to monitor.

```yaml
checks:
  services:
    required: [ssh.service]
    observed: [cron.service, rsyslog.service]
    forbidden: [telnet.socket, rsh.socket, rlogin.socket]
  logins:
    paths: [/var/log/secure, /var/log/auth.log]
    max_lines: 5000
    top_n: 5
    warn_at: 5
  integrity:
    files: [/etc/passwd, /etc/group, /etc/hosts, /etc/ssh/sshd_config]
```

Choose unit names appropriate for the distribution, such as `sshd.service` where applicable. Quote SSH policy strings such as `"no"` and `"yes"` in YAML. The login threshold applies separately to each record type within the sampled lines. Rotated logs and the systemd journal are outside this sample. A journal-only system can use an authorized text export with a configured path.

### Establish and verify file integrity

After verifying the host and file list, create the baseline once and then run comparisons.

```bash
./bin/sec-ops --init-baseline --target localhost
./bin/sec-ops --check integrity --target localhost --strict
./bin/sec-ops --check all
```

- Initialization writes `baselines/localhost.json` only if every configured file can be hashed. It refuses to overwrite a file. Each target succeeds or fails independently.
- The target runs GNU `stat` and `sha256sum`. Checks follow symlinks to regular files and compare metadata before and after hashing. The baseline excludes file contents, ACLs, extended attributes and the link text itself.
- A normal audit never updates the baseline. After an approved change, verify the new state and archive the old JSON in protected storage before initializing again. Changing `baseline_dir` also lets you keep separate baseline generations.
- Protect the controller and retain an independent trusted copy. A compromised target can supply misleading command output. Keep different controllers' local baselines separate even if they both use the name `localhost`.

### Authorized SSH targets

Edit a copy of [examples/config-ssh.yaml](examples/config-ssh.yaml) in the same directory. Replace the example address, user and key paths. Verify the server's host key against your trusted inventory and provision it in the controller's known-hosts file first. For a nondefault port, use a known-hosts entry for `[host]:port`.

```bash
cp examples/config-ssh.yaml examples/config.local.yaml
# Edit examples/config.local.yaml before executing the next commands.
./bin/sec-ops -c examples/config.local.yaml --target web-01 --check ssh,ports
./bin/sec-ops -c examples/config.local.yaml --target web-01 --check all
```

Use the same `-c` and `--target` options for `--init-baseline` after verification. The SSH baseline includes the configured name, host, port and user.

The controller uses OpenSSH in batch mode with strict host-key checking and a temporary connection socket. It ignores SSH client configuration files, disables agent forwarding and uses the explicit host and port. Load encrypted keys into your local SSH agent first. Omit `identity_file` to use default keys or an agent. YAML has no password field. Remote hosts need a POSIX-compatible login shell, `/usr/bin/env`, Linux utilities and read access to the selected evidence. No Python package is installed on the remote host.

## Operations and troubleshooting

- **Missing evidence** — Check read permissions and the target's tools. Minimal containers may lack systemd, OpenSSH server, authentication logs or firewall tools. The default command search path is `/usr/sbin:/usr/bin:/sbin:/bin`.
- **Large outputs** — The controller caps each command stream at 4 MiB. Reduce `checks.logins.max_lines` if a sample exceeds the limit. The `timeout` setting is per command, defaults to 15 seconds and accepts 1–600 seconds.
- **Sensitive data** — The controller processes selected configuration text and sampled log lines in memory. Reports can include usernames, source IPs, listener addresses, paths and file digests. Keep them private. Report and baseline files use owner-only permissions and atomic creation on a filesystem supporting hard links.
- **Automation** — Run `.venv/bin/python bin/sec-ops --check all --strict` from the checkout without activating the environment. Capture the printed report paths and handle exit codes 1 and 2 separately.

## Project layout and tests

```text
bin/sec-ops       Executable CLI
checks/           Nine independent Linux checks
lib/              Configuration, transport, models, orchestration, storage and rendering
config.yaml       Local example and policy settings
requirements.txt  Python dependency
baselines/        Controller-side integrity references
reports/          Timestamped Markdown and HTML outputs
examples/         SSH configuration and synthetic reports
tests/            Offline unit tests and temporary-file integration tests
```

Run the test suite from the project root with the virtual environment active. It uses local temporary files and mocked SSH responses and needs no remote host or elevated privileges.

```bash
python3 -B -m unittest discover -s tests -v
```
