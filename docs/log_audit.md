# log_audit.py — Authentication Log Audit (Member C)

Read-only module. It never changes logs or system settings.

## Files

| File | Purpose |
|---|---|
| `log_audit.py` | The module. `check_logs()` is the entry point for `main.py`. |
| `samples/sample_auth.log` | Made-up auth log for demos and testing on any machine (`--file`). |
| `docs/log_audit.md` | This document. |

## What it checks

| Check | PASS | WARNING / FAIL | NOT CHECKED |
|---|---|---|---|
| Authentication Log Source | auth.log or the journal was read | WARNING if access was only partial | No log could be read |
| Failed Login Attempts (last 24 h) | fewer than 5 | WARNING at 5+, FAIL at 10+ | No log |
| Repeatedly Targeted Accounts | no account with 5+ failures | WARNING (High severity if `root`) | No log |
| Repeated SSH Failures by Host | no address with 5+ failures | WARNING (possible brute force) | No log |
| Unauthorised sudo Attempts | none | WARNING (least-privilege link to Member A) | No log |

Thresholds are constants at the top of the file (`LOOKBACK_HOURS`, `WARNING_THRESHOLD`,
`FAIL_THRESHOLD`, `PER_TARGET_THRESHOLD`). Change them there if the team agrees different values.

## Log sources (handled automatically)

1. `/var/log/auth.log` and `/var/log/auth.log.1` (rsyslog)
2. If those don't exist or can't be read: `journalctl` (auth + authpriv facilities)
3. If neither works: every check returns **NOT CHECKED** with a fix, instead of crashing.

If only part of a source could be read (one auth.log file denied, or the journal hides other
users' messages), the source check is a **WARNING** and the other checks still run.

`/var/log/auth.log` is readable by root and the `adm` group. The first user created on Ubuntu
is usually in `adm`. Check with `groups`. Otherwise run with `sudo`.

## How each failure is counted

- SSH: `Failed password for <user> from <ip>` lines (from `sshd`, or `sshd-session` on Ubuntu 24.10+)
- su, sudo, console and desktop login: `pam_unix(<service>:auth): authentication failure` lines
- The PAM line that sshd also writes is skipped, so one SSH attempt isn't counted twice
- `user NOT in sudoers` lines are counted separately as unauthorised sudo attempts

## Integration with main.py

```python
from log_audit import check_logs
results += check_logs()
```

`check_logs()` returns a list of findings in the agreed format:
`{"name", "status", "severity", "explanation", "recommendation"}`.

## Running it on its own

```bash
python3 log_audit.py                         # real logs, last 24 hours
sudo python3 log_audit.py                    # full log access
python3 log_audit.py --file samples/sample_auth.log   # demo with the sample log (whole file)
python3 main.py --auth-log samples/sample_auth.log    # same demo inside the full report
```

The sample log should give: FAIL (10 failures), WARNING root targeted (6),
WARNING host 192.168.56.10 (7), WARNING audittest not in sudoers (2).

## Controlled test on your VM (use test accounts only)

```bash
# 1. Create a disposable account with NO sudo rights
sudo adduser audittest

# 2. Failed su attempts: enter a wrong password each time (repeat 5+ times)
su root

# 3. Unauthorised sudo: log in as the test account and try sudo
su - audittest
sudo ls /root          # enter audittest's password -> "audittest is not in the sudoers file"
exit

# 4. Run the audit
python3 log_audit.py

# 5. Clean up afterwards
sudo deluser --remove-home audittest
```

Expected: Failed Login Attempts becomes WARNING (5+) or FAIL (10+), root shows as a
repeatedly targeted account, and audittest appears under Unauthorised sudo Attempts.

Note: on Ubuntu the root account is locked by default, so `su root` always fails. That's
fine for this test, because each attempt is still logged as a failed authentication.
