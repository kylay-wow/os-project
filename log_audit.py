"""
log_audit.py - Member C: Authentication log auditing
Ubuntu Security Auditing Utility

Reads Ubuntu's authentication logs (read-only) and reports:
  1. Which log source could be read
  2. Total failed login attempts in the last LOOKBACK_HOURS
  3. Accounts targeted by repeated failed logins
  4. Remote hosts with repeated failed SSH logins
  5. Attempts to use sudo by users who are not allowed to

Every check returns a finding in the team's agreed format:
    {"name", "status", "severity", "explanation", "recommendation"}
Status is one of PASS / WARNING / FAIL / NOT CHECKED.

Log sources, tried in order:
  1. /var/log/auth.log (+ auth.log.1)   written by rsyslog
  2. journalctl (auth + authpriv facilities)   systemd journal
If neither can be read, the checks return NOT CHECKED instead of failing.
"""

import argparse
import os
import re
import subprocess
from collections import Counter
from datetime import datetime, timedelta

# ---------------------------------------------------------------------------
# Team-agreed rules (change these if the team agrees different thresholds)
# ---------------------------------------------------------------------------
LOOKBACK_HOURS = 24          # only count events from the last 24 hours
WARNING_THRESHOLD = 5        # total failures >= 5  -> WARNING
FAIL_THRESHOLD = 10          # total failures >= 10 -> FAIL
PER_TARGET_THRESHOLD = 5     # failures against one account / from one host

AUTH_LOG_FILES = ["/var/log/auth.log.1", "/var/log/auth.log"]   # oldest first

# ---------------------------------------------------------------------------
# Patterns for failed authentication events
# ---------------------------------------------------------------------------
# sshd: "Failed password for root from 192.168.56.10 port 51022 ssh2"
#       "Failed password for invalid user admin from 192.168.56.10 port ..."
# OpenSSH 9.8+ (Ubuntu 24.10 and later) logs these as "sshd-session[pid]" instead.
SSH_FAILED = re.compile(
    r"sshd(?:-session)?\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")

# PAM (login, su, sudo, desktop login ...):
# "pam_unix(su:auth): authentication failure; logname=charmine uid=1000 ... user=root"
PAM_FAILED = re.compile(r"pam_unix\(([^:)]+):auth\): authentication failure")
PAM_USER = re.compile(r"\buser=(\S+)")

# sudo by a user who has no sudo rights:
# "sudo:  audittest : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/audittest ; ..."
NOT_IN_SUDOERS = re.compile(r"sudo(?:\[\d+\])?:\s+(\S+)\s*:\s*user NOT in sudoers")

# Timestamps: traditional syslog "Dec  3 01:45:12" or ISO "2026-12-03T01:45:12.123456+09:00"
TS_SYSLOG = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})")
TS_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def make_finding(name, status, severity, explanation, recommendation):
    """Build one finding in the team's agreed output format."""
    return {
        "name": name,
        "status": status,
        "severity": severity,
        "explanation": explanation,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# Reading the logs
# ---------------------------------------------------------------------------
def parse_timestamp(line, now):
    """Return the line's time as a local naive datetime, or None if there isn't one."""
    m = TS_ISO.match(line)
    if m:
        base, frac, tz = m.group(1), m.group(2) or "", m.group(3) or ""
        if frac:                                   # fromisoformat wants 6 digits
            frac = "." + (frac[1:] + "000000")[:6]
        if tz == "Z":
            tz = "+00:00"
        elif tz and ":" not in tz:                 # +0900 -> +09:00
            tz = tz[:3] + ":" + tz[3:]
        try:
            dt = datetime.fromisoformat(base + frac + tz)
        except ValueError:                         # malformed timestamp: skip the line
            return None
        if dt.tzinfo is not None:
            dt = dt.astimezone().replace(tzinfo=None)
        return dt

    m = TS_SYSLOG.match(line)
    if m and m.group(1) in MONTHS:
        try:
            dt = datetime(now.year, MONTHS[m.group(1)], int(m.group(2)),
                          int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except ValueError:                         # e.g. "Feb 30"
            return None
        if dt > now + timedelta(days=1):           # e.g. a December line read in January
            dt = dt.replace(year=now.year - 1)
        return dt
    return None


def read_log_files(paths, since=None):
    """
    Read log files that exist. Returns (lines, files_read, permission_denied).
    If `since` is given, only lines at or after that time are kept.
    """
    lines, files_read, denied = [], [], []
    now = datetime.now()
    for path in paths:
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", errors="replace") as f:
                for line in f:
                    if since is not None:
                        ts = parse_timestamp(line, now)
                        if ts is None or ts < since:
                            continue
                    lines.append(line.rstrip("\n"))
            files_read.append(path)
        except PermissionError:
            denied.append(path)
    return lines, files_read, denied


def read_journal(hours):
    """
    Read auth/authpriv messages from the systemd journal.
    Returns (lines, limited_access) or (None, reason) if journalctl can't be used.
    """
    cmd = ["journalctl", "--no-pager", "-o", "short-iso",
           "--since", f"{hours} hours ago",
           "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]    # 4 = auth, 10 = authpriv
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return None, "journalctl is not installed"
    except subprocess.TimeoutExpired:
        return None, "journalctl took too long to respond"

    if result.returncode != 0:
        return None, (result.stderr.strip() or "journalctl returned an error")

    limited = "not seeing messages" in result.stderr.lower()
    lines = [l for l in result.stdout.splitlines() if l and not l.startswith("-- ")]
    return lines, limited


def collect_auth_lines(log_file=None):
    """
    Decide which log source to use and return:
      (lines, source_description, problem)
    `problem` is None when a source was read normally, a string for limited access,
    and lines is None when no source could be read at all.
    """
    # Testing / demo mode: read one file, no time window
    if log_file:
        lines, read, denied = read_log_files([log_file])
        if read:
            return lines, f"{log_file} (whole file, test mode)", None
        reason = "permission denied" if denied else "file not found"
        return None, log_file, reason

    since = datetime.now() - timedelta(hours=LOOKBACK_HOURS)

    # 1. Traditional log files
    lines, read, denied = read_log_files(AUTH_LOG_FILES, since)
    if read:
        problem = (f"permission was denied for {', '.join(denied)}, so some events may be missing"
                   if denied else None)
        return lines, ", ".join(read), problem

    # 2. systemd journal
    journal_lines, info = read_journal(LOOKBACK_HOURS)
    if journal_lines is not None:
        problem = ("journal access is limited, so some events may be missing"
                   if info is True else None)
        return journal_lines, "systemd journal (journalctl)", problem

    # 3. Nothing readable
    if denied:
        reason = f"permission denied for {', '.join(denied)}; journalctl: {info}"
    else:
        reason = f"no auth.log found; journalctl: {info}"
    return None, "none", reason


# ---------------------------------------------------------------------------
# Analysing the lines
# ---------------------------------------------------------------------------
def analyse(lines):
    """Count failed logins, targeted accounts, attacking hosts and sudo misuse."""
    failures = 0
    by_account = Counter()
    by_host = Counter()
    by_service = Counter()
    not_in_sudoers = Counter()

    for line in lines:
        ssh = SSH_FAILED.search(line)
        if ssh:
            failures += 1
            by_account[ssh.group(1)] += 1
            by_host[ssh.group(2)] += 1
            by_service["ssh"] += 1
            continue

        pam = PAM_FAILED.search(line)
        if pam:
            service = pam.group(1)
            if service == "sshd":
                continue        # already counted from the sshd "Failed password" line
            failures += 1
            user = PAM_USER.search(line)
            by_account[user.group(1) if user else "unknown"] += 1
            by_service[service] += 1
            continue

        sudo = NOT_IN_SUDOERS.search(line)
        if sudo:
            not_in_sudoers[sudo.group(1)] += 1

    return {
        "failures": failures,
        "by_account": by_account,
        "by_host": by_host,
        "by_service": by_service,
        "not_in_sudoers": not_in_sudoers,
    }


def describe(counter):
    """Counter -> 'root (6), admin (3)'"""
    return ", ".join(f"{k} ({v})" for k, v in counter.most_common())


# ---------------------------------------------------------------------------
# Main entry point used by main.py
# ---------------------------------------------------------------------------
def check_logs(log_file=None):
    findings = []
    window = "the whole test file" if log_file else f"the last {LOOKBACK_HOURS} hours"

    lines, source, problem = collect_auth_lines(log_file)

    # ---- Check 1: log source ------------------------------------------------
    if lines is None:
        findings.append(make_finding(
            "Authentication Log Source", "NOT CHECKED", "Medium",
            f"No authentication log could be read ({problem}). "
            "The failed-login checks below could not be completed.",
            "Run the auditor with sudo, or add the auditing user to the 'adm' group "
            "(sudo usermod -aG adm <user>) so it can read /var/log/auth.log, "
            "or to 'systemd-journal' to read the journal. Log out and back in afterwards."))
        for name in ["Failed Login Attempts", "Repeatedly Targeted Accounts",
                     "Repeated SSH Failures by Host", "Unauthorised sudo Attempts"]:
            findings.append(make_finding(
                name, "NOT CHECKED", "Low",
                "Skipped because no authentication log source was available.",
                "Fix log access first (see 'Authentication Log Source')."))
        return findings

    if problem:
        findings.append(make_finding(
            "Authentication Log Source", "WARNING", "Low",
            f"Read {source}, but {problem}.",
            "Run the auditor with sudo for complete results."))
    else:
        findings.append(make_finding(
            "Authentication Log Source", "PASS", "Low",
            f"Authentication events were read from {source}.",
            "No action required."))

    result = analyse(lines)
    total = result["failures"]

    # ---- Check 2: total failed logins --------------------------------------
    services = describe(result["by_service"]) or "none"
    if total >= FAIL_THRESHOLD:
        status, severity = "FAIL", "High"
        rec = ("Review the log for the source of these attempts. Use strong passwords, "
               "disable password login for SSH if it is not needed, and consider fail2ban "
               "to block repeated attempts.")
    elif total >= WARNING_THRESHOLD:
        status, severity = "WARNING", "Medium"
        rec = ("Check whether these attempts were typing mistakes by known users "
               "or attempts by someone else.")
    else:
        status, severity = "PASS", "Low"
        rec = "No action required."
    findings.append(make_finding(
        "Failed Login Attempts", status, severity,
        f"{total} failed login attempt(s) in {window} "
        f"(thresholds: WARNING >= {WARNING_THRESHOLD}, FAIL >= {FAIL_THRESHOLD}). "
        f"By service: {services}.",
        rec))

    # ---- Check 3: accounts targeted repeatedly -----------------------------
    targeted = {u: n for u, n in result["by_account"].items() if n >= PER_TARGET_THRESHOLD}
    if targeted:
        names = describe(Counter(targeted))
        privileged = "root" in targeted
        findings.append(make_finding(
            "Repeatedly Targeted Accounts", "WARNING", "High" if privileged else "Medium",
            f"These accounts had {PER_TARGET_THRESHOLD} or more failed logins: {names}. "
            "Repeated failures against one account can indicate password guessing.",
            "Confirm with the account owner, change the password if it may be known, "
            "and lock the account if it is not in use (sudo passwd -l <user>)."))
    else:
        findings.append(make_finding(
            "Repeatedly Targeted Accounts", "PASS", "Low",
            f"No account had {PER_TARGET_THRESHOLD} or more failed logins in {window}.",
            "No action required."))

    # ---- Check 4: remote hosts with repeated SSH failures ------------------
    hosts = {h: n for h, n in result["by_host"].items() if n >= PER_TARGET_THRESHOLD}
    if hosts:
        findings.append(make_finding(
            "Repeated SSH Failures by Host", "WARNING", "High",
            f"These remote addresses failed SSH login {PER_TARGET_THRESHOLD} or more times: "
            f"{describe(Counter(hosts))}. This pattern matches a brute-force attempt.",
            "Block the address with UFW (sudo ufw deny from <address>) if it is not trusted, "
            "and consider key-based SSH login only."))
    elif result["by_service"].get("ssh"):
        findings.append(make_finding(
            "Repeated SSH Failures by Host", "PASS", "Low",
            f"SSH failures were seen, but no single address reached {PER_TARGET_THRESHOLD}.",
            "No action required."))
    else:
        findings.append(make_finding(
            "Repeated SSH Failures by Host", "PASS", "Low",
            f"No failed SSH logins in {window}.",
            "No action required."))

    # ---- Check 5: sudo by users without permission --------------------------
    misuse = result["not_in_sudoers"]
    if misuse:
        findings.append(make_finding(
            "Unauthorised sudo Attempts", "WARNING", "Medium",
            f"Users not allowed to use sudo tried to run it: {describe(misuse)}. "
            "This may be a mistake or an attempt to gain administrator rights.",
            "Ask the user why they needed sudo. Only add them to the sudo group if "
            "administrator access is genuinely required (least privilege)."))
    else:
        findings.append(make_finding(
            "Unauthorised sudo Attempts", "PASS", "Low",
            f"No sudo attempts by unauthorised users in {window}.",
            "No action required."))

    return findings


# ---------------------------------------------------------------------------
# Run this module on its own for testing:
#   python3 log_audit.py                       (reads the real system logs)
#   sudo python3 log_audit.py                  (full access to all logs)
#   python3 log_audit.py --file samples/sample_auth.log  (test with the sample log)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Authentication log audit (Member C)")
    parser.add_argument("--file", help="read this log file instead of the system logs")
    args = parser.parse_args()

    print("=" * 60)
    print(" AUTHENTICATION LOG AUDIT")
    print("=" * 60)
    for f in check_logs(args.file):
        print(f"\n[{f['status']}] {f['name']}  (Severity: {f['severity']})")
        print(f"  Explanation   : {f['explanation']}")
        print(f"  Recommendation: {f['recommendation']}")
    print()
