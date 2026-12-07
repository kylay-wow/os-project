"""
firewall_audit.py - Member D: Firewall (UFW) auditing
Ubuntu Security Auditing Utility

Checks UFW firewall status and default policies (read-only).
When run without root privileges, falls back to /etc/ufw/ufw.conf to inspect
whether UFW is configured as enabled or disabled and recommends running with
sudo to verify live status and rules.
"""

import os
import re
import shutil
import subprocess

UFW_CONF_PATH = "/etc/ufw/ufw.conf"


def _finding(name, status, severity, explanation, recommendation):
    """Build one finding in the team's agreed output format."""
    return {
        "name": name,
        "status": status,
        "severity": severity,
        "explanation": explanation,
        "recommendation": recommendation,
    }


def _find_ufw_command():
    """Return the ufw executable path, checking /usr/sbin if not in PATH."""
    found = shutil.which("ufw")
    if found:
        return found
    if os.path.exists("/usr/sbin/ufw"):
        return "/usr/sbin/ufw"
    return "ufw"


def _read_ufw_conf(conf_path=UFW_CONF_PATH):
    """Read ENABLED=yes/no from ufw.conf, or return None if unavailable."""
    try:
        with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.split("#", 1)[0].strip()
                match = re.match(r"^ENABLED\s*=\s*(yes|no)\b", stripped, re.IGNORECASE)
                if match:
                    return match.group(1).lower()
    except OSError:
        return None
    return None


def _is_root_error(detail):
    """Return True if ufw failed because root privileges are required."""
    lower = detail.lower()
    return "need to be root" in lower or "permission denied" in lower


def _check_default_policy(ufw_output):
    """Inspect the Default: policy line from 'ufw status verbose' output."""
    match = re.search(r"^Default:\s*(.+)$", ufw_output, re.MULTILINE | re.IGNORECASE)
    if not match:
        return _finding(
            "Firewall Default Policy",
            "NOT CHECKED",
            "Low",
            "Could not determine UFW default incoming policy from 'ufw status verbose'.",
            "Run 'sudo ufw status verbose' to inspect default policies.",
        )

    policy_line = match.group(1).strip()
    incoming_match = re.search(r"(\w+)\s*\(incoming\)", policy_line, re.IGNORECASE)
    if not incoming_match:
        return _finding(
            "Firewall Default Policy",
            "NOT CHECKED",
            "Low",
            f"Could not parse incoming default policy from: {policy_line}.",
            "Run 'sudo ufw status verbose' to inspect default policies.",
        )

    incoming = incoming_match.group(1).lower()
    if incoming in {"deny", "reject"}:
        return _finding(
            "Firewall Default Policy",
            "PASS",
            "Low",
            f"Default incoming policy is '{incoming}' ({policy_line}).",
            "Continue reviewing firewall rules and default policies as services change.",
        )

    return _finding(
        "Firewall Default Policy",
        "FAIL",
        "High",
        f"Default incoming policy is '{incoming}' ({policy_line}), permitting unsolicited inbound traffic.",
        "Set the default incoming policy to deny (e.g. 'sudo ufw default deny incoming').",
    )


def _handle_root_required(detail):
    """Handle non-root execution by falling back to ufw.conf when readable."""
    configured = _read_ufw_conf()
    if configured == "yes":
        return [
            _finding(
                "Firewall (UFW)",
                "PASS",
                "Low",
                "UFW is configured as enabled in /etc/ufw/ufw.conf (live status requires root privileges).",
                "Run 'sudo python3 main.py' to verify live UFW status and rules.",
            ),
            _finding(
                "Firewall Default Policy",
                "NOT CHECKED",
                "Medium",
                "Live UFW default policies cannot be checked without root privileges.",
                "Run 'sudo python3 main.py' to inspect default policies and active rules.",
            ),
        ]

    if configured == "no":
        return [
            _finding(
                "Firewall (UFW)",
                "WARNING",
                "High",
                "UFW is configured as disabled in /etc/ufw/ufw.conf (live status requires root privileges).",
                "Enable UFW if appropriate ('sudo ufw enable') and run 'sudo python3 main.py' to verify.",
            )
        ]

    return [
        _finding(
            "Firewall (UFW)",
            "NOT CHECKED",
            "Medium",
            f"Unable to check UFW status without root privileges ({detail}).",
            "Re-run the audit with root privileges: sudo python3 main.py",
        )
    ]


def _check_ufw():
    """Query UFW status and default policies, returning a list of findings."""
    cmd = [_find_ufw_command(), "status", "verbose"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except FileNotFoundError:
        return [
            _finding(
                "Firewall (UFW)",
                "NOT CHECKED",
                "Medium",
                "The ufw command was not found.",
                "Run this check on Ubuntu with UFW installed.",
            )
        ]
    except subprocess.TimeoutExpired:
        return [
            _finding(
                "Firewall (UFW)",
                "NOT CHECKED",
                "Medium",
                "The UFW status query timed out.",
                "Check UFW availability and try again.",
            )
        ]

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "UFW returned an error."
        if _is_root_error(detail):
            return _handle_root_required(detail)
        return [
            _finding(
                "Firewall (UFW)",
                "NOT CHECKED",
                "Medium",
                f"Unable to check UFW status: {detail}",
                "Check UFW installation and service status.",
            )
        ]

    output_lower = result.stdout.lower()
    if "status: active" in output_lower:
        return [
            _finding(
                "Firewall (UFW)",
                "PASS",
                "Low",
                "UFW is active.",
                "Continue reviewing firewall rules as your system changes.",
            ),
            _check_default_policy(result.stdout),
        ]

    if "status: inactive" in output_lower:
        return [
            _finding(
                "Firewall (UFW)",
                "WARNING",
                "High",
                "UFW is disabled (Status: inactive).",
                "Review your firewall requirements and enable UFW if appropriate (e.g. 'sudo ufw enable').",
            )
        ]

    return [
        _finding(
            "Firewall (UFW)",
            "NOT CHECKED",
            "Medium",
            "UFW returned an unrecognised status.",
            "Check UFW configuration with 'sudo ufw status verbose'.",
        )
    ]


def check_firewall():
    """Run firewall checks and return findings in the agreed format."""
    return _check_ufw()


if __name__ == "__main__":
    from report import print_report

    print_report([("D. Firewall & integration", check_firewall())])
