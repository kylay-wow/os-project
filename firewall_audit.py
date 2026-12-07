import json
import os
import platform
import shutil
import subprocess


def _not_checked(explanation, recommendation):
    return {
        "name": "Firewall (UFW)",
        "status": "NOT CHECKED",
        "severity": "Medium",
        "explanation": explanation,
        "recommendation": recommendation,
    }


def _is_windows_or_wsl():
    return (
        platform.system() == "Windows"
        or "microsoft" in platform.release().lower()
    )


def _powershell_executable():
    executable = shutil.which("powershell.exe")
    if executable:
        return executable

    wsl_powershell = (
        "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    if os.path.isfile(wsl_powershell):
        return wsl_powershell
    return "powershell.exe"


def _check_windows_firewall():
    command = [
        _powershell_executable(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$ErrorActionPreference = 'Stop'; "
        "Get-NetFirewallProfile | Select-Object Name, Enabled | "
        "ConvertTo-Json -Compress",
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=15
        )
    except FileNotFoundError:
        return _not_checked(
            "PowerShell was not found, so Windows Firewall could not be queried.",
            "Run this check on Windows or in WSL with Windows interop available.",
        )
    except subprocess.TimeoutExpired:
        return _not_checked(
            "The Windows Firewall status query timed out.",
            "Check that Windows PowerShell is available and try again.",
        )

    if result.returncode != 0:
        detail = result.stderr.strip() or "PowerShell returned an error."
        return _not_checked(
            f"Unable to query Windows Firewall: {detail}",
            "Check PowerShell access to the Windows firewall profiles.",
        )

    try:
        profiles = json.loads(result.stdout)
    except json.JSONDecodeError:
        return _not_checked(
            "PowerShell returned an unrecognised Windows Firewall response.",
            "Check that Get-NetFirewallProfile is available in PowerShell.",
        )

    if isinstance(profiles, dict):
        profiles = [profiles]
    if not isinstance(profiles, list) or not profiles:
        return _not_checked(
            "PowerShell returned no Windows Firewall profiles.",
            "Check the Windows Firewall profile configuration.",
        )

    states = {}
    for profile in profiles:
        enabled = profile.get("Enabled") if isinstance(profile, dict) else None
        if isinstance(enabled, int) and not isinstance(enabled, bool) and enabled in (0, 1):
            enabled = bool(enabled)
        if (
            not isinstance(profile, dict)
            or not isinstance(profile.get("Name"), str)
            or not isinstance(enabled, bool)
        ):
            return _not_checked(
                "PowerShell returned incomplete Windows Firewall profile data.",
                "Check the Windows Firewall profile configuration.",
            )
        states[profile["Name"]] = enabled

    expected_profiles = {"Domain", "Private", "Public"}
    if not expected_profiles.issubset(states):
        return _not_checked(
            "The query did not return all Windows Firewall profiles.",
            "Check the Windows Firewall profile configuration.",
        )

    disabled = sorted(name for name, enabled in states.items() if not enabled)
    if disabled:
        return {
            "name": "Windows Defender Firewall",
            "status": "WARNING",
            "severity": "High",
            "explanation": (
                "Firewall is disabled for these profile(s): "
                f"{', '.join(disabled)}."
            ),
            "recommendation": (
                "Review and enable the required profiles in Windows Defender "
                "Firewall settings."
            ),
        }

    return {
        "name": "Windows Defender Firewall",
        "status": "PASS",
        "severity": "Low",
        "explanation": "Windows Firewall is enabled for Domain, Private, and Public profiles.",
        "recommendation": "Continue reviewing Windows Firewall settings.",
    }


def _check_ufw():
    try:
        result = subprocess.run(
            ["ufw", "status"], capture_output=True, text=True, timeout=15
        )
    except FileNotFoundError:
        return _not_checked(
            "The ufw command was not found.",
            "Run this check on Ubuntu with UFW installed.",
        )
    except subprocess.TimeoutExpired:
        return _not_checked(
            "The UFW status query timed out.",
            "Check UFW availability and try again.",
        )

    if result.returncode != 0:
        detail = result.stderr.strip() or "UFW returned an error."
        return _not_checked(
            f"Unable to check UFW status: {detail}",
            "Check permissions and UFW installation.",
        )

    output = result.stdout.lower()
    if "status: active" in output:
        return {
            "name": "Firewall (UFW)",
            "status": "PASS",
            "severity": "Low",
            "explanation": "UFW is active.",
            "recommendation": "Continue reviewing firewall rules as your system changes.",
        }

    if "status: inactive" in output:
        return {
            "name": "Firewall (UFW)",
            "status": "WARNING",
            "severity": "High",
            "explanation": "UFW is disabled.",
            "recommendation": "Review your firewall requirements and enable UFW if appropriate.",
        }

    return _not_checked(
        "UFW returned an unrecognised status.",
        "Check UFW configuration.",
    )


def check_firewall():
    if _is_windows_or_wsl():
        return [_check_windows_firewall()]
    return [_check_ufw()]
