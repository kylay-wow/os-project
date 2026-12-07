import subprocess


def _not_checked(explanation, recommendation):
    return {
        "name": "Firewall (UFW)",
        "status": "NOT CHECKED",
        "severity": "Medium",
        "explanation": explanation,
        "recommendation": recommendation,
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
    return [_check_ufw()]
