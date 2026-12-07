"""
main.py - Runs every audit module and prints one consolidated report
Ubuntu Security Auditing Utility

Usage (on Ubuntu):
    python3 main.py                                   # audit this machine
    sudo python3 main.py                              # full access to logs and files
    python3 main.py --auth-log samples/sample_auth.log   # demo the log checks with the sample log

Each module is loaded on its own. If a module is missing or crashes, the report
shows a NOT CHECKED finding for it and the other modules still run.
"""

import argparse
import contextlib
import importlib
import io

from report import print_report

# (section title, module file, check functions to run)
APPROVED_SUDO_USERS = None  # Set to a team-approved list after it is agreed.

MODULES = [
    ("A. Users, groups & least privilege", "user_audit",
     ["check_users", "check_groups", "check_sudo_users"]),
    ("B. File permissions & access control", "permission_audit",
     ["check_permissions", "audit_permissions", "permission_audit"]),
    ("C. Authentication logs", "log_audit", ["check_logs"]),
    ("D. Firewall & integration", "firewall_audit", ["check_firewall"]),
]

STATUSES = {"PASS", "WARNING", "FAIL", "NOT CHECKED"}
SEVERITIES = {"low": "Low", "medium": "Medium", "high": "High"}


def not_checked(name, explanation, recommendation):
    return {
        "name": name,
        "status": "NOT CHECKED",
        "severity": "Low",
        "explanation": explanation,
        "recommendation": recommendation,
    }


def normalise(finding):
    """
    Convert a module's finding into the agreed format, so small differences
    between modules don't break the report. For example permission_audit.py
    returns "overall_status", "NOT_CHECKED", "HIGH" and severity None.
    """
    status = str(finding.get("status") or finding.get("overall_status") or "NOT CHECKED")
    status = status.upper().replace("_", " ")
    if status not in STATUSES:
        status = "NOT CHECKED"

    severity = SEVERITIES.get(str(finding.get("severity")).lower(), "Low")

    explanation = finding.get("explanation") or finding.get("risk") or ""
    # Keep the extra detail from permission_audit.py
    if "ownership_status" in finding and "permission_status" in finding:
        explanation += (f" (ownership: {finding['ownership_status']}, "
                        f"permissions: {finding['permission_status']})")

    return {
        "name": str(finding.get("name") or finding.get("check") or "Unnamed check"),
        "status": status,
        "severity": severity,
        "explanation": explanation,
        "recommendation": finding.get("recommendation") or "No recommendation given.",
    }


def run_module(module_name, function_names, function_kwargs=None):
    """Import one module, run its available checks and normalise their findings."""
    function_kwargs = function_kwargs or {}
    try:
        # Some modules print their results when imported; keep that out of the report.
        with contextlib.redirect_stdout(io.StringIO()):
            module = importlib.import_module(module_name)
    except ModuleNotFoundError as error:
        if error.name == module_name:
            return [not_checked(f"{module_name}.py", f"{module_name}.py is not in the project yet.",
                                "Add the module, or check the file name.")]
        return [not_checked(f"{module_name}.py", f"The module could not be loaded: {error}.",
                            "Run the auditor on Ubuntu; this module uses Linux-only libraries.")]
    except Exception as error:
        return [not_checked(f"{module_name}.py", f"The module failed to load: {error!r}.",
                            "Ask the module's owner to fix the error.")]

    functions = [(name, getattr(module, name)) for name in function_names
                 if callable(getattr(module, name, None))]
    if not functions:
        return [not_checked(f"{module_name}.py",
                            f"No check function found (expected {function_names[0]}()).",
                            f"Name the module's main function {function_names[0]}().")]

    results = []
    for function_name, function in functions:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                findings = function(**function_kwargs.get(function_name, {}))
        except Exception as error:
            results.append(not_checked(
                f"{module_name}.{function_name}",
                f"The check crashed: {error!r}.",
                "Ask the module's owner to fix the error."))
            continue

        results.extend(normalise(f) for f in (findings or []))
    return results


def main():
    parser = argparse.ArgumentParser(description="Ubuntu Security Auditing Utility (read-only)")
    parser.add_argument("--auth-log", metavar="FILE",
                        help="read this file for the log checks instead of the system logs "
                             "(e.g. samples/sample_auth.log)")
    args = parser.parse_args()

    sections = []
    for title, module_name, function_names in MODULES:
        function_kwargs = {}
        if module_name == "log_audit" and args.auth_log:
            function_kwargs["check_logs"] = {"log_file": args.auth_log}
        if module_name == "user_audit":
            function_kwargs["check_sudo_users"] = {
                "approved_users": APPROVED_SUDO_USERS
            }
        sections.append((title, run_module(module_name, function_names, function_kwargs)))

    print_report(sections)


if __name__ == "__main__":
    main()
