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

# (section title, module file, function names to try in order)
# The first name in each list is the one agreed in the team plan.
MODULES = [
    ("A. Users, groups & least privilege", "user_audit", ["check_users"]),
    ("B. File permissions & access control", "permission_audit",
     ["check_permissions", "audit_permissions", "permission_audit"]),
    ("C. Authentication logs", "log_audit", ["check_logs"]),
    ("D. Firewall", "firewall_audit", ["check_firewall"]),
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

    explanation = finding.get("explanation") or ""
    # Keep the extra detail from permission_audit.py
    if "ownership_status" in finding and "permission_status" in finding:
        explanation += (f" (ownership: {finding['ownership_status']}, "
                        f"permissions: {finding['permission_status']})")

    return {
        "name": str(finding.get("name", "Unnamed check")),
        "status": status,
        "severity": severity,
        "explanation": explanation,
        "recommendation": finding.get("recommendation") or "No recommendation given.",
    }


def run_module(module_name, function_names, kwargs):
    """Import one module, call its check function and return normalised findings."""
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

    function = next((getattr(module, n) for n in function_names if hasattr(module, n)), None)
    if function is None:
        return [not_checked(f"{module_name}.py",
                            f"No check function found (expected {function_names[0]}()).",
                            f"Name the module's main function {function_names[0]}().")]

    try:
        with contextlib.redirect_stdout(io.StringIO()):
            findings = function(**kwargs)
    except Exception as error:
        return [not_checked(f"{module_name}.py", f"The check crashed: {error!r}.",
                            "Ask the module's owner to fix the error.")]

    return [normalise(f) for f in (findings or [])]


def main():
    parser = argparse.ArgumentParser(description="Ubuntu Security Auditing Utility (read-only)")
    parser.add_argument("--auth-log", metavar="FILE",
                        help="read this file for the log checks instead of the system logs "
                             "(e.g. samples/sample_auth.log)")
    args = parser.parse_args()

    sections = []
    for title, module_name, function_names in MODULES:
        kwargs = {}
        if module_name == "log_audit" and args.auth_log:
            kwargs["log_file"] = args.auth_log
        sections.append((title, run_module(module_name, function_names, kwargs)))

    print_report(sections)


if __name__ == "__main__":
    main()
