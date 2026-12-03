"""
report.py - Prints the consolidated audit report
Ubuntu Security Auditing Utility

main.py passes in a list of (section title, findings) pairs. Every finding is a
dictionary in the team's agreed format:
    {"name", "status", "severity", "explanation", "recommendation"}
"""

import platform
from datetime import datetime

STATUSES = ["PASS", "WARNING", "FAIL", "NOT CHECKED"]
WIDTH = 70


def print_report(sections):
    """Print every section's findings, then a summary of statuses."""
    print("=" * WIDTH)
    print(" UBUNTU SECURITY AUDIT REPORT")
    print(f" Host: {platform.node()}    Time: {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * WIDTH)

    totals = {status: 0 for status in STATUSES}

    for title, findings in sections:
        print()
        print("-" * WIDTH)
        print(f" {title}")
        print("-" * WIDTH)
        for f in findings:
            totals[f["status"]] = totals.get(f["status"], 0) + 1
            print(f"\n[{f['status']}] {f['name']}  (Severity: {f['severity']})")
            print(f"  Explanation   : {f['explanation']}")
            print(f"  Recommendation: {f['recommendation']}")

    print()
    print("=" * WIDTH)
    print(" SUMMARY")
    print("=" * WIDTH)
    for status, count in totals.items():
        print(f"  {status:<12} {count}")
    print(f"  {'TOTAL':<12} {sum(totals.values())}")
    print()
    print(" Findings describe potential configuration weaknesses, not proof of compromise.")
    print()
