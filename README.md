# Ubuntu Security Auditing Utility

A read-only, rule-based tool that checks selected Ubuntu security settings, reports potential
configuration weaknesses, explains the risk and recommends a fix. It never changes system settings.

> This is not an antivirus, intrusion-detection system or vulnerability scanner. Findings are
> **potential** configuration weaknesses, not proof that a machine is compromised.

## Team and modules

| Member | Area | File | Check function | Status |
|---|---|---|---|---|
| A | Users, groups & least privilege | `user_audit.py` | `check_users()` | Not added yet |
| B | File permissions & access control | `permission_audit.py` | `audit_permissions()` | Added |
| C | Authentication logs | `log_audit.py` | `check_logs()` | Added ([docs](docs/log_audit.md)) |
| D | Firewall (UFW) | `firewall_audit.py` | `check_firewall()` | Not added yet |
| — | Integration and report | `main.py`, `report.py` | — | Added |

## Project structure

```
os-project/
├── main.py               # runs every module and prints one report
├── report.py             # formats the consolidated report
├── user_audit.py         # Member A (to be added)
├── permission_audit.py   # Member B
├── log_audit.py          # Member C
├── firewall_audit.py     # Member D (to be added)
├── samples/
│   └── sample_auth.log   # made-up auth log for demos and testing
├── docs/
│   └── log_audit.md      # Member C module documentation
└── README.md
```

## Requirements

- Ubuntu (tested on VMware Ubuntu VMs)
- Python 3.8 or newer; no extra packages needed

## Running the audit

```bash
python3 main.py                                      # audit this machine
sudo python3 main.py                                 # full access to logs and protected files
python3 main.py --auth-log samples/sample_auth.log   # demo the log checks with the sample log
```

Run it on Ubuntu. On Windows, modules that use Linux-only commands or libraries show as
NOT CHECKED.

If a module is missing or crashes, `main.py` reports it as **NOT CHECKED** and still runs the
others, so the tool works while modules are being added.

## Finding format (agreed by the team)

Every module returns a list of dictionaries:

```python
{
    "name": "Failed Login Attempts",
    "status": "WARNING",          # PASS / WARNING / FAIL / NOT CHECKED
    "severity": "Medium",         # Low / Medium / High
    "explanation": "6 failed login attempt(s) in the last 24 hours ...",
    "recommendation": "Check whether these attempts were typing mistakes ..."
}
```

| Status | Meaning |
|---|---|
| PASS | Check ran and the rule passed |
| WARNING | Potential weakness that needs review |
| FAIL | A defined security rule was not met |
| NOT CHECKED | Check could not be completed (missing logs, no permission, module missing) |

`main.py` also accepts small differences between modules and converts them to this format.
For example, `permission_audit.py`'s `overall_status`, `NOT_CHECKED` and `HIGH` become
`status`, `NOT CHECKED` and `High`.

## Adding a module

1. Create the file named in the table above, with a function that returns the list of findings.
2. Don't print anything at import time; put test code under `if __name__ == "__main__":`.
3. Run `python3 main.py` on Ubuntu and check that your section appears.

## Git workflow

```bash
git checkout -b feature/<your-module>
git add <your files>
git commit -m "Describe the change"
git push -u origin feature/<your-module>
```

Then open a pull request and ask another member to review it before merging into `main`.
