
import pwd
import grp
import subprocess


def check_users():
    """List user accounts configured on Ubuntu."""

    findings = []

    try:
        users = pwd.getpwall()
        usernames = [user.pw_name for user in users]

        findings.append({
            "name": "User Accounts",
            "status": "PASS",
            "severity": "Low",
            "explanation": (
                f"Successfully retrieved {len(usernames)} user accounts: "
                + ", ".join(usernames)
            ),
            "recommendation": "Review accounts regularly and remove unused accounts."
        })

    except Exception as error:
        findings.append({
            "name": "User Accounts",
            "status": "NOT CHECKED",
            "severity": "Medium",
            "explanation": f"Unable to retrieve user accounts: {error}",
            "recommendation": "Check the system user database and permissions."
        })

    return findings


def check_groups():
    """Retrieve group membership information."""

    findings = []

    try:
        groups = grp.getgrall()
        users = pwd.getpwall()

        group_details = []

        for group in groups:
            members = set(group.gr_mem)

            # Include users whose primary group is this group.
            for user in users:
                if user.pw_gid == group.gr_gid:
                    members.add(user.pw_name)

            if members:
                group_details.append(
                    f"{group.gr_name}: {', '.join(sorted(members))}"
                )

        findings.append({
            "name": "Group Membership",
            "status": "PASS",
            "severity": "Low",
            "explanation": (
                f"Successfully retrieved {len(groups)} groups. "
                + "; ".join(group_details)
            ),
            "recommendation": "Review group memberships to ensure users have appropriate access."
        })

    except Exception as error:
        findings.append({
            "name": "Group Membership",
            "status": "NOT CHECKED",
            "severity": "Medium",
            "explanation": f"Unable to retrieve group information: {error}",
            "recommendation": "Check the system group database and permissions."
        })

    return findings


def check_sudo_users(approved_users=None):
    """Identify sudo users and check their privileges."""

    findings = []

    try:
        sudo_group = grp.getgrnam("sudo")
        sudo_users = set(sudo_group.gr_mem)

        # Include users whose primary group is sudo.
        for user in pwd.getpwall():
            if user.pw_gid == sudo_group.gr_gid:
                sudo_users.add(user.pw_name)

        if approved_users is None:
            findings.append({
                "name": "Sudo Users",
                "status": "NOT CHECKED",
                "severity": "Medium",
                "explanation": (
                    "Sudo users identified: "
                    + ", ".join(sorted(sudo_users))
                ),
                "recommendation": "Provide an approved administrator list and review sudo access."
            })
            return findings

        approved_users = set(approved_users)

        # Identify users not on the approved list.
        unapproved = sudo_users - approved_users

        passwordless_users = []
        unchecked_users = []

        # Inspect sudo privileges for each user.
        for username in sorted(sudo_users):

            try:
                result = subprocess.run(
                    ["sudo", "-n", "-l", "-U", username],
                    capture_output=True,
                    text=True,
                    timeout=10
                )

                if result.returncode != 0:
                    unchecked_users.append(username)
                    continue

                output = result.stdout + result.stderr

                if "NOPASSWD:" in output.upper():
                    passwordless_users.append(username)

            except (subprocess.TimeoutExpired, OSError):
                unchecked_users.append(username)

        problems = []

        if unapproved:
            problems.append(
                "Unapproved sudo users: "
                + ", ".join(sorted(unapproved))
            )

        if passwordless_users:
            problems.append(
                "Users with passwordless sudo privileges: "
                + ", ".join(passwordless_users)
            )

        if problems:
            status = "WARNING"
            severity = "High"
            explanation = "; ".join(problems)
            recommendation = (
                "Review administrative access and remove "
                "unnecessary or unauthorised privileges."
            )

        elif unchecked_users:
            status = "NOT CHECKED"
            severity = "Medium"
            explanation = (
                "Could not verify sudo rules for: "
                + ", ".join(unchecked_users)
            )
            recommendation = (
                "Run the audit with sufficient privileges "
                "to inspect sudo rules."
            )

        else:
            status = "PASS"
            severity = "Low"
            explanation = (
                "All sudo users are approved and no "
                "passwordless sudo privileges were detected."
            )
            recommendation = "No action required."

        if unchecked_users and problems:
            explanation += (
                "; Additional users could not be checked: "
                + ", ".join(unchecked_users)
            )

        findings.append({
            "name": "Sudo Users",
            "status": status,
            "severity": severity,
            "explanation": explanation,
            "recommendation": recommendation
        })

    except KeyError:
        findings.append({
            "name": "Sudo Users",
            "status": "NOT CHECKED",
            "severity": "Medium",
            "explanation": "The sudo group could not be found.",
            "recommendation": "Check the system administrative group."
        })

    except Exception as error:
        findings.append({
            "name": "Sudo Users",
            "status": "NOT CHECKED",
            "severity": "Medium",
            "explanation": f"Unable to inspect sudo users: {error}",
            "recommendation": "Check system permissions and configuration."
        })

    return findings
