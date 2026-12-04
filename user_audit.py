
import pwd
import grp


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

        group_details = []

        for group in groups:
            members = set(group.gr_mem)

            # Include users whose primary group is this group.
            for user in pwd.getpwall():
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
    """Identify users with sudo group membership."""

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
                    "Sudo users were identified, but no approved "
                    "administrator list was provided: "
                    + ", ".join(sorted(sudo_users))
                ),
                "recommendation": "Provide an approved administrator list and review sudo access."
            })

        else:
            approved_users = set(approved_users)
            unapproved = sudo_users - approved_users

            if unapproved:
                status = "WARNING"
                severity = "High"
                explanation = (
                    "Users with sudo access who are not on the approved list: "
                    + ", ".join(sorted(unapproved))
                )
                recommendation = "Review these accounts and remove unnecessary sudo privileges."
            else:
                status = "PASS"
                severity = "Low"
                explanation = "All identified sudo users are on the approved list."
                recommendation = "No action required."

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
            "recommendation": "Check whether the system uses a different administrative group."
        })

    except Exception as error:
        findings.append({
            "name": "Sudo Users",
            "status": "NOT CHECKED",
            "severity": "Medium",
            "explanation": f"Unable to inspect sudo users: {error}",
            "recommendation": "Check system permissions and group configuration."
        })

    return findings
