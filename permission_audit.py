import os
import stat
import pwd
import grp

SENSITIVE_FILES = [
	"/etc/passwd",
	"/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/hosts",
        "/etc/crontab"
]

EXPECTED_PERMISSIONS = {
	"/etc/passwd": 0o644,
        "/etc/shadow": 0o640,
        "/etc/group": 0o644,
        "/etc/gshadow": 0o640,
        "/etc/sudoers": 0o440,
        "/etc/ssh/sshd_config": 0o644,
        "/etc/hosts": 0o644,
        "/etc/crontab": 0o644
}

EXPECTED_OWNERSHIP = {
	"/etc/passwd": ("root", "root"),
        "/etc/shadow": ("root", "shadow"),
        "/etc/group": ("root", "root"),
        "/etc/gshadow": ("root", "shadow"),
        "/etc/sudoers": ("root", "root"),
        "/etc/ssh/sshd_config": ("root", "root"),
        "/etc/hosts": ("root", "root"),
        "/etc/crontab": ("root", "root")
}


def audit_permissions():

	findings = []

	for file_path in SENSITIVE_FILES:
		try:
			if os.path.exists(file_path):
				file_info = os.stat(file_path)

				owner = pwd.getpwuid(file_info.st_uid).pw_name
				group = grp.getgrgid(file_info.st_gid).gr_name
				permissions = stat.S_IMODE(file_info.st_mode)

				ownership_status = "PASS"
				permission_status = "PASS"


				expected_owner, expected_group = EXPECTED_OWNERSHIP[file_path]

				if owner != expected_owner or  group != expected_group:
					ownership_status = "FAIL"

				expected = EXPECTED_PERMISSIONS[file_path]

				excessive = permissions & ~expected

				if excessive:
					permission_status = "FAIL"

				if ownership_status == "FAIL" or permission_status =="FAIL":
					overall_status = "FAIL"
				else:
					overall_status = "PASS"

				if ownership_status == "FAIL" and permission_status =="FAIL":
					explanation = "Incorrect ownership and excessive permission detected"
					recommendation = "Review file ownership and restrict file permissions"
					severity = "HIGH"

				elif ownership_status == "FAIL":
					explanation = "Incorrect ownership detected"
					recommendation = "Correct the file ownership"
					severity = "HIGH"

				elif permission_status == "FAIL":
					explanation = "Excessive permissions detected"
					recommendation = "Review and restrict file permissions"
					severity = "HIGH"

				else:
					explanation = "Ownership and permissions meet the expected baseline"
					recommendation = "No action required"
					severity = None

				findings.append({
					"name": file_path,
					"ownership_status": ownership_status,
					"permission_status": permission_status,
					"overall_status": overall_status,
					"severity": severity,
					"explanation": explanation,
					"recommendation": recommendation
				})


			else:
				findings.append({
					"name": file_path,
					"ownership_status": "NOT_CHECKED",
					"permission_status": "NOT_CHECKED",
					"overall_status": "NOT_CHECKED",
					"severity": None,
					"explanation": "File does not exist",
					"recommendation": "Check if file should exist on this system"
				})

		except (OSError, KeyError) as error:
			findings.append({
				"name": file_path,
				"ownership_status": "NOT_CHECKED",
				"permission_status": "NOT_CHECKED",
				"overall_status": "NOT_CHECKED",
				"severity": None,
				"explanation": f"Unable to access file metadata: {error}",
				"recommendation": "Check file availablity and system access permissions"
			})
	return findings

if __name__ == "__main__":
	results = audit_permissions()

	for result in results:
		print(result)



