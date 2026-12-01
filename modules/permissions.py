
import os
import stat


# Important Linux files to inspect
SENSITIVE_FILES = {
    "/etc/passwd": "User account information",
    "/etc/shadow": "User password hashes",
    "/etc/ssh/sshd_config": "SSH server configuration",
}


def check_permissions():
    """Inspect permissions of selected sensitive Linux files."""

    findings = []

    for file_path, description in SENSITIVE_FILES.items():

        if not os.path.exists(file_path):
            findings.append({
                "file": file_path,
                "description": description,
                "status": "NOT FOUND",
                "permissions": "N/A",
                "risk": "UNKNOWN"
            })
            continue

        try:
            file_stat = os.stat(file_path)
            permissions = stat.S_IMODE(file_stat.st_mode)

            # Convert permissions into readable format
            permission_text = stat.filemode(file_stat.st_mode)[1:]

            risk = "LOW"

            # Check whether other users can write to the file
            if permissions & stat.S_IWOTH:
                risk = "HIGH"

            # Check whether group or other users can read shadow
            if file_path == "/etc/shadow":
                if permissions & stat.S_IROTH:
                    risk = "HIGH"
                elif permissions & stat.S_IRGRP:
                    risk = "REVIEW"

            findings.append({
                "file": file_path,
                "description": description,
                "status": "INSPECTED",
                "permissions": permission_text,
                "risk": risk
            })

        except PermissionError:
            findings.append({
                "file": file_path,
                "description": description,
                "status": "ACCESS DENIED",
                "permissions": "UNKNOWN",
                "risk": "UNKNOWN"
            })

        except OSError as error:
            findings.append({
                "file": file_path,
                "description": description,
                "status": "ERROR",
                "permissions": "UNKNOWN",
                "risk": "UNKNOWN"
            })

    return {
        "status": "SUCCESS",
        "findings": findings
    }
