
import subprocess
from pathlib import Path


SSH_CONFIG = Path("/etc/ssh/sshd_config")
SSHD_PATH = "/usr/sbin/sshd"


def get_effective_config():
    """Read effective SSH settings without changing configuration."""

    try:
        result = subprocess.run(
            [SSHD_PATH, "-T"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return None, result.stderr.strip()

        settings = {}

        for line in result.stdout.splitlines():
            parts = line.split(maxsplit=1)

            if len(parts) == 2:
                settings[parts[0].lower()] = parts[1].lower()

        return settings, None

    except FileNotFoundError:
        return None, "SSH server executable not found."

    except subprocess.TimeoutExpired:
        return None, "SSH configuration check timed out."


def check_ssh():
    """Audit selected effective SSH security settings."""

    if not SSH_CONFIG.exists():
        return {
            "status": "NOT AVAILABLE",
            "risk": "UNKNOWN",
            "findings": [],
            "details": "SSH server configuration file not found."
        }

    settings, error = get_effective_config()

    if settings is None:
        return {
            "status": "ERROR",
            "risk": "UNKNOWN",
            "findings": [],
            "details": error
        }

    findings = []

    checks = {
        "permitrootlogin": {
            "safe": ["no", "prohibit-password"],
            "description": "Root login is restricted."
        },
        "passwordauthentication": {
            "safe": ["no"],
            "description": "Password authentication is disabled."
        },
        "pubkeyauthentication": {
            "safe": ["yes"],
            "description": "Public-key authentication is enabled."
        },
        "permitemptypasswords": {
            "safe": ["no"],
            "description": "Empty-password login is disabled."
        }
    }

    for setting, check in checks.items():
        value = settings.get(setting, "unknown")

        if value in check["safe"]:
            risk = "LOW"
        elif value == "unknown":
            risk = "UNKNOWN"
        else:
            risk = "HIGH"

        findings.append({
            "setting": setting,
            "value": value,
            "risk": risk
        })

    risks = [item["risk"] for item in findings]

    if "HIGH" in risks:
        overall_risk = "HIGH"
    elif "UNKNOWN" in risks:
        overall_risk = "UNKNOWN"
    else:
        overall_risk = "LOW"

    return {
        "status": "SUCCESS",
        "risk": overall_risk,
        "findings": findings,
        "details": "Effective SSH configuration inspected."
    }
