import subprocess


def run_command(command):
    """Run a read-only command and return its result."""

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10
        )

        return result.returncode, result.stdout.strip(), result.stderr.strip()

    except FileNotFoundError:
        return None, "", "Command not found"

    except subprocess.TimeoutExpired:
        return None, "", "Command timed out"


def check_firewall():
    """Inspect firewall status without modifying system settings."""

    findings = []

    # Check UFW
    code, output, error = run_command(["ufw", "status"])

    if code == 0:
        if "Status: active" in output:
            findings.append("UFW is active.")
        elif "Status: inactive" in output:
            findings.append("UFW is inactive.")
    else:
        findings.append("UFW is unavailable.")

    # Check iptables without requesting sudo
    code, output, error = run_command(["iptables", "-L", "-n"])

    if code != 0:
        return {
            "name": "Linux Firewall",
            "status": "UNKNOWN",
            "risk": "UNKNOWN",
            "details": " ".join(findings) + " iptables could not be inspected: " + error
        }

    policies = [
        line for line in output.splitlines()
        if line.startswith("Chain ")
    ]

    has_rules = any(
        line.startswith(("ACCEPT ", "DROP ", "REJECT "))
        for line in output.splitlines()
    )

    all_accept = bool(policies) and all(
        "policy ACCEPT" in line for line in policies
    )

    if all_accept and not has_rules:
        return {
            "name": "Linux Firewall",
            "status": "NO FILTERING RULES DETECTED",
            "risk": "HIGH",
            "details": "iptables has empty chains with ACCEPT policies. " + " ".join(findings)
        }

    return {
        "name": "Linux Firewall",
        "status": "RULES DETECTED",
        "risk": "REVIEW",
        "details": "iptables contains policies or rules requiring review. " + " ".join(findings)
    }
