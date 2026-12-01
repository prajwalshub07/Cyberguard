
import subprocess


def check_network():
    """
    Identify listening TCP and UDP ports.
    This function only reads network information.
    """

    try:
        result = subprocess.run(
            ["ss", "-tuln"],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return {
                "status": "ERROR",
                "risk": "UNKNOWN",
                "details": result.stderr.strip()
            }

        lines = result.stdout.strip().splitlines()
        listening_ports = []

        for line in lines[1:]:
            parts = line.split()

            if len(parts) >= 5:
                protocol = parts[0]
                address = parts[4]

                listening_ports.append({
                    "protocol": protocol,
                    "address": address
                })

        return {
            "status": "SUCCESS",
            "risk": "REVIEW",
            "total": len(listening_ports),
            "ports": listening_ports
        }

    except FileNotFoundError:
        return {
            "status": "ERROR",
            "risk": "UNKNOWN",
            "details": "The ss command was not found."
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "ERROR",
            "risk": "UNKNOWN",
            "details": "Network inspection timed out."
        }
