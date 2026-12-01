
from config import PROJECT_NAME, VERSION, DESCRIPTION
from modules.firewall import check_firewall
from modules.network import check_network
from modules.ssh_audit import check_ssh
from modules.permissions import check_permissions
from config import RISK_LEVELS


def display_header():
    print("=" * 55)
    print(f"             {PROJECT_NAME} v{VERSION}")
    print(DESCRIPTION)
    print("=" * 55)


def run_audit():
    results = {}

    print("\n[1] FIREWALL SECURITY CHECK")
    results["firewall"] = check_firewall()

    firewall = results["firewall"]
    print(f"Status: {firewall['status']}")
    print(f"Risk:   {firewall['risk']}")
    print(f"Details: {firewall['details']}")

    print("\n[2] NETWORK SECURITY CHECK")
    results["network"] = check_network()

    network = results["network"]
    print(f"Status: {network['status']}")

    if network["status"] == "SUCCESS":
        print(f"Listening endpoints: {network['total']}")

        for endpoint in network["ports"]:
            print(
                f"  {endpoint['protocol'].upper():5} "
                f"{endpoint['address']}"
            )
    else:
        print(f"Details: {network.get('details', 'Unknown error')}")

    print("\n[3] SSH SECURITY CHECK")
    results["ssh"] = check_ssh()

    ssh = results["ssh"]
    print(f"Status: {ssh['status']}")
    print(f"Risk:   {ssh['risk']}")

    for finding in ssh["findings"]:
        print(
            f"  {finding['setting']}: "
            f"{finding['value']} "
            f"[{finding['risk']}]"
        )

    if ssh["status"] != "SUCCESS":
        print(f"Details: {ssh['details']}")

        print("\n[4] FILE PERMISSIONS SECURITY CHECK")
    results["permissions"] = check_permissions()

    permissions = results["permissions"]

    for finding in permissions["findings"]:
        print(f"\nFile: {finding['file']}")
        print(f"Description: {finding['description']}")
        print(f"Permissions: {finding['permissions']}")
        print(f"Status: {finding['status']}")
        print(f"Risk: {finding['risk']}")

    return results


def calculate_overall_risk(results):
    risks = []

    for module_name, result in results.items():

        if "risk" in result:
            risks.append(result["risk"])

        for finding in result.get("findings", []):
            risks.append(finding.get("risk", "UNKNOWN"))

    # Ignore UNKNOWN when calculating known risk
    known_risks = [
        risk for risk in risks
        if risk in RISK_LEVELS and risk != "UNKNOWN"
    ]

    if not known_risks:
        return "UNKNOWN"

    highest_risk = max(
        known_risks,
        key=lambda risk: RISK_LEVELS[risk]
    )

    # Incomplete checks must not produce a LOW assessment
    if "UNKNOWN" in risks and highest_risk == "LOW":
        return "INCOMPLETE"

    return highest_risk


def main():
    display_header()

    print("\nStarting local security assessment...")
    results = run_audit()

    overall_risk = calculate_overall_risk(results)

    print("\n" + "=" * 55)
    print("OVERALL SECURITY ASSESSMENT")
    print("=" * 55)
    print(f"Overall Risk: {overall_risk}")
    print("=" * 55)

    print("\nAUDIT COMPLETED")


if __name__ == "__main__":
    main()