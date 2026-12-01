
# CyberGuard – Linux Security Posture Auditor

CyberGuard is a Python-based defensive cybersecurity project
designed to inspect selected Linux security configurations
and identify potential security weaknesses.

## Objectives

- Inspect firewall configuration.
- Identify listening network ports.
- Audit SSH security settings.
- Check selected sensitive file permissions.
- Classify security findings.
- Generate security assessment reports.

## Current Implementation

- Firewall status inspection (initial implementation).
- Listening TCP and UDP endpoint detection.
- Modular Python architecture.
- Command-line interface.

## Technology Stack

- Python 3
- Linux
- Parrot Security OS
- VSCodium
- Git and GitHub

## Project Structure

- `cyberguard.py` – Main application.
- `config.py` – Project configuration.
- `modules/` – Security auditing modules.
- `reports/` – Generated audit reports.
- `documentation/` – Project documentation.
- `tests/` – Test cases.
- `screenshots/` – Demonstration screenshots.

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd CyberGuard
```

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Run the application:

```bash
python cyberguard.py
```

## Security Design

CyberGuard is designed as a read-only security assessment
tool. It does not automatically modify system configurations.

## Future Development

- Improved firewall detection.
- SSH configuration auditing.
- Sensitive file permission checks.
- Risk scoring and remediation guidance.
- JSON and HTML report generation.

## Author

Prajwal Singh
