
# Project Proposal: CyberGuard

## 1. Introduction

CyberGuard is a Python-based Linux Security Posture Auditor
developed to inspect selected security configurations on
Linux systems.

## 2. Problem Statement

Linux systems may expose unnecessary network services,
use weak security configurations, or have inappropriate
file permissions. Manually identifying these issues can
be time-consuming.

CyberGuard aims to simplify this process through automated
local security checks.

## 3. Objectives

1. Inspect firewall configurations.
2. Identify listening network services.
3. Examine SSH security configurations.
4. Detect potentially unsafe file permissions.
5. Provide risk classifications and recommendations.
6. Generate audit reports.

## 4. Proposed Technologies

- Python 3
- Linux system utilities
- Parrot Security OS
- VSCodium
- Git and GitHub

## 5. Scope

The project focuses on defensive security assessment
of the local Linux machine.

It is designed to be read-only and will not automatically
change system settings.

## 6. Expected Outcome

A modular command-line security auditing application
that identifies selected security weaknesses and
presents understandable findings.
