# Purple Team Lab: Sigma Detection Rules + Atomic Red Team

## Objective
Build a detection engineering lab with 10 Sigma rules covering 8 MITRE ATT&CK techniques, 
validated automatically via GitHub Actions CI/CD pipeline.

## Coverage
| Metric | Value |
|--------|-------|
| Sigma Rules | 10 |
| MITRE Techniques | 8 |
| Detection Rate | TBD% |

## Architecture
- sigma-rules/     : Detection rules (YAML)
- atomic-tests/    : Attack simulations (YAML)
- scripts/         : Validation scripts (Python)
- .github/         : CI/CD pipeline
- docs/            : Documentation
- reports/         : Scan results

## Quick Start
pip install sigma-cli
sigma validate sigma-rules/

## MITRE ATT&CK Coverage
- T1110: Brute Force
- T1059.001: PowerShell
- T1021.002: SMB/PsExec
- T1070.004: File Deletion
- T1003.001: LSASS Dump
- T1053.005: Scheduled Task
- T1078: Valid Accounts
- T1055: Process Injection
