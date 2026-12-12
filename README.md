# Purple Team Lab: Sigma Detection Rules + Attack Tests + CI

A detection engineering lab that applies **Detection as Code**: detection rules written in [Sigma](https://github.com/SigmaHQ/sigma), mapped to MITRE ATT&CK, paired with attack test definitions in the spirit of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), and validated automatically by a GitHub Actions pipeline on every push.

| | |
|---|---|
| **Author** | Vignon Miracle DOSSOU ([MiracleDvm](https://github.com/MiracleDvm)), |
| **Date** | December 2026 |
| **Status** | 10 rules validated in CI · 1 attack executed and detected end to end · Windows attack tests in progress |

---

## Table of Contents

- [Why this project](#why-this-project)
- [Key results](#key-results)
- [How it works](#how-it-works)
- [MITRE ATT&CK coverage](#mitre-attck-coverage)
- [Quick start](#quick-start)
- [CI pipeline](#ci-pipeline)
- [End-to-end demo: SSH brute force](#end-to-end-demo-ssh-brute-force)
- [Portability: one rule, several SIEMs](#portability-one-rule-several-siems)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Repository structure](#repository-structure)
- [References](#references)

---

## Why this project

Detection rules in many SOCs share three weaknesses:

1. **Locked to one vendor.** A Splunk query does not run in Elastic or Microsoft Sentinel.
2. **Never tested.** Rules reach production without being run against the attack they should catch.
3. **Not versioned.** No history, no review, no automated checks.

This lab treats detection rules like code: **portable** (Sigma), **tested** (attack tests and real logs) and **automatically validated** (CI).

---

## Key results

| Indicator | Value |
|---|---|
| Sigma rules | 10 |
| Rules valid in the CI audit | 10 / 10 |
| ATT&CK techniques covered | 10, across 6 tactics |
| Official `sigma check` (pySigma) | 0 parsing errors, 1 log-source warning |
| Conversion to Splunk and Elasticsearch | 10 / 10 rules |
| Attacks executed and detected end to end | 1 (T1110.001, SSH brute force) |

---

## How it works

```
 sigma-rules/ (10 YAML rules)     atomic-tests/ (10 test definitions)
            \                           /
             \                         /
              ▼                       ▼
        ┌───────────────────────────────────────┐
        │ GitHub Actions: on push / PR / manual │
        │ 1. Checkout                           │
        │ 2. Python 3.11 + PyYAML               │
        │ 3. python scripts/sigma_audit.py      │
        │ 4. Upload reports/ as an artifact     │
        └───────────────────┬───────────────────┘
                            ▼
     reports/validation_results.md  ·  reports/mitre_coverage.md
```

| Piece | Role |
|---|---|
| **Sigma rules** (blue side) | SIEM-agnostic detection logic in YAML |
| **Attack tests** (red side) | The attack each rule must catch |
| **CI pipeline** (purple) | Validates every rule on each change; fails the build if one is invalid |

---

## MITRE ATT&CK coverage

| Tactic | Technique | Rule | Log source | Level |
|---|---|---|---|---|
| Credential Access | T1110.001 Brute Force: Password Guessing | `ssh_brute_force.yml` | Linux sshd | High |
| Credential Access | T1003.001 LSASS Memory | `lsass_dump.yml` | Windows Sysmon | Critical |
| Execution | T1059.001 PowerShell | `powershell_suspicious.yml` | Windows PowerShell | High |
| Execution | T1047 WMI | `wmi_execution.yml` | Windows Sysmon | Medium |
| Persistence | T1053.005 Scheduled Task | `scheduled_task.yml` | Windows Sysmon | Medium |
| Defense Evasion | T1070.004 File Deletion | `file_deletion.yml` | Windows Sysmon | Medium |
| Defense Evasion | T1055 Process Injection | `process_injection.yml` | Windows Sysmon | High |
| Defense Evasion | T1078 Valid Accounts | `valid_accounts.yml` | Windows Security | Medium |
| Lateral Movement | T1021.002 SMB / Admin Shares (PsExec) | `psexec_execution.yml` | Windows Sysmon | High |
| Command and Control | T1071.001 Web Protocols | `web_protocol.yml` | Proxy | Medium |

Each rule has a matching test definition in [`atomic-tests/`](atomic-tests/), named after its technique ID.

---

## Quick start

```bash
git clone https://github.com/Security-Carreer-Building/purple-team-sigma-lab.git
cd purple-team-sigma-lab

# 1. Structural audit (same script as the CI)
pip install pyyaml
python3 scripts/sigma_audit.py

# 2. Official Sigma check (optional, recommended)
pip install sigma-cli
sigma check sigma-rules/
```

Expected output of the audit:

```
  Total rules : 10
  Valid       : 10
  Invalid     : 0
  Techniques  : 10 / 10
  ...
  RESULT: ALL RULES VALID
```

The script also writes [`reports/validation_results.md`](reports/validation_results.md) and [`reports/mitre_coverage.md`](reports/mitre_coverage.md).

---

## CI pipeline

Workflow: [`.github/workflows/sigma-validation.yml`](.github/workflows/sigma-validation.yml)

- **Triggers:** push on `sigma-rules/**`, `scripts/**` or the workflow itself, every pull request, and manual runs.
- **Checks per rule:** the file parses as YAML; it has `title`, `logsource` and `detection`; `detection` has a `condition`; ATT&CK tags are extracted for the coverage report.
- **Quality gate:** `sigma_audit.py` exits with code `1` if any rule is invalid, so the build fails.
- **Output:** the `reports/` folder is uploaded as the `sigma-reports` artifact.

---

## End-to-end demo: SSH brute force

The SSH brute force rule is tested against **real logs** on a Linux host with `sshd` running.

```bash
# 1. Attack (test definition: atomic-tests/T1110.001_ssh_brute_force.yml)
for i in {1..5}; do
  ssh -o StrictHostKeyChecking=no -o ConnectTimeout=1 -o BatchMode=yes fakeuser@localhost
done

# 2. Evidence: real system logs
journalctl -u ssh --since "2 min ago" --no-pager | grep "Invalid user"

# 3. Detection: apply the rule logic to the logs
python3 scripts/detect_ssh_bruteforce.py
```

The detection script raises an alert with the rule name (`ssh_brute_force.yml`), the technique (`T1110.001`), the source IP, the number of attempts and the severity (`HIGH`).

> ⚠️ Run attack tests only on machines you own, in an isolated lab.

---

## Portability: one rule, several SIEMs

```bash
pip install sigma-cli pysigma-backend-splunk pysigma-backend-elasticsearch
sigma convert -t splunk --without-pipeline sigma-rules/powershell_suspicious.yml
sigma convert -t lucene --without-pipeline sigma-rules/powershell_suspicious.yml
```

| Target | Generated query |
|---|---|
| Splunk (SPL) | `CommandLine="*-enc*" CommandLine="*hidden*"` |
| Elasticsearch (Lucene) | `CommandLine:*\-enc* AND CommandLine:*hidden*` |

In production, a processing pipeline (for example `-p sysmon`) maps Sigma field names to the target SIEM's schema.

---

## Limitations

- **Attack tests:** only the SSH brute force test executes a real attack. The 9 Windows tests are placeholders: they need a Windows host with Sysmon.
- **Validation depth:** the CI checks rule **structure**, not detection logic. Detection is proven by running attacks against real logs.
- **Thresholds:** brute force is a count over time. Counting is done by the detection script; a Sigma correlation rule would express it natively.
- **Rule maturity:** all rules have `status: experimental`. `sigma check` suggests a generic log source (`create_remote_thread`) for `process_injection.yml`.

---

## Roadmap

- [ ] Add `sigma check` to the CI pipeline
- [ ] Windows VM with Sysmon to execute the 9 Windows attack tests
- [ ] Sigma correlation rule (threshold) for SSH brute force
- [ ] Convert and deploy the rules to Elastic
- [ ] Generate an HTML report in CI alongside the Markdown reports
- [ ] Scale to 50+ rules

---

## Repository structure

```
purple-team-sigma-lab/
├── .github/workflows/
│   └── sigma-validation.yml     # CI pipeline
├── sigma-rules/                 # 10 Sigma detection rules (YAML)
├── atomic-tests/                # 10 attack test definitions (YAML)
├── scripts/
│   ├── sigma_audit.py           # Structural validation + Markdown reports
│   ├── detect_ssh_bruteforce.py # Applies the SSH rule logic to real logs
│   └── generate_all.sh          # Scaffolds rules and test definitions
└── reports/
    ├── validation_results.md    # Per-rule status
    └── mitre_coverage.md        # ATT&CK coverage
```

---

## References

- Sigma rule specification and SigmaHQ rules: https://github.com/SigmaHQ/sigma
- pySigma and sigma-cli: https://github.com/SigmaHQ/pySigma · https://github.com/SigmaHQ/sigma-cli
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- MITRE ATT&CK: https://attack.mitre.org/

---

**Contact:** [your email or LinkedIn] · **GitHub:** [MiracleDvm](https://github.com/MiracleDvm)
