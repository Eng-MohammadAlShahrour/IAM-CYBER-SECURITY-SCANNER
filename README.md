<div align="center">

# ًں›،ï¸ڈ iam-cyber-security-scanner

**A cybersecurity static analyzer for AWS IAM policies â€” catches the permission mistakes behind most cloud breaches before they reach production.**

[![PyPI](https://img.shields.io/pypi/v/iam-cyber-security-scanner.svg?style=flat-square&logo=pypi&logoColor=white)](https://pypi.org/project/iam-cyber-security-scanner/)
[![CI](https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner/actions/workflows/ci.yml)
[![SARIF](https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner/actions/workflows/sarif.yml/badge.svg?style=flat-square)](https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner/actions/workflows/sarif.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)

</div>

---

## ًں“– Table of Contents

- [Why this exists](#-why-this-exists)
- [What it detects](#-what-it-detects)
- [Install](#-install)
- [Quick start](#-quick-start)
- [Usage](#-usage)
- [Exit codes](#-exit-codes)
- [GitHub Code Scanning](#-github-code-scanning)
- [Remediation example](#-remediation-example)
- [Testing](#-testing)
- [Design decisions](#-design-decisions)
- [Scope and limitations](#ï¸ڈ-scope-and-limitations)
- [Roadmap](#ï¸ڈ-roadmap)

---

## ًں”چ Why this exists

IAM misconfigurations are the **#1 root cause of cloud data exposure** â€” not zero-days, not malware. A single wildcard statement, committed by a developer *"just to get it working"*, can sit in production for months.

This tool shifts the check left:

- ًںڑ¦ **Scan before merge** â€” runs in the same CI workflow as unit tests.
- ًں›‘ **Fail the build** â€” CRITICAL and HIGH findings exit with code 1.
- ًںژ¯ **Focused, not a platform** â€” four rules, deterministic, no cloud API calls, no credentials.

---

## ًں§­ What it detects

| Rule ID | Rule | Severity | Why it matters |
|---|---|---|---|
| IAM001 | wildcard-action | CRITICAL | Action "*" grants every permission. |
| IAM002 | wildcard-resource | HIGH | Resource "*" applies to every resource. |
| IAM003 | dangerous-action-no-condition | HIGH | Sensitive actions without a Condition. |
| IAM000 | parse-error | ERROR | Malformed policy JSON. |

`Effect: "Deny"` statements are intentionally ignored â€” a Deny never widens permission.

---
## ًں“¦ Install

From PyPI:

    pip install iam-cyber-security-scanner
    iam-scan --version

From source:

    git clone https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner.git
    cd iam-cyber-security-scanner
    python -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"

Requires Python 3.10+.

---

## ًںڑ€ Quick start

    iam-scan samples/vulnerable-admin.json

Output:

    [CRITICAL] wildcard-action (IAM001) :: samples/vulnerable-admin.json :: Statement 0: Action '*' grants all permissions
    [HIGH] wildcard-resource (IAM002) :: samples/vulnerable-admin.json :: Statement 0: Resource '*' scopes to all resources

Exit code: 1 â€” CRITICAL/HIGH findings present.

Clean sample:

    iam-scan samples/fixed-admin.json
    No findings.
    Exit code: 0.

---

## ًں›  Usage

    iam-scan <path> [--format {text,json,sarif}] [--severity {INFO,LOW,MEDIUM,HIGH,CRITICAL}] [--version]

| Argument | Required | Description |
|---|---|---|
| path | yes | .json file or directory (recursive *.json scan) |
| --format | no | text (default), json, or sarif |
| --severity | no | Minimum severity to report (default: INFO) |
| --version | no | Print version and exit |

### JSON output

    iam-scan samples/vulnerable-admin.json --format json

### SARIF output

    iam-scan samples/vulnerable-admin.json --format sarif > results.sarif

### Filter by severity

    iam-scan samples/ --severity CRITICAL
    iam-scan samples/ --severity HIGH

---

## ًںڑھ Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings, or only INFO/ERROR |
| 1 | At least one CRITICAL or HIGH finding |
| 2 | Invalid CLI usage |

Exit code 1 on CRITICAL/HIGH is the whole point â€” if a tool cannot fail a build, it cannot gate a merge.

---
## ًں”گ GitHub Code Scanning

SARIF findings are automatically uploaded to **GitHub Code Scanning** on every push and pull request.

Open the [Code Scanning dashboard](https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner/security/code-scanning) to inspect live findings.

The samples/vulnerable-admin.json file is intentionally vulnerable and exists only to demonstrate rule detection.

### Add to your own repo

    name: iam-scan
    on: [push, pull_request]
    jobs:
      analyze:
        runs-on: ubuntu-latest
        permissions:
          security-events: write
          contents: read
        steps:
          - uses: actions/checkout@v4
          - uses: actions/setup-python@v5
            with:
              python-version: "3.12"
          - run: pip install iam-cyber-security-scanner
          - run: iam-scan path/to/policies --format sarif > results.sarif || true
          - uses: github/codeql-action/upload-sarif@v3
            with:
              sarif_file: results.sarif

---

## ًں§ھ Remediation example

Before â€” samples/vulnerable-admin.json:

    { "Effect": "Allow", "Action": "*", "Resource": "*" }

After â€” samples/fixed-admin.json:

    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::travel-assets", "arn:aws:s3:::travel-assets/*"]
    }

Scanner output for the fixed policy: no findings.

The change is exactly the least-privilege shift:

1. Scope down the action â€” * â†’ s3:GetObject, s3:ListBucket
2. Scope down the resource â€” * â†’ specific bucket ARN
3. Guard sensitive actions with a Condition (MFA)

---

## âœ… Testing

    pytest -q

    8 passed in 0.06s

| Test | What it asserts |
|---|---|
| test_wildcard_action_and_resource | `Action: "*"` and `Resource: "*"` both produce findings |
| test_scoped_policy_clean | Scoped policy returns empty list |
| test_deny_statement_ignored | Effect "Deny" never produces a finding |
| test_dangerous_action_without_condition | iam:CreateAccessKey without Condition is flagged |
| test_rule_ids_present | Every finding has a stable rule_id starting with IAM |
| test_filter_by_severity | --severity filter returns correct subset |
| test_sarif_output_valid | SARIF output is valid JSON |
| test_sarif_empty | Empty findings produce valid SARIF |

---
## ًں§  Design decisions

**Why static analysis of JSON, not a live API call?**

- No credentials needed
- Runs before deployment
- Deterministic and fast
- Catches what people commit â€” the vulnerability lives in the diff

This is a triage layer, not a replacement for IAM Access Analyzer or a full CSPM.

**Why exit code 1 on CRITICAL/HIGH?**

If the tool cannot fail a build, it cannot gate a merge.

**Why Effect: Deny is ignored?**

A Deny statement can only remove permissions. Flagging it would produce false positives.

**Why only 4 rules?**

These four cover the mistakes that appear in real code reviews. The tool is deliberately small so every rule is testable and defensible.

---

## âڑ–ï¸ڈ Scope and limitations

**What it does:**

- Static analysis of AWS IAM policy JSON
- Flags four rule violations with stable IDs
- Exits 1 on CRITICAL/HIGH â€” usable as CI gate
- Emits text, json, or sarif output

**What it does NOT do:**

- Does not call AWS APIs
- Does not evaluate NotAction, NotResource, Principal, or SCPs
- Does not check cross-account trust relationships
- Does not validate ARNs against real resources
- Does not replace IAM Access Analyzer or a full CSPM

---

## ًں—؛ Roadmap

### Shipped

- [x] wildcard-action rule (CRITICAL) â€” IAM001
- [x] wildcard-resource rule (HIGH) â€” IAM002
- [x] dangerous-action-no-condition rule (HIGH) â€” IAM003
- [x] parse-error rule (ERROR) â€” IAM000
- [x] Text, JSON, and SARIF output
- [x] --severity filter
- [x] Exit-code contract (0/1/2)
- [x] GitHub Actions CI
- [x] GitHub Code Scanning (SARIF upload)
- [x] 8 automated tests
- [x] PyPI package

### Planned

- [ ] --ignore-rule flag for allow-listing known exceptions (target: v0.3.0)
- [ ] Pre-commit hook template (.pre-commit-hooks.yaml)

### Under consideration

- [ ] NotAction / NotResource support â€” requires full semantic evaluation; deferred to avoid false positives
- [ ] VS Code extension â€” out of scope; a .vscode/tasks.json example is a lighter alternative

---

## ًں™ڈ Contributing

Contributions are welcome. Open an issue first to discuss what you would like to change.

1. Fork the repository
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

---

## ًں“„ License

**MIT آ© 2026 Mohammad Al-Shahrour**

Built as a focused, testable security tool â€” deliberately small, deliberately honest about its scope.