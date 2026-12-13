# iam-cyber-security-scanner

> A cybersecurity static analyzer for **AWS IAM** policies — catches the permission mistakes behind most cloud breaches before they reach production.

A lightweight Python CLI that scans AWS IAM policy JSON for wildcard actions, wildcard resources, and unguarded high-risk permissions. Built as a **CI security gate**: exits non-zero on CRITICAL/HIGH findings, so a pull request that weakens your least-privilege posture fails before merge.

Zero dependencies outside the Python standard library (pytest only for the test suite).

## Why this exists

IAM misconfigurations are the #1 root cause of cloud data exposure — not zero-days, not malware. A single `"Action": "*", "Resource": "*"` statement, committed by a developer "just to get it working", can sit in production for months.

Most security review happens **after** the policy is already deployed. This tool shifts the check left:

- **Scan before merge** — runs in the same CI workflow as unit tests.
- **Fail the build** — CRITICAL and HIGH findings exit with code 1.
- **Focused, not a platform** — four rules, deterministic output, no cloud API calls, no credentials required.

## What it detects

| Rule | Severity | Why it matters |
|---|---|---|
| `wildcard-action` | CRITICAL | `Action: "*"` grants every permission. One compromised credential = full account takeover. |
| `wildcard-resource` | HIGH | `Resource: "*"` applies the statement to every resource in the account, breaking least privilege. |
| `dangerous-action-no-condition` | HIGH | Sensitive actions (`iam:CreateAccessKey`, `sts:AssumeRole`, `s3:*`, `kms:*`, `ec2:*`) granted without a `Condition` (e.g. MFA required). |
| `parse-error` | ERROR | Malformed policy JSON. |

`Effect: Deny` statements are intentionally ignored — a Deny never widens permission.

## Quick start

    git clone https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner.git
    cd iam-cyber-security-scanner
    python -m venv .venv
    source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
    pip install -r requirements-dev.txt

Run against a single file:

    python iam_scanner.py samples/vulnerable-admin.json

    [CRITICAL] wildcard-action :: samples/vulnerable-admin.json :: Statement 0: Action '*' grants all permissions
    [HIGH] wildcard-resource :: samples/vulnerable-admin.json :: Statement 0: Resource '*' scopes to all resources

Exit code: 1.

## Usage

    python iam_scanner.py <path> [--json]

| Argument | Required | Description |
|---|---|---|
| path | yes | A single .json policy file or a directory (recursively scans every *.json inside). |
| --json | no | Emit a JSON array of findings instead of human-readable text. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings, or only INFO/ERROR findings. |
| 1 | At least one CRITICAL or HIGH finding. |
| 2 | Invalid CLI usage. |

## Testing

    pytest -q

    ....                                                             [100%]
    4 passed in 0.05s

| Test | What it asserts |
|---|---|
| `test_wildcard_action_and_resource` | `Action: "*"` and `Resource: "*"` both produce findings. |
| `test_scoped_policy_clean` | A correctly scoped policy returns an empty list. |
| `test_deny_statement_ignored` | `Effect: "Deny"` never produces a finding. |
| `test_dangerous_action_without_condition` | `iam:CreateAccessKey` without `Condition` is flagged. |

## Remediation example

Before — `samples/vulnerable-admin.json`:

    { "Effect": "Allow", "Action": "*", "Resource": "*" }

After — `samples/fixed-admin.json`:

    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::travel-assets", "arn:aws:s3:::travel-assets/*"]
    }

Scanner output for the fixed policy: no findings.

## Design decisions

**Why static analysis of JSON, not a live API call?**
No credentials needed, runs before deployment, deterministic, fast. This is a triage layer, not a replacement for IAM Access Analyzer.

**Why exit code 1 on CRITICAL/HIGH?**
If the tool cannot fail a build, it cannot gate a merge.

**Why `Effect: Deny` is ignored?**
A Deny statement can only remove permissions, never add them. Flagging it would produce false positives.

**Why only 4 rules?**
These four cover the mistakes that appear in real code reviews. The tool is deliberately small so every rule is testable and defensible.

## Scope and limitations

**What it does:** static analysis of AWS IAM policy JSON (files or directories), flags four rule violations with severity levels, exits 1 on CRITICAL/HIGH.

**What it does NOT do:** does not call cloud APIs, does not need credentials, does not evaluate `NotAction` / `NotResource` / `Principal` / SCPs, does not replace IAM Access Analyzer or a full CSPM.

## Roadmap

- [x] wildcard-action rule (CRITICAL)
- [x] wildcard-resource rule (HIGH)
- [x] dangerous-action-no-condition rule (HIGH)
- [x] parse-error rule (ERROR)
- [x] JSON output (--json)
- [x] Exit-code contract (0/1/2)
- [x] GitHub Actions CI
- [x] 4 automated tests
- [ ] Rule IDs (IAM001, IAM002, ...) for stable filtering
- [ ] --severity flag to filter output
- [ ] SARIF output for GitHub code scanning
- [ ] PyPI package

## License

MIT © 2026 Mohammad Al-Shahrour
