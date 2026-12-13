"""IAM Cyber Security Scanner — static analyzer for AWS IAM policies."""

import json
import sys
import argparse
from pathlib import Path

__version__ = "0.2.0"

RULES = {
    "wildcard-action": {
        "id": "IAM001",
        "severity": "CRITICAL",
        "shortDescription": "Wildcard action grants all permissions",
        "fullDescription": "Action '*' grants every permission. One compromised credential = full account takeover.",
    },
    "wildcard-resource": {
        "id": "IAM002",
        "severity": "HIGH",
        "shortDescription": "Wildcard resource applies to every resource",
        "fullDescription": "Resource '*' applies the statement to every resource in the account, breaking least privilege.",
    },
    "dangerous-action-no-condition": {
        "id": "IAM003",
        "severity": "HIGH",
        "shortDescription": "Dangerous action without Condition",
        "fullDescription": "Sensitive actions (iam:CreateAccessKey, sts:AssumeRole, s3:*, kms:*, ec2:*) granted without a Condition (e.g. MFA required).",
    },
    "parse-error": {
        "id": "IAM000",
        "severity": "ERROR",
        "shortDescription": "Malformed policy JSON",
        "fullDescription": "Malformed policy JSON — the policy cannot be evaluated.",
    },
}

SEVERITY_ORDER = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

DANGEROUS_ACTIONS = {
    "iam:*", "iam:createaccesskey", "iam:attachuserpolicy",
    "iam:putuserpolicy", "sts:assumerole", "s3:*",
    "s3:deletebucket", "s3:putbucketpolicy", "kms:*", "ec2:*",
}


def _iter_statements(policy):
    s = policy.get("Statement")
    if isinstance(s, dict):
        yield s
    elif isinstance(s, list):
        yield from s


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _finding(rule_name, path, detail):
    rule = RULES[rule_name]
    return {
        "rule": rule_name,
        "rule_id": rule["id"],
        "severity": rule["severity"],
        "file": str(path),
        "detail": detail,
    }


def scan_policy(path: Path):
    findings = []
    try:
        doc = json.loads(path.read_text())
    except Exception as e:
        return [_finding("parse-error", path, str(e))]

    for i, stmt in enumerate(_iter_statements(doc)):
        if stmt.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action"))]
        resources = _as_list(stmt.get("Resource"))
        conditions = stmt.get("Condition") or {}

        if "*" in actions:
            findings.append(_finding(
                "wildcard-action", path,
                f"Statement {i}: Action '*' grants all permissions",
            ))
        else:
            for a in actions:
                if a in DANGEROUS_ACTIONS or a.endswith(":*"):
                    if not conditions:
                        findings.append(_finding(
                            "dangerous-action-no-condition", path,
                            f"Statement {i}: '{a}' without Condition",
                        ))

        if "*" in resources:
            findings.append(_finding(
                "wildcard-resource", path,
                f"Statement {i}: Resource '*' scopes to all resources",
            ))
    return findings


def filter_by_severity(findings, min_severity):
    threshold = SEVERITY_ORDER[min_severity]
    return [
        f for f in findings
        if f["severity"] == "ERROR"
        or SEVERITY_ORDER.get(f["severity"], 0) >= threshold
    ]


def format_text(findings):
    if not findings:
        return "No findings."
    return "\n".join(
        f"[{f['severity']}] {f['rule']} ({f['rule_id']}) :: {f['file']} :: {f['detail']}"
        for f in findings
    )


def format_json(findings):
    return json.dumps(findings, indent=2)


def _sarif_level(severity):
    return {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "ERROR": "error",
    }.get(severity, "none")


def format_sarif(findings):
    used_rules = sorted({f["rule"] for f in findings})
    rules_meta = []
    for name in used_rules:
        rule = RULES[name]
        rules_meta.append({
            "id": rule["id"],
            "name": name,
            "shortDescription": {"text": rule["shortDescription"]},
            "fullDescription": {"text": rule["fullDescription"]},
            "defaultConfiguration": {"level": _sarif_level(rule["severity"])},
        })

    results = []
    for f in findings:
        results.append({
            "ruleId": RULES[f["rule"]]["id"],
            "level": _sarif_level(f["severity"]),
            "message": {"text": f["detail"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                }
            }],
        })

    return json.dumps({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "iam-cyber-security-scanner",
                    "version": __version__,
                    "informationUri": "https://github.com/Eng-MohammadAlShahrour/iam-cyber-security-scanner",
                    "rules": rules_meta,
                }
            },
            "results": results,
        }],
    }, indent=2)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="iam-scan",
        description="Static analyzer for AWS IAM policies.",
    )
    ap.add_argument("path", help="File or directory of IAM policy JSON")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text",
                    help="Output format (default: text)")
    ap.add_argument("--json", action="store_true",
                    help="Deprecated alias for --format json")
    ap.add_argument("--severity", choices=list(SEVERITY_ORDER.keys()), default="INFO",
                    help="Minimum severity to report (default: INFO)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    root = Path(args.path)
    files = [root] if root.is_file() else sorted(root.rglob("*.json"))
    findings = [f for p in files for f in scan_policy(p)]
    findings = filter_by_severity(findings, args.severity)

    fmt = "json" if args.json else args.format
    if fmt == "json":
        print(format_json(findings))
    elif fmt == "sarif":
        print(format_sarif(findings))
    else:
        print(format_text(findings))

    sys.exit(1 if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings) else 0)


if __name__ == "__main__":
    main()
