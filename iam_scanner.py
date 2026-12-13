import json, sys, argparse
from pathlib import Path

DANGEROUS_ACTIONS = {
    "iam:*", "iam:createaccesskey", "iam:attachuserpolicy",
    "iam:putuserpolicy", "sts:assumerole", "s3:*",
    "s3:deletebucket", "s3:putbucketpolicy", "kms:*", "ec2:*",
}

def _iter_statements(policy):
    s = policy.get("Statement")
    if isinstance(s, dict): yield s
    elif isinstance(s, list): yield from s

def _as_list(v):
    if v is None: return []
    return v if isinstance(v, list) else [v]

def scan_policy(path: Path):
    findings = []
    try:
        doc = json.loads(path.read_text())
    except Exception as e:
        return [{"severity": "ERROR", "rule": "parse-error",
                 "file": str(path), "detail": str(e)}]

    for i, stmt in enumerate(_iter_statements(doc)):
        if stmt.get("Effect") != "Allow":
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action"))]
        resources = _as_list(stmt.get("Resource"))
        conditions = stmt.get("Condition") or {}

        if "*" in actions:
            findings.append({"severity": "CRITICAL", "rule": "wildcard-action",
                "file": str(path),
                "detail": f"Statement {i}: Action '*' grants all permissions"})
        else:
            for a in actions:
                if a in DANGEROUS_ACTIONS or a.endswith(":*"):
                    if not conditions:
                        findings.append({"severity": "HIGH",
                            "rule": "dangerous-action-no-condition",
                            "file": str(path),
                            "detail": f"Statement {i}: '{a}' without Condition"})

        if "*" in resources:
            findings.append({"severity": "HIGH", "rule": "wildcard-resource",
                "file": str(path),
                "detail": f"Statement {i}: Resource '*' scopes to all resources"})
    return findings

def main():
    ap = argparse.ArgumentParser(description="Scan IAM policy JSON for risky permissions")
    ap.add_argument("path", help="File or directory of IAM policy JSON")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args()

    root = Path(args.path)
    files = [root] if root.is_file() else sorted(root.rglob("*.json"))
    findings = [f for p in files for f in scan_policy(p)]

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No findings.")
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['rule']} :: {f['file']} :: {f['detail']}")

    sys.exit(1 if any(f["severity"] in ("CRITICAL", "HIGH") for f in findings) else 0)

if __name__ == "__main__":
    main()