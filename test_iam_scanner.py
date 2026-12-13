import json
from iam_scanner import scan_policy, filter_by_severity, format_sarif


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


def test_wildcard_action_and_resource(tmp_path):
    p = _write(tmp_path, "bad.json",
               {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    rules = {f["rule"] for f in scan_policy(p)}
    assert "wildcard-action" in rules
    assert "wildcard-resource" in rules


def test_scoped_policy_clean(tmp_path):
    p = _write(tmp_path, "ok.json", {"Statement": [{
        "Effect": "Allow", "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::bucket/*"}]})
    assert scan_policy(p) == []


def test_deny_statement_ignored(tmp_path):
    p = _write(tmp_path, "deny.json",
               {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
    assert scan_policy(p) == []


def test_dangerous_action_without_condition(tmp_path):
    p = _write(tmp_path, "risky.json", {"Statement": [{
        "Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"}]})
    rules = {f["rule"] for f in scan_policy(p)}
    assert "dangerous-action-no-condition" in rules


def test_rule_ids_present(tmp_path):
    p = _write(tmp_path, "bad.json",
               {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    for f in scan_policy(p):
        assert "rule_id" in f
        assert f["rule_id"].startswith("IAM")


def test_filter_by_severity():
    findings = [
        {"severity": "CRITICAL", "rule": "wildcard-action", "rule_id": "IAM001", "file": "x", "detail": ""},
        {"severity": "HIGH", "rule": "wildcard-resource", "rule_id": "IAM002", "file": "x", "detail": ""},
        {"severity": "INFO", "rule": "test", "rule_id": "IAM999", "file": "x", "detail": ""},
    ]
    assert len(filter_by_severity(findings, "CRITICAL")) == 1
    assert len(filter_by_severity(findings, "HIGH")) == 2
    assert len(filter_by_severity(findings, "INFO")) == 3


def test_sarif_output_valid():
    findings = [{
        "severity": "CRITICAL", "rule": "wildcard-action",
        "rule_id": "IAM001", "file": "test.json",
        "detail": "Statement 0: Action '*' grants all permissions",
    }]
    sarif = json.loads(format_sarif(findings))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "iam-cyber-security-scanner"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["ruleId"] == "IAM001"


def test_sarif_empty():
    sarif = json.loads(format_sarif([]))
    assert sarif["runs"][0]["results"] == []
