import json
from iam_scanner import scan_policy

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