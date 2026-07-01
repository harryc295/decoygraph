import json
from pathlib import Path

from graph import (
    action_allowed,
    build_graph_from_export,
    escalation_paths,
    extract_actions,
    extract_trust_principals,
    path_id,
    rules_fired,
)

SAMPLE_EXPORT = json.loads((Path(__file__).parent / "fixtures" / "sample_export.json").read_text())


def test_extract_actions_allow_only():
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"]},
            {"Effect": "Deny", "Action": "s3:DeleteObject"},
            {"Effect": "Allow", "Action": "iam:PassRole"},
        ]
    }
    assert extract_actions(doc) == {"s3:GetObject", "s3:PutObject", "iam:PassRole"}


def test_extract_trust_principals():
    trust = {
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:role/x"}, "Action": "sts:AssumeRole"},
            {
                "Effect": "Allow",
                "Principal": {"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            },
        ]
    }
    principals = extract_trust_principals(trust)
    assert "arn:aws:iam::1:role/x" in principals
    assert "ec2.amazonaws.com" in principals
    assert "lambda.amazonaws.com" in principals


def test_action_allowed_wildcard():
    assert action_allowed({"iam:*"}, "iam:PassRole")
    assert action_allowed({"*"}, "anything:Here")
    assert not action_allowed({"s3:GetObject"}, "iam:PassRole")


def test_rules_fired_pass_role_lambda():
    fired = rules_fired({"iam:PassRole", "lambda:UpdateFunctionCode"})
    names = [name for name, _ in fired]
    assert "pass_role_lambda" in names


def test_rules_fired_none_for_benign_actions():
    assert rules_fired({"s3:GetObject", "logs:PutLogEvents"}) == []


def test_build_graph_from_export_direct_escalations():
    g = build_graph_from_export(SAMPLE_EXPORT)
    paths = escalation_paths(g)
    direct_ids = {p["path_id"] for p in paths if p["hops"] == 0}
    assert "role/lambda-exec-role" in direct_ids
    assert "user/bob" in direct_ids


def test_build_graph_from_export_multi_hop_chain():
    g = build_graph_from_export(SAMPLE_EXPORT)
    paths = escalation_paths(g)
    chain = [p for p in paths if p["path"] == ["user/alice", "role/ci-deploy-role", "role/admin-role"]]
    assert chain, "expected alice -> ci-deploy-role -> admin-role escalation path"
    assert chain[0]["hops"] == 2
    assert chain[0]["path_id"] == "user/alice->role/ci-deploy-role->role/admin-role"


def test_path_id_stable():
    assert path_id(["a", "b", "c"]) == "a->b->c"
