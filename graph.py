"""IAM ingestion + privilege-escalation graph.

Pulls roles/users/policies via boto3, resolves each identity's effective
allowed actions, and builds a networkx graph where edges are either
sts:AssumeRole trust relationships or known privesc primitives.

# ponytail: Allow-only evaluation, no Deny/Condition/resource-ARN scoping.
# Good enough to flag real primitives cheaply; add condition-aware policy
# simulation (iam:SimulatePrincipalPolicy) if false positives matter.
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from urllib.parse import unquote

import networkx as nx

MAX_PATH_HOPS = 4


def action_allowed(actions: set[str], wanted: str) -> bool:
    return any(fnmatch.fnmatch(wanted, pattern) for pattern in actions)


def extract_actions(policy_document: dict) -> set[str]:
    """Pure function: policy document -> set of Allow'd action patterns."""
    actions: set[str] = set()
    for stmt in policy_document.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        stmt_actions = stmt.get("Action", [])
        if isinstance(stmt_actions, str):
            stmt_actions = [stmt_actions]
        actions.update(stmt_actions)
    return actions


def extract_trust_principals(assume_role_policy: dict) -> list[str]:
    """Pure function: trust policy -> list of principal ARNs/services that can assume it."""
    principals: list[str] = []
    for stmt in assume_role_policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})
        if principal == "*":
            principals.append("*")
            continue
        for value in principal.values():
            principals.extend(value if isinstance(value, list) else [value])
    return principals


# Each rule: (name, required action patterns, human description).
# A rule fires when the identity's action set covers every pattern.
PRIVESC_RULES = [
    (
        "pass_role_lambda",
        ["iam:PassRole", "lambda:UpdateFunctionCode"],
        "Can pass a role to a Lambda function and rewrite its code -> "
        "runs arbitrary code as that role",
    ),
    (
        "pass_role_lambda_create",
        ["iam:PassRole", "lambda:CreateFunction"],
        "Can pass a role to a new Lambda function -> runs arbitrary code as that role",
    ),
    (
        "pass_role_ec2",
        ["iam:PassRole", "ec2:RunInstances"],
        "Can pass a role to a new EC2 instance -> code on that instance runs as that role",
    ),
    (
        "create_access_key",
        ["iam:CreateAccessKey"],
        "Can mint access keys for IAM users -> impersonate any user with keys",
    ),
    (
        "attach_user_policy",
        ["iam:AttachUserPolicy"],
        "Can attach managed policies to IAM users -> self-privesc to AdministratorAccess",
    ),
    (
        "put_user_policy",
        ["iam:PutUserPolicy"],
        "Can write inline policies on IAM users -> self-privesc to AdministratorAccess",
    ),
    (
        "attach_role_policy",
        ["iam:AttachRolePolicy"],
        "Can attach managed policies to IAM roles -> escalate any role it can pass/assume",
    ),
]


def rules_fired(actions: set[str]) -> list[tuple[str, str]]:
    fired = []
    for name, required, description in PRIVESC_RULES:
        if all(any(action_allowed({a}, req) for a in actions) for req in required):
            fired.append((name, description))
    return fired


@dataclass
class Identity:
    node_id: str
    kind: str  # "role" | "user"
    actions: set[str] = field(default_factory=set)
    escalations: list[tuple[str, str]] = field(default_factory=list)


def _policy_actions_for_role(iam, role_name: str) -> set[str]:
    actions: set[str] = set()
    for p in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]:
        version_id = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=version_id)
        actions |= extract_actions(doc["PolicyVersion"]["Document"])
    for name in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=name)["PolicyDocument"]
        actions |= extract_actions(doc)
    return actions


def _policy_actions_for_user(iam, user_name: str) -> set[str]:
    actions: set[str] = set()
    for p in iam.list_attached_user_policies(UserName=user_name)["AttachedPolicies"]:
        version_id = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]["DefaultVersionId"]
        doc = iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=version_id)
        actions |= extract_actions(doc["PolicyVersion"]["Document"])
    for name in iam.list_user_policies(UserName=user_name)["PolicyNames"]:
        doc = iam.get_user_policy(UserName=user_name, PolicyName=name)["PolicyDocument"]
        actions |= extract_actions(doc)
    return actions


def _assemble_graph(identities: list[dict]) -> nx.DiGraph:
    """Pure graph construction from already-resolved identities. Shared by
    the live boto3 path and the fixture/export path so both go through the
    exact same escalation logic."""
    g = nx.DiGraph()
    for ident in identities:
        escalations = rules_fired(ident["actions"])
        g.add_node(
            ident["node_id"],
            kind=ident["kind"],
            actions=ident["actions"],
            escalations=escalations,
            arn=ident.get("arn", ""),
        )
    for ident in identities:
        for principal in ident.get("trust_principals", []):
            g.add_edge(principal, ident["node_id"], via="sts:AssumeRole")
    return g


def build_graph(iam_client=None) -> nx.DiGraph:
    """Scans the account's IAM roles/users and builds the escalation graph."""
    iam = iam_client
    if iam is None:
        import boto3

        iam = boto3.client("iam")

    identities = []
    for role in iam.get_paginator("list_roles").paginate().search("Roles"):
        name = role["RoleName"]
        trust_doc = role.get("AssumeRolePolicyDocument")
        if isinstance(trust_doc, str):
            trust_doc = json.loads(unquote(trust_doc))
        identities.append(
            {
                "node_id": f"role/{name}",
                "kind": "role",
                "actions": _policy_actions_for_role(iam, name),
                "trust_principals": extract_trust_principals(trust_doc or {}),
                "arn": role["Arn"],
            }
        )

    for user in iam.get_paginator("list_users").paginate().search("Users"):
        name = user["UserName"]
        identities.append(
            {
                "node_id": f"user/{name}",
                "kind": "user",
                "actions": _policy_actions_for_user(iam, name),
                "trust_principals": [],
                "arn": user["Arn"],
            }
        )

    return _assemble_graph(identities)


def build_graph_from_export(export: dict) -> nx.DiGraph:
    """Builds the graph from a plain-dict export instead of live boto3 calls.
    Used by `cli.py graph --dry-run` and the test suite. Export shape:
    {"roles": [{"name", "actions": [...], "trust_principals": [...]}],
     "users": [{"name", "actions": [...]}]}
    """
    identities = []
    for role in export.get("roles", []):
        identities.append(
            {
                "node_id": f"role/{role['name']}",
                "kind": "role",
                "actions": set(role.get("actions", [])),
                "trust_principals": role.get("trust_principals", []),
                "arn": role.get("arn", ""),
            }
        )
    for user in export.get("users", []):
        identities.append(
            {
                "node_id": f"user/{user['name']}",
                "kind": "user",
                "actions": set(user.get("actions", [])),
                "trust_principals": [],
                "arn": user.get("arn", ""),
            }
        )
    return _assemble_graph(identities)


def path_id(path: list[str]) -> str:
    """Stable id for a path so decoy specs and stored events can reference it."""
    return "->".join(path)


def escalation_paths(g: nx.DiGraph) -> list[dict]:
    """Every path (<= MAX_PATH_HOPS) from an existing node into a node with a
    fired privesc rule. Single-node paths are identities that can escalate
    from their own permissions with no assume-role hop required."""
    targets = [n for n, d in g.nodes(data=True) if d.get("escalations")]
    paths: list[dict] = []

    def _entry(path: list[str], name: str, description: str, hops: int) -> dict:
        return {
            "path": path,
            "path_id": path_id(path),
            "primitive": name,
            "description": description,
            "hops": hops,
        }

    for target in targets:
        for name, description in g.nodes[target]["escalations"]:
            paths.append(_entry([target], name, description, 0))

    for source in g.nodes:
        for target in targets:
            if source == target or source not in g:
                continue
            for path in nx.all_simple_paths(g, source, target, cutoff=MAX_PATH_HOPS):
                for name, description in g.nodes[target]["escalations"]:
                    paths.append(_entry(path, name, description, len(path) - 1))

    return paths
