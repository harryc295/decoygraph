"""boto3 decoy resource deploy/teardown.

Decoys are dynamic -- deployed and torn down by the agent loop at runtime,
not managed by Terraform. Everything gets tagged decoygraph:decoy=true so
teardown_all() can sweep the account clean via the Resource Groups Tagging
API instead of tracking state locally.
"""
from __future__ import annotations

import json
import re
import time

DECOY_TAG_KEY = "decoygraph:decoy"
PATH_TAG_KEY = "decoygraph:path-id"

# Every decoy name carries this prefix so the Lambda's IAM policy can be
# scoped to arn:*:*:*decoygraph-* instead of needing Resource: "*" -- if
# the agent-generated name doesn't already start with it, we add it here
# rather than trusting the model's output to stay in scope.
NAME_PREFIX = "decoygraph-"


def _prefixed(cleaned: str, fallback: str) -> str:
    body = cleaned or fallback
    return body if body.startswith(NAME_PREFIX) else f"{NAME_PREFIX}{body}"


def sanitize_role_name(name: str) -> str:
    """IAM role names: alnum + _+=,.@- , 1-64 chars."""
    cleaned = re.sub(r"[^A-Za-z0-9_+=,.@-]", "-", name)
    return _prefixed(cleaned, "role")[:64]


def sanitize_bucket_name(name: str) -> str:
    """S3 bucket names: lowercase alnum + '-', 3-63 chars, globally unique."""
    cleaned = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")
    return f"{_prefixed(cleaned, 'bucket')[:54]}-{int(time.time())}"


def sanitize_secret_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9/_+=.@-]", "-", name)
    return _prefixed(cleaned, "secret")[:256]


def _tags(spec: dict) -> list[dict]:
    return [
        {"Key": DECOY_TAG_KEY, "Value": "true"},
        {"Key": PATH_TAG_KEY, "Value": spec.get("path_id", "")},
    ]


def deploy_iam_role_decoy(spec: dict, iam_client=None) -> dict:
    """Creates a decoy IAM role. Trust policy explicitly denies AssumeRole
    for everyone, so the decoy can never actually grant access even if
    something else in the account is misconfigured -- but sts:AssumeRole
    attempts against it still land in CloudTrail as AccessDenied events,
    which is the signal we're after."""
    iam = iam_client
    if iam is None:
        import boto3

        iam = boto3.client("iam")

    role_name = sanitize_role_name(spec["name"])
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}],
    }

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Description=spec.get("description", "decoy"),
        Tags=_tags(spec),
    )
    return {"type": "iam_role", "name": role_name, "arn": role["Role"]["Arn"]}


def deploy_s3_bucket_decoy(spec: dict, s3_client=None) -> dict:
    s3 = s3_client
    if s3 is None:
        import boto3

        s3 = boto3.client("s3")

    bucket_name = sanitize_bucket_name(spec["name"])
    s3.create_bucket(Bucket=bucket_name)
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_tagging(Bucket=bucket_name, Tagging={"TagSet": _tags(spec)})

    lure_key = spec.get("lure_key", "credentials-backup.txt")
    s3.put_object(
        Bucket=bucket_name,
        Key=lure_key,
        Body=spec.get("lure_content", "decoy -- no real credentials here").encode(),
    )
    return {"type": "s3_bucket", "name": bucket_name, "arn": f"arn:aws:s3:::{bucket_name}"}


def deploy_secret_decoy(spec: dict, secrets_client=None) -> dict:
    sm = secrets_client
    if sm is None:
        import boto3

        sm = boto3.client("secretsmanager")

    secret_name = sanitize_secret_name(spec["name"])
    result = sm.create_secret(
        Name=secret_name,
        Description=spec.get("description", "decoy"),
        SecretString=spec.get("lure_content", json.dumps({"note": "decoy"})),
        Tags=_tags(spec),
    )
    return {"type": "secret", "name": secret_name, "arn": result["ARN"]}


DEPLOYERS = {
    "iam_role": deploy_iam_role_decoy,
    "s3_bucket": deploy_s3_bucket_decoy,
    "secret": deploy_secret_decoy,
}
CLIENT_KEYS = {"iam_role": "iam", "s3_bucket": "s3", "secret": "secretsmanager"}


def deploy_decoy(spec: dict, clients: dict | None = None) -> dict:
    clients = clients or {}
    deployer = DEPLOYERS[spec["type"]]
    return deployer(spec, clients.get(CLIENT_KEYS[spec["type"]]))


def teardown_all(tagging_client=None, iam_client=None, s3_client=None, secrets_client=None) -> list[str]:
    """Sweeps every decoygraph:decoy=true resource from the account.

    # ponytail: relies on Resource Groups Tagging API indexing, which can
    # lag a few minutes behind resource creation. Fine for a manual
    # teardown command; add a local state file if teardown needs to be
    # instant/reliable right after deploy.
    """
    import boto3

    tagging = tagging_client or boto3.client("resourcegroupstaggingapi")
    iam = iam_client or boto3.client("iam")
    s3 = s3_client or boto3.client("s3")
    sm = secrets_client or boto3.client("secretsmanager")

    deleted = []
    paginator = tagging.get_paginator("get_resources")
    for page in paginator.paginate(TagFilters=[{"Key": DECOY_TAG_KEY, "Values": ["true"]}]):
        for resource in page["ResourceTagMappingList"]:
            arn = resource["ResourceARN"]
            if ":iam::" in arn and ":role/" in arn:
                role_name = arn.split("/")[-1]
                for policy in iam.list_attached_role_policies(RoleName=role_name)["AttachedPolicies"]:
                    iam.detach_role_policy(RoleName=role_name, PolicyArn=policy["PolicyArn"])
                iam.delete_role(RoleName=role_name)
            elif ":s3:::" in arn:
                bucket_name = arn.split(":::")[-1]
                objects = s3.list_objects_v2(Bucket=bucket_name).get("Contents", [])
                if objects:
                    s3.delete_objects(
                        Bucket=bucket_name,
                        Delete={"Objects": [{"Key": o["Key"]} for o in objects]},
                    )
                s3.delete_bucket(Bucket=bucket_name)
            elif ":secretsmanager:" in arn:
                sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
            deleted.append(arn)
    return deleted
