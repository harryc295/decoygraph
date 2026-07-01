"""Single Lambda handler: fires on an EventBridge rule matching CloudTrail
events that touched a decoygraph decoy resource. Logs the attacker event,
re-ranks the escalation graph, deploys the next decoy, alerts via SNS.

Wired by terraform/main.tf: CloudTrail -> EventBridge rule -> this Lambda.
Table stores two record shapes distinguished by item_type: "event" (an
attacker touching a decoy) and "decoy" (a deployment, so we know which
path_ids already have a decoy and don't repeat them).
"""
from __future__ import annotations

import json
import os
import time
import uuid

import boto3

from agent import call_agent
from decoys import NAME_PREFIX, deploy_decoy
from graph import build_graph, escalation_paths

TABLE_NAME = os.environ.get("DECOYGRAPH_TABLE", "decoygraph_events")
TOPIC_ARN = os.environ.get("DECOYGRAPH_TOPIC_ARN")

dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")


def _decoy_arn_from_event(detail: dict) -> str | None:
    """Best-effort ARN extraction from a CloudTrail event: request/response
    parameters vary by API, so check the common fields for IAM role, S3
    bucket, and Secrets Manager targets."""
    params = detail.get("requestParameters") or {}
    for key in ("roleArn", "resourceArn", "secretId"):
        if params.get(key):
            return params[key]
    if params.get("bucketName"):
        return f"arn:aws:s3:::{params['bucketName']}"
    if params.get("roleName"):
        return f"arn:aws:iam::{detail.get('recipientAccountId', '')}:role/{params['roleName']}"
    return None


def _is_decoy_arn(arn: str) -> bool:
    """Every decoy is named with NAME_PREFIX (decoys.py) -- checking that
    instead of a live Resource Groups Tagging API call keeps this cheap and
    avoids granting the Lambda an extra permission just to filter noise. The
    EventBridge rule matches broad event names (AssumeRole, GetSecretValue,
    ...) so this is what stops a legitimate call from triggering the loop."""
    resource_name = arn.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    return resource_name.startswith(NAME_PREFIX)


def record_decoy(table, spec: dict, deployed: dict) -> None:
    table.put_item(
        Item={
            "event_id": str(uuid.uuid4()),
            "item_type": "decoy",
            "path_id": spec.get("path_id", ""),
            "arn": deployed["arn"],
            "resource_type": deployed["type"],
            "deployed_at": str(time.time()),
        }
    )


def handler(event, context):
    detail = event.get("detail", event)
    decoy_arn = _decoy_arn_from_event(detail)
    if decoy_arn is None:
        return {"skipped": "no resource ARN in event"}
    if not _is_decoy_arn(decoy_arn):
        return {"skipped": "not a decoy resource", "arn": decoy_arn}

    table = dynamodb.Table(TABLE_NAME)
    table.put_item(
        Item={
            "event_id": detail.get("eventID", str(uuid.uuid4())),
            "item_type": "event",
            "timestamp": detail.get("eventTime", ""),
            "decoy_arn": decoy_arn,
            "event_name": detail.get("eventName", ""),
            "source_ip": detail.get("sourceIPAddress", ""),
            "user_identity": json.dumps(detail.get("userIdentity", {})),
            "raw_event": json.dumps(detail),
        }
    )

    g = build_graph()
    paths = escalation_paths(g)
    already_deployed = [
        item["path_id"] for item in table.scan().get("Items", []) if item.get("item_type") == "decoy"
    ]
    plan = call_agent(paths, already_deployed=already_deployed)

    deployed = []
    for spec in plan.get("decoys", [])[:1]:  # one fresh decoy per trigger
        result = deploy_decoy(spec)
        record_decoy(table, spec, result)
        deployed.append(result)

    if TOPIC_ARN:
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="decoygraph: decoy triggered",
            Message=(
                f"Decoy touched: {decoy_arn}\n"
                f"Event: {detail.get('eventName')} from {detail.get('sourceIPAddress')}\n"
                f"New decoy deployed: {deployed}"
            ),
        )

    return {"decoy_arn": decoy_arn, "new_decoys": deployed}
