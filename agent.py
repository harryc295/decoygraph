"""Claude tool-calling agent: ranks escalation paths by attacker plausibility
and generates decoy specs for the top ones. The model call is isolated in
call_agent() so tests can monkeypatch it with a canned response instead of
hitting the real API."""
from __future__ import annotations

import json
import os

MODEL = "claude-sonnet-5"

GET_PATHS_TOOL = {
    "name": "get_graph_paths",
    "description": "Returns every known privilege-escalation path found in the IAM graph.",
    "input_schema": {"type": "object", "properties": {}},
}

SUBMIT_PLAN_TOOL = {
    "name": "submit_decoy_plan",
    "description": (
        "Submit the ranked escalation paths and a decoy resource spec for "
        "each of the top paths."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "ranked_paths": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "array", "items": {"type": "string"}},
                        "primitive": {"type": "string"},
                        "plausibility": {"type": "integer", "minimum": 1, "maximum": 10},
                        "reasoning": {"type": "string"},
                    },
                    "required": ["path", "primitive", "plausibility"],
                },
            },
            "decoys": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "path_id": {"type": "string"},
                        "type": {"type": "string", "enum": ["iam_role", "s3_bucket", "secret"]},
                        "name": {"type": "string"},
                        "description": {"type": "string"},
                        "lure_content": {"type": "string"},
                    },
                    "required": ["path_id", "type", "name"],
                },
            },
        },
        "required": ["ranked_paths", "decoys"],
    },
}

SYSTEM_PROMPT = """You are a red-team analyst ranking AWS IAM privilege-escalation \
paths by how plausible they are for a real attacker to find and use, then \
designing decoy AWS resources to place directly on the most plausible paths. \
A good decoy's name and lure content should look like a believable next hop \
from the identity at the end of the path -- something an attacker doing \
recon would want to touch. Never suggest decoys that grant real elevated \
permissions; they only need to look tempting and be instrumented for \
detection."""


def path_id(path: list[str]) -> str:
    """Stable id for a path so decoys/events can reference it."""
    return "->".join(path)


def call_agent(paths: list[dict], already_deployed: list[str] | None = None, client=None) -> dict:
    """Ranks paths and returns {"ranked_paths": [...], "decoys": [...]}.

    Two-step tool use: the model calls get_graph_paths to receive the path
    data, then must call submit_decoy_plan to return structured output --
    more reliable than parsing free text out of a final message.
    """
    if client is None:
        import anthropic

        client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])

    already_deployed = already_deployed or []
    messages = [
        {
            "role": "user",
            "content": (
                "Rank the escalation paths and design decoys for the top 3. "
                "These path IDs already have decoys deployed, don't repeat "
                f"them: {already_deployed}"
            ),
        }
    ]

    kwargs = dict(model=MODEL, max_tokens=4096, system=SYSTEM_PROMPT, tools=[GET_PATHS_TOOL, SUBMIT_PLAN_TOOL])
    response = client.messages.create(messages=messages, **kwargs)

    while response.stop_reason == "tool_use":
        tool_results = []
        plan = None
        for block in response.content:
            if block.type != "tool_use":
                continue
            if block.name == "get_graph_paths":
                tool_results.append(
                    {"type": "tool_result", "tool_use_id": block.id, "content": json.dumps(paths)}
                )
            elif block.name == "submit_decoy_plan":
                plan = block.input

        if plan is not None:
            return plan

        messages.append({"role": "assistant", "content": response.content})
        messages.append({"role": "user", "content": tool_results})
        response = client.messages.create(messages=messages, **kwargs)

    return {"ranked_paths": [], "decoys": []}
