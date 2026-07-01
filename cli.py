"""Local orchestrator. Three commands:

  python cli.py graph [--dry-run --fixture path] [--out file.json]
  python cli.py init  [--top N]
  python cli.py teardown

`graph` and `init` hit live AWS by default; --dry-run runs the same
pipeline against a fixture export so the whole graph -> agent -> decoy-spec
flow can be sanity-checked with no AWS credentials, and --dry-run also
stubs the Claude call so it needs no ANTHROPIC_API_KEY either.
"""
from __future__ import annotations

import argparse
import json
import sys

from agent import call_agent
from decoys import deploy_decoy, teardown_all
from graph import build_graph, build_graph_from_export, escalation_paths


def _fake_agent_response(paths: list[dict], already_deployed=None, client=None) -> dict:
    """Deterministic stand-in for call_agent(): ranks by fewest hops, no API call."""
    ranked = sorted(paths, key=lambda p: p["hops"])[:3]
    decoys = [
        {
            "path_id": p["path_id"],
            "type": "iam_role",
            "name": f"decoy-{p['path'][-1].split('/')[-1]}",
            "description": p["description"],
            "lure_content": "dry-run decoy, not deployed",
        }
        for p in ranked
    ]
    return {"ranked_paths": ranked, "decoys": decoys}


def cmd_graph(args: argparse.Namespace) -> None:
    if args.dry_run:
        with open(args.fixture) as f:
            export = json.load(f)
        g = build_graph_from_export(export)
    else:
        g = build_graph()

    paths = escalation_paths(g)
    output = {
        "nodes": [{"id": n, **{k: (list(v) if isinstance(v, set) else v) for k, v in d.items()}} for n, d in g.nodes(data=True)],
        "escalation_paths": paths,
    }

    text = json.dumps(output, indent=2, default=list)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text)
    else:
        print(text)


def cmd_init(args: argparse.Namespace) -> None:
    if args.dry_run:
        with open(args.fixture) as f:
            export = json.load(f)
        g = build_graph_from_export(export)
        agent_fn = _fake_agent_response
    else:
        g = build_graph()
        agent_fn = call_agent

    paths = escalation_paths(g)
    plan = agent_fn(paths)

    deployed = []
    for spec in plan.get("decoys", [])[: args.top]:
        if args.dry_run:
            print(f"[dry-run] would deploy {spec['type']} decoy: {spec['name']}")
            continue
        result = deploy_decoy(spec)
        deployed.append(result)
        print(f"deployed {result['type']} decoy: {result['arn']}")

    if not args.dry_run:
        print(json.dumps({"deployed": deployed}, indent=2))


def cmd_teardown(args: argparse.Namespace) -> None:
    deleted = teardown_all()
    print(json.dumps({"deleted": deleted}, indent=2))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="decoygraph")
    sub = parser.add_subparsers(dest="command", required=True)

    graph_p = sub.add_parser("graph", help="build the IAM escalation graph and print it")
    graph_p.add_argument("--dry-run", action="store_true")
    graph_p.add_argument("--fixture", default="tests/fixtures/sample_export.json")
    graph_p.add_argument("--out")
    graph_p.set_defaults(func=cmd_graph)

    init_p = sub.add_parser("init", help="scan, rank paths, deploy initial decoys")
    init_p.add_argument("--dry-run", action="store_true")
    init_p.add_argument("--fixture", default="tests/fixtures/sample_export.json")
    init_p.add_argument("--top", type=int, default=3)
    init_p.set_defaults(func=cmd_init)

    teardown_p = sub.add_parser("teardown", help="delete every decoygraph:decoy=true resource")
    teardown_p.set_defaults(func=cmd_teardown)

    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
