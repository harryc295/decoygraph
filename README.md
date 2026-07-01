# decoygraph

Graph-informed adaptive deception for AWS IAM. decoygraph maps
privilege-escalation paths in an AWS account the way an attacker would,
places decoy resources directly on the paths most likely to be walked, and
adapts live when an attacker touches one.

Static attack-graph tools (PMapper, cloudsplaining) show you where
escalation is possible and stop there. Static deception tools (honeypot
IAM users, canary tokens) place decoys with no idea which ones an attacker
would reach. decoygraph uses the graph to decide where to plant decoys,
then re-ranks and redeploys the moment an attacker touches one. Redeploying
on touch turns a one-shot tripwire into an ongoing loop.

---

## Architecture

```
                     ┌─────────────────────┐
  boto3 IAM scan ──▶ │   graph.py            │  static privesc rule table
                     │   (networkx graph)     │  (PassRole+UpdateFunctionCode,
                     └──────────┬──────────┘   PassRole+RunInstances, AssumeRole
                                │               chains, self-privesc policy edits)
                                ▼
                     ┌─────────────────────┐
                     │   agent.py            │  Claude tool-calling: ranks
                     │   (Claude ranks paths, │  escalation paths by plausibility,
                     │    writes decoy specs) │  generates decoy name/content
                     └──────────┬──────────┘
                                ▼
                     ┌─────────────────────┐
                     │   decoys.py           │  boto3: creates IAM role / S3
                     │   (deploy/teardown)    │  bucket / Secrets Manager decoys
                     └──────────┬──────────┘
                                ▼
        CloudTrail ──▶ EventBridge rule (matches decoy-relevant event names)
                                │
                                ▼
                     ┌─────────────────────┐
                     │  lambda_function.py   │  confirms the touched resource
                     │  (responder Lambda)    │  is really a decoy, logs the
                     └──────────┬──────────┘   event, re-ranks, deploys next
                                │               decoy, alerts via SNS
                     DynamoDB (state) ── SNS (alerts)
```

Decoys are deployed and torn down by the agent loop at runtime (`decoys.py`,
called from `cli.py` locally and from `lambda_function.py` on each trigger),
not by Terraform. Terraform only stands up the static control plane:
CloudTrail, the EventBridge rule, the Lambda and its execution role, the
DynamoDB state table, and the SNS topic.

## Escalation primitives (v1)

IAM-only graph: roles, users, attached/inline policies, trust
relationships. No resource policies or condition evaluation yet (see
`# ponytail:` comments in `graph.py` for the exact scope of that
simplification). Rules currently detected:

| Primitive | Why it matters |
|---|---|
| `iam:PassRole` + `lambda:CreateFunction`/`UpdateFunctionCode` | Run arbitrary code as the passed role |
| `iam:PassRole` + `ec2:RunInstances` | Code on the new instance runs as the passed role |
| `iam:CreateAccessKey` | Mint keys for any IAM user, impersonate them |
| `iam:AttachUserPolicy` / `iam:PutUserPolicy` | Self-privesc to AdministratorAccess |
| `iam:AttachRolePolicy` | Escalate any role reachable via PassRole/AssumeRole |
| Multi-hop `sts:AssumeRole` chains | Trust-policy edges chained up to 4 hops to reach a role with one of the above |

## Prerequisites

| Tool | Minimum version |
|---|---|
| Terraform | 1.3+ |
| AWS CLI | 2.x (configured with `aws configure`) |
| Python | 3.11+ |
| Anthropic API key | for `agent.py` — [console.anthropic.com](https://console.anthropic.com) |

## Setup

**1 — Local install**

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...
```

**2 — Dry run against the bundled fixture (no AWS calls, no API key needed)**

```bash
python cli.py graph --dry-run
python cli.py init --dry-run
pytest
```

**3 — Deploy the control plane**

```bash
cd terraform
terraform init
terraform apply -var="sns_email=you@example.com" -var="anthropic_api_key=$ANTHROPIC_API_KEY"
```

This creates real AWS resources: a CloudTrail trail, an S3 bucket for its
logs, a DynamoDB table, an SNS topic, a Lambda, and its IAM role. Most of
this sits inside AWS's free tier for a personal test account, but
CloudTrail and DynamoDB bill past free-tier limits. Check your account
before applying. **Use a disposable AWS test account, not your production
one.**

**4 — Seed the initial decoys**

```bash
python cli.py init
```

Scans your real IAM landscape, ranks escalation paths, and deploys decoys
on the top 3. From here the Lambda takes over: any `AssumeRole`,
`GetSecretValue`, or similar call against a decoy resource re-triggers the
loop.

**5 — Tear down**

```bash
python cli.py teardown   # removes every decoygraph-* resource
cd terraform && terraform destroy
```

## Local development

```bash
pytest                        # graph rule logic + decoy naming/tagging, no AWS creds needed
terraform fmt -check           # in terraform/
terraform validate             # in terraform/, after `terraform init -backend=false`
```

`tests/fixtures/sample_export.json` is a small hand-written IAM export with
a deliberate 2-hop escalation chain (`user/alice` → `role/ci-deploy-role` →
`role/admin-role`) plus two direct escalations, used by both the test suite
and `cli.py --dry-run` so the full graph → agent → decoy-spec pipeline can
be exercised without touching AWS.

## Demo: simulated attack

1. `terraform apply` on a disposable test account, then `python cli.py init`.
2. From a separate IAM identity in that account (playing the attacker),
   run recon (`aws iam list-roles`, `aws s3 ls`) and try assuming or reading
   whatever decoygraph-named resource looks most tempting.
3. Watch CloudWatch Logs for `decoygraph-responder`: the touch gets logged
   to DynamoDB, the graph re-ranks, and a new decoy appears within seconds.
4. Check the SNS-subscribed inbox for the alert.

## Known limits

- Only allow-listed actions are evaluated: no Deny, Condition, or
  resource-ARN logic. `iam:SimulatePrincipalPolicy` would close that gap,
  at the cost of many more API calls per scan.
- Resource policies (S3 bucket policies, KMS key policies, cross-account
  trust granted via resource policy rather than IAM trust policy) aren't
  in the graph yet. IAM trust policies only.
- S3 `GetObject`/`ListObjectsV2` decoy detection needs
  `enable_s3_data_events = true` in Terraform, off by default because it
  bills per data event on accounts with real S3 traffic.
- Every trigger runs a full IAM re-scan (`build_graph()`), which stays
  simple and always current but adds latency if decoys get touched in
  rapid succession. A cached graph with incremental invalidation would fix
  that; unnecessary at demo scale.
