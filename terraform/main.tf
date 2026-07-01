terraform {
  required_version = ">= 1.3.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "decoygraph"
      Environment = var.environment
      ManagedBy   = "Terraform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  cloudtrail_bucket_name = "decoygraph-cloudtrail-${data.aws_caller_identity.current.account_id}"
}

# ─── CloudTrail ───────────────────────────────────────────────────────────────
# This is the only AWS-managed piece of the detection loop; decoy resources
# themselves are deployed dynamically by the Lambda (see decoys.py), not by
# Terraform, since the agent decides their name/type/content at runtime.

resource "aws_s3_bucket" "cloudtrail_logs" {
  bucket        = local.cloudtrail_bucket_name
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "cloudtrail_logs" {
  bucket = aws_s3_bucket.cloudtrail_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "cloudtrail_bucket_policy" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail_logs.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }

  statement {
    sid       = "AWSCloudTrailWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail_logs" {
  bucket = aws_s3_bucket.cloudtrail_logs.id
  policy = data.aws_iam_policy_document.cloudtrail_bucket_policy.json
}

resource "aws_cloudtrail" "decoygraph" {
  name                          = "decoygraph-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  dynamic "advanced_event_selector" {
    for_each = var.enable_s3_data_events ? [1] : []
    content {
      name = "S3 object-level events (for decoy bucket GetObject/ListObjectsV2)"

      field_selector {
        field  = "eventCategory"
        equals = ["Data"]
      }

      field_selector {
        field  = "resources.type"
        equals = ["AWS::S3::Object"]
      }
    }
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail_logs]
}

# ─── DynamoDB event/decoy state table ──────────────────────────────────────────

resource "aws_dynamodb_table" "events" {
  name         = var.dynamodb_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "event_id"

  attribute {
    name = "event_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# ─── SNS alert topic ────────────────────────────────────────────────────────────

resource "aws_sns_topic" "alerts" {
  name = var.sns_topic_name
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.sns_email
}

# ─── CloudWatch log group ────────────────────────────────────────────────────────

resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/decoygraph-responder"
  retention_in_days = var.lambda_log_retention_days
}

# ─── Lambda package ──────────────────────────────────────────────────────────────

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/.."
  output_path = "${path.module}/../decoygraph_lambda.zip"
  excludes    = ["terraform", "tests", ".git", "__pycache__", "decoygraph_lambda.zip"]
}

# ─── Responder Lambda ─────────────────────────────────────────────────────────────

resource "aws_lambda_function" "responder" {
  function_name    = "decoygraph-responder"
  description      = "Reacts to a touched decoy: logs the event, re-ranks the escalation graph, deploys the next decoy"
  role             = aws_iam_role.lambda_role.arn
  handler          = "lambda_function.handler"
  runtime          = "python3.11"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  timeout          = 120
  memory_size      = 256

  environment {
    variables = {
      DECOYGRAPH_TABLE     = aws_dynamodb_table.events.name
      DECOYGRAPH_TOPIC_ARN = aws_sns_topic.alerts.arn
      ANTHROPIC_API_KEY    = var.anthropic_api_key
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_logs]
}

# ─── EventBridge rule: react to decoy-relevant CloudTrail events ────────────────
# ponytail: matches on event name, not "did this touch a tagged decoy" --
# EventBridge event patterns can't see resource tags. lambda_function.py does
# the real filtering by checking the decoygraph- name prefix before acting,
# so a legitimate AssumeRole/GetSecretValue call gets skipped, not alerted.

resource "aws_cloudwatch_event_rule" "decoy_touch" {
  name        = "decoygraph-decoy-touch"
  description = "Matches CloudTrail events for API calls that decoy resources are designed to attract"

  event_pattern = jsonencode({
    source      = ["aws.iam", "aws.sts", "aws.secretsmanager", "aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = [
        "AssumeRole",
        "GetRole",
        "GetSecretValue",
        "DescribeSecret",
        "GetObject",
        "ListObjectsV2"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "decoy_touch_lambda" {
  rule      = aws_cloudwatch_event_rule.decoy_touch.name
  target_id = "decoygraph-responder"
  arn       = aws_lambda_function.responder.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.responder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.decoy_touch.arn
}
