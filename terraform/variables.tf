variable "aws_region" {
  description = "AWS region to deploy the control plane in"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment tag applied to all resources"
  type        = string
  default     = "production"
}

variable "dynamodb_table_name" {
  description = "Name of the DynamoDB table storing decoy-touch events and decoy deployment records"
  type        = string
  default     = "decoygraph_events"
}

variable "sns_topic_name" {
  description = "Name of the SNS topic for decoy-triggered alerts"
  type        = string
  default     = "decoygraph-alerts"
}

variable "sns_email" {
  description = "Email address to subscribe to decoy alerts (confirm the subscription email AWS sends)"
  type        = string
}

variable "anthropic_api_key" {
  description = "Anthropic API key the responder Lambda uses to re-rank paths and generate the next decoy. Stored as a plain Lambda env var here for demo simplicity -- move to Secrets Manager before running this against anything beyond a disposable test account."
  type        = string
  sensitive   = true
}

variable "lambda_log_retention_days" {
  description = "CloudWatch Logs retention in days for the Lambda log group"
  type        = number
  default     = 30
}

variable "enable_s3_data_events" {
  description = "Whether to enable CloudTrail S3 data-event logging so GetObject/ListObjectsV2 on decoy buckets are captured. Off by default: management events alone already cover the IAM role and Secrets Manager decoys, and S3 data events add cost on accounts with real S3 traffic."
  type        = bool
  default     = false
}
