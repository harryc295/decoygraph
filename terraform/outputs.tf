output "lambda_function_name" {
  description = "Name of the decoygraph responder Lambda function"
  value       = aws_lambda_function.responder.function_name
}

output "lambda_function_arn" {
  description = "ARN of the decoygraph responder Lambda function"
  value       = aws_lambda_function.responder.arn
}

output "lambda_role_arn" {
  description = "ARN of the Lambda execution IAM role"
  value       = aws_iam_role.lambda_role.arn
}

output "sns_topic_arn" {
  description = "ARN of the decoygraph alerts SNS topic"
  value       = aws_sns_topic.alerts.arn
}

output "dynamodb_table_name" {
  description = "Name of the DynamoDB event/decoy state table"
  value       = aws_dynamodb_table.events.name
}

output "dynamodb_table_arn" {
  description = "ARN of the DynamoDB event/decoy state table"
  value       = aws_dynamodb_table.events.arn
}

output "cloudtrail_arn" {
  description = "ARN of the decoygraph CloudTrail trail"
  value       = aws_cloudtrail.decoygraph.arn
}

output "eventbridge_rule_arn" {
  description = "ARN of the EventBridge rule matching decoy-relevant CloudTrail events"
  value       = aws_cloudwatch_event_rule.decoy_touch.arn
}

output "cloudtrail_log_bucket" {
  description = "Name of the S3 bucket CloudTrail writes logs to"
  value       = aws_s3_bucket.cloudtrail_logs.bucket
}

output "account_id" {
  description = "AWS account ID where resources are deployed"
  value       = data.aws_caller_identity.current.account_id
}
