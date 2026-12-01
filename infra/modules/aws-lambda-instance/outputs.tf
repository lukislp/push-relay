output "function_names" {
  description = "Function names by role (register, push)."
  value       = { for k, f in aws_lambda_function.this : k => f.function_name }
}

output "function_arns" {
  description = "Function ARNs by role. The edge principal's policy is built from these."
  value       = { for k, f in aws_lambda_function.this : k => f.arn }
}

output "function_urls" {
  description = "Function URLs by role. They answer 403 to unsigned calls; the Worker is configured with them."
  value       = { for k, u in aws_lambda_function_url.this : k => u.function_url }
}

output "execution_role_arns" {
  description = "Execution role ARNs by role."
  value       = { for k, r in aws_iam_role.exec : k => r.arn }
}

output "ssm_path" {
  description = "SSM parameter path this instance's functions can read. The owner puts the keys here."
  value       = local.ssm_path
}

output "alarm_count" {
  description = "Number of CloudWatch alarms this instance creates, to budget the free alarm quota per account."
  value       = length(aws_cloudwatch_metric_alarm.throttles) + length(aws_cloudwatch_metric_alarm.errors) + length(aws_cloudwatch_metric_alarm.invocations_per_day)
}

output "alarm_topic_arns" {
  description = "ARN of the alarm notification topic in this region; empty when no alarm e-mail address was given."
  value       = [for t in aws_sns_topic.alarms : t.arn]
}
