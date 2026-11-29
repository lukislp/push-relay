output "user_arn" {
  description = "ARN of the Worker's IAM user. The function resource policies name it as the only allowed principal."
  value       = aws_iam_user.edge.arn
}

output "user_name" {
  description = "Name of the Worker's IAM user, for the access key commands in docs/ops/aws-setup.md."
  value       = aws_iam_user.edge.name
}
