output "deploy_role_arn" {
  description = "ARN of the role GitHub Actions assumes. Store it as the environment secret AWS_DEPLOY_ROLE_ARN (a secret: the ARN holds the account id)."
  value       = aws_iam_role.deploy.arn
}

output "state_bucket" {
  description = "Name of the state bucket. Store it as the environment variable TF_STATE_BUCKET."
  value       = aws_s3_bucket.state.id
}

output "oidc_provider_arn" {
  description = "ARN of the GitHub OIDC provider."
  value       = aws_iam_openid_connect_provider.github.arn
}

output "budget_name" {
  description = "Name of the monthly cost budget."
  value       = aws_budgets_budget.monthly.name
}

output "execution_boundary_arn" {
  description = "ARN of the permissions boundary every execution role must carry."
  value       = aws_iam_policy.exec_boundary.arn
}

output "edge_boundary_arn" {
  description = "ARN of the permissions boundary every edge user must carry."
  value       = aws_iam_policy.edge_boundary.arn
}
output "rotation_role_arns" {
  description = "ARN of the key rotation role of each app in rotation_apps. Store each one as the environment secret AWS_ROTATION_ROLE_ARN of the GitHub environment rotation-APP (a secret: the ARN holds the account id)."
  value       = { for app, role in aws_iam_role.rotate : app => role.arn }
}