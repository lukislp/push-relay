output "deploy_role_arn" {
  description = "Set as the environment secret AWS_DEPLOY_ROLE_ARN of the GitHub environment production (a secret: the ARN holds the account id)."
  value       = module.baseline.deploy_role_arn
}

output "state_bucket" {
  description = "Set as the environment variable TF_STATE_BUCKET."
  value       = module.baseline.state_bucket
}

output "budget_name" {
  description = "Name of the budget, for the alert test."
  value       = module.baseline.budget_name
}
output "rotation_role_arns" {
  description = "Set each as the environment secret AWS_ROTATION_ROLE_ARN of the GitHub environment rotation-APP (a secret: the ARN holds the account id)."
  value       = module.baseline.rotation_role_arns
}