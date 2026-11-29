locals {
  tags = {
    app       = var.app_id
    component = "push-relay"
    managedBy = "opentofu"
  }
}

module "primary" {
  source = "../../modules/aws-lambda-instance"

  providers = { aws = aws.primary }

  app_id                        = var.app_id
  region                        = var.primary_region
  account_id                    = var.account_id
  name_prefix                   = var.name_prefix
  profile_path                  = var.profile_path
  package_path                  = var.package_path
  package_hash                  = var.package_hash
  edge_principal_arn            = module.edge.user_arn
  register_reserved_concurrency = var.register_reserved_concurrency
  push_reserved_concurrency     = var.push_reserved_concurrency
  alarms                        = var.alarms
  alarm_action_arns             = var.alarm_action_arns_primary
}

module "secondary" {
  source = "../../modules/aws-lambda-instance"

  providers = { aws = aws.secondary }

  app_id                        = var.app_id
  region                        = var.secondary_region
  account_id                    = var.account_id
  name_prefix                   = var.name_prefix
  profile_path                  = var.profile_path
  package_path                  = var.package_path
  package_hash                  = var.package_hash
  edge_principal_arn            = module.edge.user_arn
  register_reserved_concurrency = var.register_reserved_concurrency
  push_reserved_concurrency     = var.push_reserved_concurrency
  alarms                        = var.alarms
  alarm_action_arns             = var.alarm_action_arns_secondary
}

# IAM is global; the user lives in the primary region's provider.
module "edge" {
  source = "../../modules/aws-edge-principal"

  providers = { aws = aws.primary }

  app_id      = var.app_id
  name_prefix = var.name_prefix
  function_arns = concat(
    values(module.primary.function_arns),
    values(module.secondary.function_arns),
  )
}