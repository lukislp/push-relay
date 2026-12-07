locals {
  tags = {
    app       = var.app_id
    component = "push-relay"
    managedBy = "opentofu"
  }
  # Created by the account baseline; computed from the account id and prefix so
  # no data source is needed. The deploy role can only create roles and users
  # that carry these.
  execution_boundary_arn = "arn:aws:iam::${var.account_id}:policy/${var.name_prefix}-boundary-exec"
  edge_boundary_arn      = "arn:aws:iam::${var.account_id}:policy/${var.name_prefix}-boundary-edge"

  # The app dashboard's body plus the optional extra sections; identical to it without any.
  home_dashboard_body = module.dashboard.home_dashboard_body
}

module "primary" {
  source = "../../modules/aws-lambda-instance"

  providers = { aws = aws.primary }

  app_id                        = var.app_id
  region                        = var.primary_region
  account_id                    = var.account_id
  name_prefix                   = var.name_prefix
  profile_path                  = var.profile_path
  public_host                   = var.public_host
  package_path                  = var.package_path
  package_hash                  = var.package_hash
  edge_principal_arn            = module.edge.user_arn
  permissions_boundary_arn      = local.execution_boundary_arn
  register_reserved_concurrency = var.register_reserved_concurrency
  push_reserved_concurrency     = var.push_reserved_concurrency
  alarms                        = var.alarms
  alarm_action_arns             = var.alarm_action_arns_primary
  alarm_email                   = var.alarm_email
}

module "secondary" {
  source = "../../modules/aws-lambda-instance"

  providers = { aws = aws.secondary }

  app_id                        = var.app_id
  region                        = var.secondary_region
  account_id                    = var.account_id
  name_prefix                   = var.name_prefix
  profile_path                  = var.profile_path
  public_host                   = var.public_host
  package_path                  = var.package_path
  package_hash                  = var.package_hash
  edge_principal_arn            = module.edge.user_arn
  permissions_boundary_arn      = local.execution_boundary_arn
  register_reserved_concurrency = var.register_reserved_concurrency
  push_reserved_concurrency     = var.push_reserved_concurrency
  alarms                        = var.alarms
  alarm_action_arns             = var.alarm_action_arns_secondary
  alarm_email                   = var.alarm_email
}

# One dashboard for the app. It lives in the primary region and reads the metrics of both regions.
module "dashboard" {
  source = "../../modules/aws-relay-dashboard"

  providers = { aws = aws.primary }

  app_id      = var.app_id
  name_prefix = var.name_prefix
  region      = var.primary_region
  function_names_by_region = {
    (var.primary_region)   = module.primary.function_names
    (var.secondary_region) = module.secondary.function_names
  }
  extra_sections = var.home_dashboard_extra
}

# Optional second copy of the dashboard under the name the CloudWatch console shows on its Overview home
# page. The body is the module's, never a second definition, plus the optional extra sections. Only one
# dashboard of this name can exist per account and region.
resource "aws_cloudwatch_dashboard" "home" {
  count    = var.home_dashboard ? 1 : 0
  provider = aws.primary

  dashboard_name = "CloudWatch-Default"
  dashboard_body = local.home_dashboard_body
}

# IAM is global; the user lives in the primary region's provider.
module "edge" {
  source = "../../modules/aws-edge-principal"

  providers = { aws = aws.primary }

  app_id                   = var.app_id
  name_prefix              = var.name_prefix
  permissions_boundary_arn = local.edge_boundary_arn
  function_arns = concat(
    values(module.primary.function_arns),
    values(module.secondary.function_arns),
  )
}