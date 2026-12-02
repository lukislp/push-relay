# The one-time step that creates what everything else depends on: the state
# bucket and the deploy role. It runs once, from the owner's machine, with
# credentials the owner already has, and with LOCAL state, because the remote
# state bucket it creates cannot hold its own state before it exists. Afterwards
# the state may be moved into that bucket (docs/ops/aws-setup.md).

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      component = "push-relay"
      managedBy = "opentofu"
    }
  }
}

module "baseline" {
  source = "../modules/aws-account-baseline"

  account_id                  = var.account_id
  name_prefix                 = var.name_prefix
  github_owner                = var.github_owner
  github_repository           = var.github_repository
  github_repository_id        = var.github_repository_id
  github_owner_id             = var.github_owner_id
  github_environment          = var.github_environment
  state_bucket_name           = var.state_bucket_name
  state_access_principal_arns = var.state_access_principal_arns
  budget_email                = var.budget_email
  budget_limit_usd            = var.budget_limit_usd
  rotation_apps               = var.rotation_apps
}