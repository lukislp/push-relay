provider "aws" {
  alias  = "primary"
  region = var.primary_region

  allowed_account_ids = [var.account_id]

  default_tags {
    tags = local.tags
  }
}

provider "aws" {
  alias  = "secondary"
  region = var.secondary_region

  allowed_account_ids = [var.account_id]

  default_tags {
    tags = local.tags
  }
}