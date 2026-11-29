terraform {
  # use_lockfile (native S3 locking) needs OpenTofu 1.10 or newer.
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Partial configuration. bucket, key and region come from -backend-config so
  # copying this directory for another app needs no edit here:
  #   tofu init -backend-config="bucket=..." -backend-config="region=..." \
  #             -backend-config="key=live/<app_id>/terraform.tfstate"
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}