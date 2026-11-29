terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # No backend on purpose: the state bucket does not exist yet. See
  # docs/ops/aws-setup.md, "Bootstrap", for how the state moves into the bucket
  # afterwards.
}