variable "account_id" {
  description = "AWS account id (12 digits)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "name_prefix" {
  description = "Prefix of every resource the deploy role may manage. Must match the name_prefix of the instance and edge modules."
  type        = string
  default     = "push-relay"
}

variable "key_path_prefix" {
  description = "Root of the SSM parameter paths that hold relay keys, without a trailing slash. The deploy role is denied reading it."
  type        = string
  default     = "/push-relay"

  validation {
    condition     = can(regex("^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$", var.key_path_prefix))
    error_message = "key_path_prefix must start with / and must not end with /."
  }
}

variable "github_owner" {
  description = "Login of the GitHub owner (user or organisation) of the repository, as it appears in the subject claim."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]*$", var.github_owner))
    error_message = "github_owner must be a GitHub login: letters, digits and hyphens."
  }
}

variable "github_repository" {
  description = "Name of the GitHub repository allowed to deploy, without the owner, as it appears in the subject claim."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "github_repository must be a repository name: letters, digits, dot, underscore and hyphen."
  }
}

variable "github_repository_id" {
  description = "Numeric id of the GitHub repository allowed to deploy (immutable, survives renames). Look it up with: gh api repos/OWNER/REPO --jq .id"
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "github_repository_id must be the numeric repository id."
  }
}

variable "github_owner_id" {
  description = "Numeric id of the GitHub owner (user or organisation) of the repository. Look it up with: gh api repos/OWNER/REPO --jq .owner.id"
  type        = string

  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "github_owner_id must be the numeric owner id."
  }
}

variable "github_environment" {
  description = "Name of the protected GitHub environment (with a required reviewer) a deploy job must run in."
  type        = string
  default     = "production"

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]+$", var.github_environment))
    error_message = "github_environment must be a plain environment name without wildcards or colons."
  }
}

variable "state_bucket_name" {
  description = "Globally unique name of the S3 bucket for the OpenTofu state."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.state_bucket_name))
    error_message = "state_bucket_name must be a valid S3 bucket name."
  }
}

variable "state_access_principal_arns" {
  description = "IAM principals (besides the deploy role) that may read the state bucket, for example the owner's admin role for recovery. Everyone else is denied by the bucket policy, so include at least the identity that runs the bootstrap."
  type        = list(string)

  validation {
    condition     = length(var.state_access_principal_arns) > 0
    error_message = "Name at least the principal that runs the bootstrap, or the bucket policy would lock everyone out."
  }
}

variable "state_noncurrent_version_days" {
  description = "Days after which old state versions expire. Native locking adds object versions, so a lifecycle rule keeps the count bounded."
  type        = number
  default     = 90
}

variable "budget_email" {
  description = "E-mail address that receives the budget alert. Supplied by the owner; never committed."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_email))
    error_message = "budget_email must be an e-mail address."
  }
}

variable "budget_limit_usd" {
  description = "Monthly cost budget in USD. ADR 0001 fixes it at 1."
  type        = string
  default     = "1"
}

variable "tags" {
  description = "Tags for every taggable resource."
  type        = map(string)
  default     = {}
}
