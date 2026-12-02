variable "account_id" {
  description = "AWS account id (12 digits)."
  type        = string
}

variable "region" {
  description = "Region of the state bucket."
  type        = string
  default     = "eu-central-1"
}

variable "name_prefix" {
  description = "Prefix of every resource the deploy role may manage."
  type        = string
  default     = "push-relay"
}

variable "github_owner" {
  description = "Login of the GitHub owner of the repository."
  type        = string
}

variable "github_repository" {
  description = "Name of the GitHub repository, without the owner."
  type        = string
}

variable "github_repository_id" {
  description = "Numeric GitHub repository id."
  type        = string
}

variable "github_owner_id" {
  description = "Numeric GitHub owner id."
  type        = string
}

variable "github_environment" {
  description = "Protected GitHub environment the deploy job runs in."
  type        = string
  default     = "production"
}

variable "state_bucket_name" {
  description = "Globally unique name of the state bucket."
  type        = string
}

variable "state_access_principal_arns" {
  description = "Principals that may read the state bucket besides the deploy role. Must include the identity running this bootstrap."
  type        = list(string)
}

variable "budget_email" {
  description = "E-mail address that receives the budget alert."
  type        = string
}

variable "budget_limit_usd" {
  description = "Monthly budget in USD."
  type        = string
  default     = "1"
}
variable "rotation_apps" {
  description = "App ids that get a key rotation role (ADR 0002)."
  type        = list(string)
  default     = []
}