# Everything that differs between apps is a variable. Nothing in this directory
# names an app.

variable "app_id" {
  description = "App identifier, for example the id used in tickets and the profile."
  type        = string
}

variable "account_id" {
  description = "AWS account id (12 digits). Supplied by the owner through the GitHub environment variable TF_VAR_account_id; never committed."
  type        = string
}

variable "primary_region" {
  description = "Primary region (ADR 0001 section 1)."
  type        = string
  default     = "eu-central-1"
}

variable "secondary_region" {
  description = "Secondary region (ADR 0001 section 1)."
  type        = string
  default     = "eu-west-1"
}

variable "name_prefix" {
  description = "Prefix of every named resource; must equal the prefix the account baseline scopes the deploy role to."
  type        = string
  default     = "push-relay"
}

variable "profile_path" {
  description = "Location of the reviewed app profile inside the deployment package."
  type        = string
}

variable "public_host" {
  description = "The public host name servers sign: the name of the edge in front of the functions, lower case, without the default port. Supplied through the GitHub environment variable TF_VAR_public_host."
  type        = string
}

variable "package_path" {
  description = "Path of the prebuilt deployment zip. This configuration does not build."
  type        = string
}

variable "package_hash" {
  description = "Base64 SHA-256 of the zip."
  type        = string
}

variable "register_reserved_concurrency" {
  description = "Reserved concurrency of the register function in each region."
  type        = number
}

variable "push_reserved_concurrency" {
  description = "Reserved concurrency of the push function in each region."
  type        = number
}

variable "alarms" {
  description = "Optional alarms per region (see the aws-lambda-instance module). Off by default so the free alarm quota can be budgeted per account."
  type = object({
    functions                     = optional(set(string), [])
    throttles                     = optional(bool, false)
    invocations_per_day           = optional(bool, false)
    throttle_threshold            = optional(number, 1)
    invocations_per_day_threshold = optional(number, 10000)
  })
  default = {}
}

variable "alarm_action_arns_primary" {
  description = "SNS topic ARNs (primary region) notified by the alarms."
  type        = list(string)
  default     = []
}

variable "alarm_action_arns_secondary" {
  description = "SNS topic ARNs (secondary region) notified by the alarms."
  type        = list(string)
  default     = []
}