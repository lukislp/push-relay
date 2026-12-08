# Everything that differs between apps is a variable. Nothing in this directory
# names an app.

variable "app_id" {
  description = "App identifier, for example the id used in tickets and the profile."
  type        = string
}

variable "account_id" {
  description = "AWS account id (12 digits). Supplied by the owner through the GitHub repository secret AWS_ACCOUNT_ID (a secret, so the logs mask it); never committed."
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
  description = <<-EOT
    Alarms per region (see the aws-lambda-instance module). On by default for both functions: Throttles
    (>= 1 in 5 minutes) and Errors (>= 3 in 5 minutes), 4 alarms per region, 8 per app, which fits the free
    quota of 10 per account only while no other app uses alarms (docs/ops/aws-setup.md, free-tier bookkeeping).
  EOT
  type = object({
    functions                     = optional(set(string), ["register", "push"])
    throttles                     = optional(bool, true)
    errors                        = optional(bool, true)
    invocations_per_day           = optional(bool, false)
    throttle_threshold            = optional(number, 1)
    error_threshold               = optional(number, 3)
    invocations_per_day_threshold = optional(number, 10000)
  })
  default = {}
}

variable "alarm_email" {
  description = "E-mail address that receives the alarm notifications, through one SNS topic per region. Supplied through the GitHub environment SECRET ALARM_EMAIL (TF_VAR_alarm_email); never committed. Sensitive, so plans and logs show (sensitive value). Empty creates no subscription. AWS mails a confirmation link per region that must be clicked once."
  type        = string
  default     = ""
  sensitive   = true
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

variable "home_dashboard" {
  description = "Also publish the app's dashboard under the name CloudWatch-Default, which the CloudWatch console shows on its Overview home page. CloudWatch allows one dashboard of that name per account and region, so only one app instance per account may set this. Supplied through the GitHub environment variable TF_VAR_home_dashboard (the workflow turns an unset variable into false)."
  type        = bool
  default     = false
  nullable    = false
}

variable "home_dashboard_extra" {
  description = "Further Lambda functions the CloudWatch-Default dashboard shows below the app's rows, for one overview of several projects in the account. Each entry has a title, a region and the function names, and gets a header and the same metric rows. Only used when home_dashboard is true. Supplied as JSON through the GitHub environment variable TF_VAR_home_dashboard_extra (the workflow turns an unset variable into [])."
  type = list(object({
    title     = string
    region    = string
    functions = list(string)
  }))
  default  = []
  nullable = false

  validation {
    condition     = alltrue([for s in var.home_dashboard_extra : length(trimspace(s.title)) > 0])
    error_message = "Every home_dashboard_extra entry needs a non-empty title."
  }
  validation {
    condition     = alltrue([for s in var.home_dashboard_extra : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", s.region))])
    error_message = "Every home_dashboard_extra entry needs a region such as eu-west-1."
  }
  validation {
    condition     = alltrue([for s in var.home_dashboard_extra : length(s.functions) > 0 && alltrue([for f in s.functions : can(regex("^[A-Za-z0-9_-]{1,64}$", f))])])
    error_message = "Every home_dashboard_extra entry needs at least one function, each named with 1-64 letters, digits, hyphens or underscores."
  }
}
