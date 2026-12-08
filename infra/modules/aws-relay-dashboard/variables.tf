variable "app_id" {
  description = "Identifier of the app. Only used to build the dashboard name and title."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,23}$", var.app_id))
    error_message = "app_id must be 2-24 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "name_prefix" {
  description = "Prefix of every named resource. The account baseline scopes the deploy role to this prefix."
  type        = string
  default     = "push-relay"
}

variable "region" {
  description = "Region the dashboard itself is created in (the provider's region). Its widgets read the metrics of every region in function_names_by_region."
  type        = string
}

variable "function_names_by_region" {
  description = "Function names by region and role, for example { eu-central-1 = { register = \"...\", push = \"...\" } }. Every region needs the same roles."
  type        = map(map(string))

  validation {
    condition     = length(var.function_names_by_region) > 0 && alltrue([for r, f in var.function_names_by_region : toset(keys(f)) == toset(["register", "push"])])
    error_message = "Every region needs exactly the roles register and push."
  }
}

variable "period_seconds" {
  description = "Metric period in seconds. Lambda publishes one data point per minute; 300 keeps the dashboard readable."
  type        = number
  default     = 300
}

variable "extra_sections" {
  description = "Further Lambda functions shown on the home dashboard only (home_dashboard_body), below the relay's rows: a header with the title, then the same metric rows with one series per function, read from the section's region. The app's own dashboard never shows them."
  type = list(object({
    title     = string
    region    = string
    functions = list(string)
  }))
  default  = []
  nullable = false

  validation {
    condition     = alltrue([for s in var.extra_sections : length(trimspace(s.title)) > 0])
    error_message = "Every extra section needs a non-empty title."
  }
  validation {
    condition     = alltrue([for s in var.extra_sections : can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", s.region))])
    error_message = "Every extra section needs a region such as eu-west-1."
  }
  validation {
    condition     = alltrue([for s in var.extra_sections : length(s.functions) > 0 && alltrue([for f in s.functions : can(regex("^[A-Za-z0-9_-]{1,64}$", f))])])
    error_message = "Every extra section needs at least one function, each named with 1-64 letters, digits, hyphens or underscores."
  }
}
