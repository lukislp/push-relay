variable "app_id" {
  description = "Identifier of the app. Only used to build the user name."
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

variable "function_arns" {
  description = "ARNs of every function of this app, in every region. The user can invoke these through their function URLs and nothing else."
  type        = list(string)

  validation {
    condition     = length(var.function_arns) > 0 && alltrue([for a in var.function_arns : can(regex("^arn:aws:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+$", a))])
    error_message = "function_arns must be a non-empty list of unqualified Lambda function ARNs."
  }
}

variable "tags" {
  description = "Tags for the user."
  type        = map(string)
  default     = {}
}
