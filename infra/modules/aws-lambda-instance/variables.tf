variable "app_id" {
  description = "Identifier of the app this instance serves. Only used to build names and paths; the module never branches on its value."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,23}$", var.app_id))
    error_message = "app_id must be 2-24 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "region" {
  description = "AWS region this instance lives in. Must match the region of the provider passed to the module."
  type        = string
}

variable "account_id" {
  description = "AWS account id (12 digits), used to build ARNs without a data source."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "name_prefix" {
  description = "Prefix of every named resource. The account baseline scopes the deploy role to this prefix."
  type        = string
  default     = "push-relay"
}

variable "ssm_path_prefix" {
  description = "SSM parameter path that holds this instance's keys, without a trailing slash. Null derives /<name_prefix>/<app_id>. The execution roles can read this path and nothing else."
  type        = string
  default     = null

  validation {
    condition     = var.ssm_path_prefix == null ? true : can(regex("^/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$", var.ssm_path_prefix))
    error_message = "ssm_path_prefix must start with / and must not end with /."
  }
}

variable "profile_path" {
  description = "Location of the reviewed app profile inside the deployment package. Handed to the relay as a path, never as content."
  type        = string
}

variable "public_host" {
  description = "The public host name of this instance as servers sign it: the authority of the URL they send to, lower case, without a port when it is the default one of https (contract README, section 6.1). Handed to the relay as RELAY_PUBLIC_HOST. The same value serves both regions: they sit behind one name."
  type        = string

  validation {
    condition = (
      length(var.public_host) <= 253
      && can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(:[0-9]{1,5})?$", var.public_host))
      && !endswith(var.public_host, ":443")
    )
    error_message = "public_host must be a lower-case host name of at least two labels, optionally with a port that is not 443 (for example push.example.org)."
  }
}

variable "package_path" {
  description = "Path of the prebuilt deployment zip (linux/arm64 binary named after the handler). This module does not build."
  type        = string
}

variable "package_hash" {
  description = "Base64 SHA-256 of the zip, as the provider expects it. Passed in so plan does not need to read the file."
  type        = string
}

variable "handler" {
  description = "Handler (file name of the binary inside the zip) for the provided.al2023 runtime."
  type        = string
  default     = "bootstrap"
}

variable "web_adapter_layer_version" {
  description = "Version of the official Lambda Web Adapter arm64 layer (account 753240598075, same ARN pattern in every region)."
  type        = number
  default     = 30
}

variable "edge_principal_arn" {
  description = "ARN of the IAM user the Cloudflare Worker signs with. The only principal allowed to invoke the function URLs."
  type        = string
}

variable "register_reserved_concurrency" {
  description = "Reserved concurrency of the register function (>= 1). Needs the account quota raised first."
  type        = number

  validation {
    condition     = var.register_reserved_concurrency >= 1
    error_message = "Reserved concurrency must be at least 1; 0 would switch the function off."
  }
}

variable "push_reserved_concurrency" {
  description = "Reserved concurrency of the push function (>= 1). Separate from register so a flood of challenges cannot starve pushes."
  type        = number

  validation {
    condition     = var.push_reserved_concurrency >= 1
    error_message = "Reserved concurrency must be at least 1; 0 would switch the function off."
  }
}

variable "memory_size" {
  description = "Memory in MB of both functions."
  type        = number
  default     = 128
}

variable "timeout_seconds" {
  description = "Timeout in seconds of both functions."
  type        = number
  default     = 10
}

variable "alarms" {
  description = <<-EOT
    Optional CloudWatch alarms. Everything is off by default so the free alarm quota can be budgeted per account.
    functions: which of "register" and "push" get alarms. throttles: alarm on Throttles. errors: alarm on Errors (function
    errors only, over 5 minutes; typed relay results are 200s and not counted). invocations_per_day: alarm
    when the daily sum of Invocations exceeds the threshold (period 86400 s, one evaluation period, which is inside
    the 7-day limit of period times evaluation periods).
  EOT
  type = object({
    functions                     = optional(set(string), [])
    throttles                     = optional(bool, false)
    errors                        = optional(bool, false)
    invocations_per_day           = optional(bool, false)
    throttle_threshold            = optional(number, 1)
    error_threshold               = optional(number, 3)
    invocations_per_day_threshold = optional(number, 10000)
  })
  default = {}

  validation {
    condition     = alltrue([for f in var.alarms.functions : contains(["register", "push"], f)])
    error_message = "alarms.functions may only contain register and push."
  }
}

variable "alarm_action_arns" {
  description = "ARNs (an SNS topic in the same region) notified when an alarm fires. Empty means the alarms only change state."
  type        = list(string)
  default     = []
}

variable "alarm_email" {
  description = "E-mail address that receives the alarm notifications. Empty (the default) creates no topic and no subscription. Sensitive: never committed, shown as (sensitive value) in plans. AWS mails a confirmation link that the recipient must click once per region."
  type        = string
  default     = ""
  sensitive   = true

  validation {
    condition     = var.alarm_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alarm_email))
    error_message = "alarm_email must be empty or an e-mail address."
  }
}

variable "permissions_boundary_arn" {
  description = "ARN of the customer-managed boundary policy every execution role carries (created by the account baseline). The deploy role may only create roles with this boundary."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:iam::[0-9]{12}:policy/.+$", var.permissions_boundary_arn))
    error_message = "permissions_boundary_arn must be the ARN of a customer-managed IAM policy."
  }
}

variable "register_key_types" {
  description = "Key types (path elements under the instance path) the register function may read. Default per ADR 0001 section 4: the stateless challenge, the ticket key and the device reference key."
  type        = list(string)
  default     = ["challenge", "ticket", "device-ref"]

  validation {
    condition     = length(var.register_key_types) > 0 && alltrue([for t in var.register_key_types : can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", t))])
    error_message = "Key types must be non-empty lowercase words joined by hyphens."
  }
}

variable "push_key_types" {
  description = "Key types the push function may read. Default per ADR 0001 section 4: the ticket key and the provider (APNs) keys. It cannot read the challenge key."
  type        = list(string)
  default     = ["ticket", "apns-production", "apns-development"]

  validation {
    condition     = length(var.push_key_types) > 0 && alltrue([for t in var.push_key_types : can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", t))])
    error_message = "Key types must be non-empty lowercase words joined by hyphens."
  }
}

variable "tags" {

  description = "Tags for every taggable resource."
  type        = map(string)
  default     = {}
}
