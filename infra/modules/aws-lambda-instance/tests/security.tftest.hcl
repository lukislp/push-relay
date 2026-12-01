# Security properties of one relay instance. No credentials needed: the AWS
# provider is mocked. Each run name states the claim it protects.

mock_provider "aws" {
  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:eu-central-1:123456789012:push-relay-mock-alarms"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/mock"
    }
  }
}

variables {
  app_id                        = "example"
  region                        = "eu-central-1"
  account_id                    = "123456789012"
  profile_path                  = "profiles/example.json"
  public_host                   = "push.example.invalid"
  package_path                  = "relay.zip"
  package_hash                  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  edge_principal_arn            = "arn:aws:iam::123456789012:user/push-relay-example-edge"
  register_reserved_concurrency = 2
  push_reserved_concurrency     = 5
  permissions_boundary_arn      = "arn:aws:iam::123456789012:policy/push-relay-boundary-exec"
}

run "every_function_url_requires_iam_auth" {
  command = plan

  assert {
    condition     = length(aws_lambda_function_url.this) == 2
    error_message = "Expected exactly one function URL per function (register, push)."
  }
  assert {
    condition     = alltrue([for u in aws_lambda_function_url.this : u.authorization_type == "AWS_IAM"])
    error_message = "Every function URL must use AWS_IAM auth; NONE would make it public."
  }
}

run "execution_roles_deny_log_writes" {
  command = plan

  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : anytrue([
        for s in jsondecode(p.policy).Statement :
        s.Effect == "Deny"
        && toset(s.Action) == toset(["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
        && s.Resource == "*"
      ])
    ])
    error_message = "Every execution role must explicitly deny logs:CreateLogGroup, CreateLogStream and PutLogEvents on *."
  }
  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : !anytrue([
        for s in jsondecode(p.policy).Statement :
        s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "logs:") || a == "*"])
      ])
    ])
    error_message = "No execution role may allow any logs action or a wildcard action."
  }
}

run "execution_roles_read_only_their_instance_path" {
  command = plan

  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        alltrue([for r in flatten([s.Resource]) : startswith(r, "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/")])
        if s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "ssm:")])
      ])
    ])
    error_message = "SSM read access must be limited to sub-paths of the instance's own parameter path in this region and account."
  }
  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        !contains(flatten([s.Resource]), "*")
        if s.Effect == "Allow"
      ])
    ])
    error_message = "No Allow statement may use the bare wildcard resource."
  }
  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        s.Condition.StringEquals["kms:ViaService"] == "ssm.eu-central-1.amazonaws.com"
        && alltrue([for a in flatten([s.Condition.StringLike["kms:EncryptionContext:PARAMETER_ARN"]]) : startswith(a, "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/")])
        if s.Effect == "Allow" && contains(flatten([s.Action]), "kms:Decrypt")
      ])
    ])
    error_message = "kms:Decrypt must be limited to calls through SSM for parameters under the instance's own path."
  }
}

run "register_cannot_read_the_provider_key_path" {
  command = plan

  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.exec["register"].policy).Statement :
      anytrue([for r in flatten([s.Resource]) : strcontains(r, "/apns")])
      if s.Effect == "Allow" && s.Sid != "DecryptViaSsmForOwnPathOnly"
    ])
    error_message = "The register function faces unauthenticated traffic and must not be able to read the provider (APNs) keys."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.exec["register"].policy).Statement :
      anytrue([for r in flatten([s.Condition.StringLike["kms:EncryptionContext:PARAMETER_ARN"]]) : strcontains(r, "/apns")])
      if s.Effect == "Allow" && s.Sid == "DecryptViaSsmForOwnPathOnly"
    ])
    error_message = "The register function must not be able to decrypt the provider (APNs) keys either."
  }
}

run "push_cannot_read_the_challenge_key_path" {
  command = plan

  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.exec["push"].policy).Statement :
      anytrue([for r in flatten([s.Resource]) : strcontains(r, "/challenge")])
      if s.Effect == "Allow" && s.Sid != "DecryptViaSsmForOwnPathOnly"
    ])
    error_message = "The push function must not be able to read the challenge key."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.exec["push"].policy).Statement :
      anytrue([for r in flatten([s.Condition.StringLike["kms:EncryptionContext:PARAMETER_ARN"]]) : strcontains(r, "/challenge")])
      if s.Effect == "Allow" && s.Sid == "DecryptViaSsmForOwnPathOnly"
    ])
    error_message = "The push function must not be able to decrypt the challenge key."
  }
}

run "each_function_reads_exactly_its_documented_key_types" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_role_policy.exec["register"].policy).Statement :
      [for r in flatten([s.Resource]) : r if endswith(r, "/*")] if s.Effect == "Allow" && s.Sid == "ReadOwnKeyTypesOnly"
      ])) == toset([
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/challenge/*",
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/ticket/*",
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/device-ref/*",
    ])
    error_message = "register reads the challenge, ticket and device-ref keys and nothing else."
  }
  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_role_policy.exec["push"].policy).Statement :
      [for r in flatten([s.Resource]) : r if endswith(r, "/*")] if s.Effect == "Allow" && s.Sid == "ReadOwnKeyTypesOnly"
      ])) == toset([
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/ticket/*",
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/apns-production/*",
      "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/apns-development/*",
    ])
    error_message = "push reads the ticket and the APNs keys and nothing else."
  }
  assert {
    condition     = one(aws_lambda_function.this["register"].environment).variables["RELAY_KEY_TYPES"] == "challenge,ticket,device-ref" && one(aws_lambda_function.this["push"].environment).variables["RELAY_KEY_TYPES"] == "ticket,apns-production,apns-development"
    error_message = "Each function is told its own key types, as names only."
  }
}

run "neither_function_can_read_another_apps_path" {
  command = plan

  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        alltrue([for r in flatten([s.Resource]) : startswith(r, "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example/")])
        if s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "ssm:")])
      ])
    ])
    error_message = "A path of another app (for example /push-relay/other/...) must not be readable; the prefix match includes the trailing slash so /push-relay/example2 does not match either."
  }
}

run "path_prefix_override_is_the_only_readable_path" {
  command = plan

  variables {
    ssm_path_prefix = "/custom/place"
  }

  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        alltrue([for r in flatten([s.Resource]) : startswith(r, "arn:aws:ssm:eu-central-1:123456789012:parameter/custom/place/")])
        if s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "ssm:")])
      ])
    ])
    error_message = "With an overridden path, SSM access must follow it and nothing else."
  }
}

run "every_execution_role_carries_the_permissions_boundary" {
  command = plan

  assert {
    condition     = alltrue([for r in aws_iam_role.exec : r.permissions_boundary == "arn:aws:iam::123456789012:policy/push-relay-boundary-exec"])
    error_message = "Every execution role must carry the boundary; the deploy role may only create roles that do."
  }
}
run "reserved_concurrency_is_set_on_every_function" {
  command = plan

  assert {
    condition     = alltrue([for f in aws_lambda_function.this : f.reserved_concurrent_executions != null && f.reserved_concurrent_executions >= 1])
    error_message = "Every function needs reserved concurrency of at least 1."
  }
  assert {
    condition     = aws_lambda_function.this["register"].reserved_concurrent_executions == 2 && aws_lambda_function.this["push"].reserved_concurrent_executions == 5
    error_message = "Reserved concurrency must be separate per function."
  }
}

run "reserved_concurrency_zero_is_rejected" {
  command = plan

  variables {
    push_reserved_concurrency = 0
  }

  expect_failures = [var.push_reserved_concurrency]
}

run "only_the_edge_principal_may_invoke_through_the_url" {
  command = plan

  assert {
    condition     = length(aws_lambda_permission.edge_url) == 2 && length(aws_lambda_permission.edge_invoke) == 2
    error_message = "Each function needs exactly the two permissions: InvokeFunctionUrl and InvokeFunction."
  }
  assert {
    condition = alltrue([
      for p in aws_lambda_permission.edge_url :
      p.principal == "arn:aws:iam::123456789012:user/push-relay-example-edge"
      && p.action == "lambda:InvokeFunctionUrl"
      && p.function_url_auth_type == "AWS_IAM"
    ])
    error_message = "The InvokeFunctionUrl permission must name the edge principal and AWS_IAM."
  }
  assert {
    condition = alltrue([
      for p in aws_lambda_permission.edge_invoke :
      p.principal == "arn:aws:iam::123456789012:user/push-relay-example-edge"
      && p.action == "lambda:InvokeFunction"
      && p.invoked_via_function_url == true
    ])
    error_message = "The InvokeFunction permission must name the edge principal and be limited to function URL calls."
  }
}

run "environment_carries_names_not_values" {
  command = plan

  assert {
    condition = alltrue([
      for f in aws_lambda_function.this :
      toset(keys(one(f.environment).variables)) == toset([
        "AWS_LAMBDA_EXEC_WRAPPER", "AWS_LWA_PORT", "AWS_LWA_READINESS_CHECK_PATH",
        "RELAY_ADDR", "RELAY_PUBLIC_HOST", "RELAY_PROFILE_PATH", "RELAY_KEY_SOURCE", "RELAY_KEY_SSM_PATH", "RELAY_FUNCTION", "RELAY_KEY_TYPES",
      ])
    ])
    error_message = "The environment must hold exactly the known name/location variables; a new variable needs a deliberate test change."
  }
  assert {
    condition     = alltrue([for f in aws_lambda_function.this : one(f.environment).variables["RELAY_KEY_SSM_PATH"] == "/push-relay/example"])
    error_message = "The key location must be a path, not key material."
  }
}

run "runtime_is_arm64_provided_al2023_with_the_official_adapter_layer" {
  command = plan

  assert {
    condition     = alltrue([for f in aws_lambda_function.this : f.runtime == "provided.al2023"])
    error_message = "Functions must run the provided.al2023 runtime."
  }
  assert {
    condition     = alltrue([for f in aws_lambda_function.this : toset(f.architectures) == toset(["arm64"])])
    error_message = "Functions must be arm64."
  }
  assert {
    condition     = alltrue([for f in aws_lambda_function.this : toset(f.layers) == toset(["arn:aws:lambda:eu-central-1:753240598075:layer:LambdaAdapterLayerArm64:30"])])
    error_message = "Functions must use the official arm64 Lambda Web Adapter layer."
  }
  assert {
    condition     = alltrue([for f in aws_lambda_function.this : one(f.environment).variables["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/bootstrap"])
    error_message = "The Web Adapter needs AWS_LAMBDA_EXEC_WRAPPER=/opt/bootstrap."
  }
}
run "alarms_are_off_by_default_so_the_free_quota_can_be_budgeted" {
  command = plan

  assert {
    condition     = output.alarm_count == 0
    error_message = "No alarm may exist unless asked for."
  }
}

run "alarm_periods_stay_inside_cloudwatch_limits" {
  command = plan

  variables {
    alarms = {
      functions           = ["push"]
      throttles           = true
      invocations_per_day = true
    }
  }

  assert {
    condition     = output.alarm_count == 2
    error_message = "One function with both alarm kinds is two alarms."
  }
  assert {
    condition = alltrue([
      for a in concat(values(aws_cloudwatch_metric_alarm.throttles), values(aws_cloudwatch_metric_alarm.invocations_per_day)) :
      a.period * a.evaluation_periods <= 604800 && (a.period >= 3600 || a.period * a.evaluation_periods <= 86400) && (a.period % 60 == 0)
    ])
    error_message = "Period times evaluation periods must be at most 7 days (1 day below a one-hour period) and a multiple of 60 s."
  }
}

run "environment_has_what_the_binary_requires" {
  command = plan

  assert {
    condition = alltrue([
      for f in aws_lambda_function.this :
      one(f.environment).variables["RELAY_PUBLIC_HOST"] == "push.example.invalid"
      && one(f.environment).variables["RELAY_KEY_SOURCE"] == "ssm"
      && one(f.environment).variables["RELAY_PROFILE_PATH"] == "profiles/example.json"
    ])
    error_message = "cmd/relay requires RELAY_PUBLIC_HOST, RELAY_PROFILE_PATH and RELAY_KEY_SOURCE; the cloud key source is the only one a function may use."
  }
  assert {
    condition = alltrue([
      for f in aws_lambda_function.this :
      one(f.environment).variables["AWS_LWA_PORT"] == "8080" && one(f.environment).variables["RELAY_ADDR"] == ":8080"
    ])
    error_message = "The port the Lambda Web Adapter forwards to and the address the binary listens on must be one value."
  }
  assert {
    condition = alltrue([
      for f in aws_lambda_function.this : alltrue([
        for k in keys(one(f.environment).variables) : startswith(k, "RELAY_") || startswith(k, "AWS_LWA_") || k == "AWS_LAMBDA_EXEC_WRAPPER"
      ])
    ])
    error_message = "Every variable carries the prefix RELAY_ (the binary) or is one of the adapter's."
  }
}

run "execution_roles_may_only_call_get_parameters_by_path" {
  command = plan

  assert {
    condition = alltrue([
      for p in aws_iam_role_policy.exec : alltrue([
        for s in jsondecode(p.policy).Statement :
        toset(flatten([s.Action])) == toset(["ssm:GetParametersByPath"])
        if s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "ssm:")])
      ])
    ])
    error_message = "The key source makes one call; the role may allow ssm:GetParametersByPath and no other SSM action."
  }
}

run "a_public_host_that_servers_cannot_sign_is_rejected" {
  command = plan

  variables {
    public_host = "Push.Example.Org"
  }

  expect_failures = [var.public_host]
}

run "the_default_port_in_the_public_host_is_rejected" {
  command = plan

  variables {
    public_host = "push.example.org:443"
  }

  expect_failures = [var.public_host]
}

run "a_host_with_a_path_or_scheme_is_rejected" {
  command = plan

  variables {
    public_host = "https://push.example.org/"
  }

  expect_failures = [var.public_host]
}

run "a_host_with_a_non_default_port_is_accepted" {
  command = plan

  variables {
    public_host = "push.example.org:8443"
  }

  assert {
    condition     = alltrue([for f in aws_lambda_function.this : one(f.environment).variables["RELAY_PUBLIC_HOST"] == "push.example.org:8443"])
    error_message = "A port that is not the default is part of the signed host."
  }
}

run "errors_and_throttles_alarms_exist_per_function_with_the_documented_thresholds" {
  command = plan

  variables {
    alarms = {
      functions = ["register", "push"]
      throttles = true
      errors    = true
    }
  }

  assert {
    condition     = output.alarm_count == 4 && length(aws_cloudwatch_metric_alarm.throttles) == 2 && length(aws_cloudwatch_metric_alarm.errors) == 2
    error_message = "Two alarm kinds on two functions are four alarms."
  }
  assert {
    condition = alltrue([
      for a in values(aws_cloudwatch_metric_alarm.throttles) :
      a.metric_name == "Throttles" && a.statistic == "Sum" && a.period == 300 && a.evaluation_periods == 1
      && a.threshold == 1 && a.comparison_operator == "GreaterThanOrEqualToThreshold" && a.treat_missing_data == "notBreaching"
    ])
    error_message = "Throttles: sum >= 1 within 5 minutes, missing data not breaching."
  }
  assert {
    condition = alltrue([
      for a in values(aws_cloudwatch_metric_alarm.errors) :
      a.metric_name == "Errors" && a.namespace == "AWS/Lambda" && a.statistic == "Sum" && a.period == 300 && a.evaluation_periods == 1
      && a.threshold == 3 && a.comparison_operator == "GreaterThanOrEqualToThreshold" && a.treat_missing_data == "notBreaching"
    ])
    error_message = "Errors: sum >= 3 within 5 minutes, missing data not breaching."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.errors["push"].alarm_name == "push-relay-example-push-errors" && aws_cloudwatch_metric_alarm.throttles["register"].alarm_name == "push-relay-example-register-throttles"
    error_message = "Alarm names follow prefix, app, function and kind, so the deploy role's name scope covers them."
  }
}

run "no_topic_and_no_subscription_without_an_address" {
  command = plan

  variables {
    alarms = { functions = ["push"], errors = true }
  }

  assert {
    condition     = length(aws_sns_topic.alarms) == 0 && length(aws_sns_topic_subscription.email) == 0
    error_message = "An empty alarm_email must create no topic and no subscription."
  }
  assert {
    condition     = alltrue([for a in values(aws_cloudwatch_metric_alarm.errors) : length(a.alarm_actions) == 0])
    error_message = "Without an address the alarms only change state."
  }
}

run "an_address_creates_one_topic_and_one_email_subscription_that_the_alarms_notify" {
  command = plan

  variables {
    alarm_email = "alerts@example.invalid"
    alarms = {
      functions = ["register", "push"]
      throttles = true
      errors    = true
    }
  }

  assert {
    condition     = length(aws_sns_topic.alarms) == 1 && length(aws_sns_topic_subscription.email) == 1
    error_message = "One topic and one subscription per region."
  }
  assert {
    condition     = aws_sns_topic.alarms[0].name == "push-relay-example-alarms" && aws_sns_topic_subscription.email[0].protocol == "email"
    error_message = "The subscription must be an e-mail subscription on the instance's topic."
  }
  assert {
    condition = alltrue([
      for a in concat(values(aws_cloudwatch_metric_alarm.throttles), values(aws_cloudwatch_metric_alarm.errors)) :
      length(a.alarm_actions) == 1
    ])
    error_message = "Every alarm must notify the topic."
  }
}

run "a_malformed_alarm_address_is_rejected" {
  command = plan

  variables {
    alarm_email = "not-an-address"
  }

  expect_failures = [var.alarm_email]
}
