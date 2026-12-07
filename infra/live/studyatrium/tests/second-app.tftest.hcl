# The live directory is the template for every further app: copying it and
# changing variables is all a second app needs. The second run proves it by
# running the unchanged configuration with another app id and checking that
# every derived name follows, with nothing left over from the first app.

mock_provider "aws" {
  alias = "primary"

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
  mock_resource "aws_iam_user" {
    defaults = {
      arn = "arn:aws:iam::123456789012:user/mock"
    }
  }
  mock_resource "aws_lambda_function" {
    defaults = {
      arn = "arn:aws:lambda:eu-central-1:123456789012:function:mock"
    }
  }
}

mock_provider "aws" {
  alias = "secondary"

  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:eu-west-1:123456789012:push-relay-mock-alarms"
    }
  }

  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/mock"
    }
  }
  mock_resource "aws_lambda_function" {
    defaults = {
      arn = "arn:aws:lambda:eu-west-1:123456789012:function:mock"
    }
  }
}

variables {
  account_id                    = "123456789012"
  profile_path                  = "profiles/app.json"
  public_host                   = "push.example.invalid"
  package_path                  = "relay.zip"
  package_hash                  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  register_reserved_concurrency = 2
  push_reserved_concurrency     = 5
}

run "first_app_gets_functions_in_both_regions_and_one_edge_user" {
  command = plan

  variables {
    app_id = "studyatrium"
  }

  assert {
    condition     = output.edge_user_name == "push-relay-studyatrium-edge"
    error_message = "The edge user name must derive from the app id."
  }
  assert {
    condition     = output.ssm_paths == { "eu-central-1" = "/push-relay/studyatrium", "eu-west-1" = "/push-relay/studyatrium" }
    error_message = "Each region must read keys from the app's own path."
  }
  assert {
    condition     = module.primary.function_names["push"] == "push-relay-studyatrium-push" && module.secondary.function_names["register"] == "push-relay-studyatrium-register"
    error_message = "Function names must derive from the app id in both regions."
  }
}

run "second_app_needs_only_different_variables" {
  command = plan

  variables {
    app_id = "otherapp"
  }

  assert {
    condition     = output.edge_user_name == "push-relay-otherapp-edge"
    error_message = "A second app must get its own edge user."
  }
  assert {
    condition     = output.ssm_paths == { "eu-central-1" = "/push-relay/otherapp", "eu-west-1" = "/push-relay/otherapp" }
    error_message = "A second app must read only its own key path."
  }
  assert {
    condition     = module.primary.function_names["push"] == "push-relay-otherapp-push" && module.secondary.function_names["push"] == "push-relay-otherapp-push"
    error_message = "A second app must get its own functions."
  }
}

run "alarm_quota_is_reported_so_it_can_be_budgeted_across_apps" {
  command = plan

  variables {
    app_id = "otherapp"
    alarms = {
      functions           = ["push"]
      throttles           = true
      errors              = false
      invocations_per_day = true
    }
  }

  assert {
    condition     = output.alarm_count == 4
    error_message = "Two alarms per region for one function and both kinds."
  }
}
run "roles_and_edge_user_are_wired_to_the_baseline_boundaries" {
  command = plan

  variables {
    app_id = "otherapp"
  }

  assert {
    condition     = output.permissions_boundaries == { execution = "arn:aws:iam::123456789012:policy/push-relay-boundary-exec", edge = "arn:aws:iam::123456789012:policy/push-relay-boundary-edge" }
    error_message = "The live configuration must pass the boundary ARNs computed from account id and prefix; the instance and edge modules require them and tag every role and user with them."
  }
}

run "alarms_dashboard_and_notification_are_on_by_default_in_both_regions" {
  command = plan

  variables {
    app_id      = "otherapp"
    alarm_email = "alerts@example.invalid"
  }

  assert {
    condition     = output.alarm_count == 8
    error_message = "Throttles and Errors on register and push in two regions are eight alarms."
  }
  assert {
    condition     = output.dashboard_name == "push-relay-otherapp"
    error_message = "One dashboard per app."
  }
  assert {
    condition     = length(module.primary.alarm_topic_arns) == 1 && length(module.secondary.alarm_topic_arns) == 1
    error_message = "Each region needs its own topic: an alarm can only notify a topic of its own region."
  }
}

run "no_home_dashboard_by_default" {
  command = plan

  variables {
    app_id = "otherapp"
  }

  assert {
    condition     = length(aws_cloudwatch_dashboard.home) == 0
    error_message = "The CloudWatch-Default dashboard is opt-in: only one app per account can own that name."
  }
}

run "home_dashboard_is_a_second_copy_under_the_default_name" {
  command = plan

  variables {
    app_id         = "otherapp"
    home_dashboard = true
  }

  assert {
    condition     = length(aws_cloudwatch_dashboard.home) == 1
    error_message = "Exactly one home dashboard."
  }
  assert {
    condition     = aws_cloudwatch_dashboard.home[0].dashboard_name == "CloudWatch-Default"
    error_message = "CloudWatch shows only the dashboard with exactly this name on its Overview home page."
  }
  assert {
    condition     = aws_cloudwatch_dashboard.home[0].dashboard_body == module.dashboard.dashboard_body
    error_message = "The home dashboard must carry the app dashboard's body, not a second definition."
  }
}

run "no_subscription_until_an_address_is_supplied" {
  command = plan

  variables {
    app_id = "otherapp"
  }

  assert {
    condition     = length(module.primary.alarm_topic_arns) == 0 && length(module.secondary.alarm_topic_arns) == 0
    error_message = "The plan stays valid without an address and creates no topic."
  }
}

run "home_dashboard_extra_is_ignored_while_the_home_dashboard_is_off" {
  command = plan

  variables {
    app_id = "otherapp"
    home_dashboard_extra = [
      { title = "Other project", region = "eu-west-1", functions = ["other-fn-a"] },
    ]
  }

  assert {
    condition     = length(aws_cloudwatch_dashboard.home) == 0
    error_message = "Extra rows alone must not create the CloudWatch-Default dashboard."
  }
}

run "home_dashboard_extra_adds_rows_below_the_relay_and_leaves_the_app_dashboard_alone" {
  command = plan

  variables {
    app_id         = "otherapp"
    home_dashboard = true
    home_dashboard_extra = [
      { title = "Other project", region = "eu-west-1", functions = ["other-fn-a", "other-fn-b"] },
    ]
  }

  assert {
    condition     = module.dashboard.dashboard_body != module.dashboard.home_dashboard_body
    error_message = "The home body must differ from the app dashboard's body when extras are given."
  }
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets) == 11 + 6
    error_message = "The home body is the relay's 11 widgets plus a header and five rows."
  }
  assert {
    condition     = slice(jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets, 0, 11) == jsondecode(module.dashboard.dashboard_body).widgets
    error_message = "The relay's widgets come first and unchanged."
  }
  assert {
    condition     = jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets[11].type == "text" && startswith(jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets[11].properties.markdown, "# Other project")
    error_message = "The extra rows start with a header carrying the title."
  }
  assert {
    condition = alltrue([
      for w in slice(jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets, 12, 17) :
      w.properties.region == "eu-west-1" && w.y >= 34
      && toset([for m in w.properties.metrics : m[3]]) == toset(["other-fn-a", "other-fn-b"])
      && alltrue([for m in w.properties.metrics : m[4].region == "eu-west-1"])
    ])
    error_message = "Every extra row reads both functions in the entry's region, below the relay's rows."
  }
  assert {
    condition = [
      for w in slice(jsondecode(aws_cloudwatch_dashboard.home[0].dashboard_body).widgets, 12, 17) : toset([for m in w.properties.metrics : m[4].stat])
      ] == [
      toset(["Sum"]), toset(["Sum"]), toset(["Sum"]), toset(["p50", "p99"]), toset(["Maximum"]),
    ]
    error_message = "Invocations, Errors and Throttles are sums, Duration is p50 and p99, ConcurrentExecutions is the maximum."
  }
}

run "home_dashboard_without_extra_equals_the_app_dashboard" {
  command = plan

  variables {
    app_id         = "otherapp"
    home_dashboard = true
  }

  assert {
    condition     = aws_cloudwatch_dashboard.home[0].dashboard_body == module.dashboard.dashboard_body
    error_message = "With no extras CloudWatch-Default stays byte-identical to the app dashboard."
  }
}

run "home_dashboard_extra_rejects_an_empty_title" {
  command = plan

  variables {
    app_id               = "otherapp"
    home_dashboard_extra = [{ title = " ", region = "eu-west-1", functions = ["fn"] }]
  }

  expect_failures = [var.home_dashboard_extra]
}

run "home_dashboard_extra_rejects_a_bad_region" {
  command = plan

  variables {
    app_id               = "otherapp"
    home_dashboard_extra = [{ title = "T", region = "Europe", functions = ["fn"] }]
  }

  expect_failures = [var.home_dashboard_extra]
}

run "home_dashboard_extra_rejects_empty_or_odd_function_names" {
  command = plan

  variables {
    app_id               = "otherapp"
    home_dashboard_extra = [{ title = "T", region = "eu-west-1", functions = [""] }]
  }

  expect_failures = [var.home_dashboard_extra]
}

run "home_dashboard_extra_rejects_no_functions" {
  command = plan

  variables {
    app_id               = "otherapp"
    home_dashboard_extra = [{ title = "T", region = "eu-west-1", functions = [] }]
  }

  expect_failures = [var.home_dashboard_extra]
}
