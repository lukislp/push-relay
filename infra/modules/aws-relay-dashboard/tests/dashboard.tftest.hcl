# The dashboard shows both functions in both regions. The AWS provider is mocked.

mock_provider "aws" {}

variables {
  app_id = "example"
  region = "eu-central-1"
  function_names_by_region = {
    "eu-central-1" = { register = "push-relay-example-register", push = "push-relay-example-push" }
    "eu-west-1"    = { register = "push-relay-example-register", push = "push-relay-example-push" }
  }
}

run "dashboard_is_named_after_the_app" {
  command = plan

  assert {
    condition     = aws_cloudwatch_dashboard.this.dashboard_name == "push-relay-example"
    error_message = "The dashboard name carries the prefix (the deploy role is scoped to it) and the app id."
  }
  assert {
    condition     = strcontains(jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets[0].properties.markdown, "example")
    error_message = "The title names the app."
  }
}

run "one_chart_per_metric_family_and_function_in_a_grid" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets) == 11
    error_message = "One title plus five metric families times two functions."
  }
  assert {
    condition = toset([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets : w.properties.title if w.type == "metric"
      ]) == toset([
      "Invocations (sum): register", "Invocations (sum): push",
      "Errors (sum): register", "Errors (sum): push",
      "Throttles (sum): register", "Throttles (sum): push",
      "Duration in ms (p50, p99): register", "Duration in ms (p50, p99): push",
      "Concurrent executions (max): register", "Concurrent executions (max): push",
    ])
    error_message = "Every function needs Invocations, Errors, Throttles, Duration and ConcurrentExecutions."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      w.x + w.width <= 24 && (w.x == 0 || w.x == 12)
      if w.type == "metric"
    ])
    error_message = "Charts sit in two columns inside the 24-unit grid."
  }
}

run "every_chart_reads_both_regions_with_the_right_statistics" {
  command = plan

  # Each metric row is [namespace, name, "FunctionName", function, {options}].
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      toset([for m in w.properties.metrics : m[4].region]) == toset(["eu-central-1", "eu-west-1"])
      if w.type == "metric"
    ])
    error_message = "Each chart needs series from the primary and the secondary region (per-metric region option)."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      alltrue([for m in w.properties.metrics : m[0] == "AWS/Lambda" && m[2] == "FunctionName"])
      && w.properties.period == 300
      if w.type == "metric"
    ])
    error_message = "Only AWS/Lambda metrics by function name, in 5-minute periods."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      toset([for m in w.properties.metrics : m[4].stat]) == toset(["p50", "p99"])
      if w.type == "metric" && startswith(w.properties.title, "Duration")
    ])
    error_message = "Duration is drawn as p50 and p99 per region."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      alltrue([for m in w.properties.metrics : m[4].stat == "Maximum"])
      if w.type == "metric" && startswith(w.properties.title, "Concurrent")
    ])
    error_message = "ConcurrentExecutions uses the maximum."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      alltrue([for m in w.properties.metrics : m[4].stat == "Sum"])
      if w.type == "metric" && anytrue([for p in ["Invocations", "Errors", "Throttles"] : startswith(w.properties.title, p)])
    ])
    error_message = "Invocations, Errors and Throttles use the sum."
  }
  assert {
    condition = alltrue([
      for w in jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets :
      alltrue([for m in w.properties.metrics : m[3] == "push-relay-example-${endswith(w.properties.title, "register") ? "register" : "push"}"])
      if w.type == "metric"
    ])
    error_message = "A chart titled for one function reads that function's metrics."
  }
}

run "a_missing_role_is_rejected" {
  command = plan

  variables {
    function_names_by_region = {
      "eu-central-1" = { register = "push-relay-example-register" }
    }
  }

  expect_failures = [var.function_names_by_region]
}

run "extra_sections_only_change_the_home_body" {
  command = plan

  variables {
    extra_sections = [
      { title = "Other", region = "eu-west-1", functions = ["other-a", "other-b"] },
      { title = "Third", region = "us-east-1", functions = ["third-a"] },
    ]
  }

  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.this.dashboard_body).widgets) == 11
    error_message = "The app's own dashboard never shows extra sections."
  }
  assert {
    condition     = length(jsondecode(output.home_dashboard_body).widgets) == 11 + 6 + 6
    error_message = "Two extra sections add a header and five rows each."
  }
  assert {
    condition     = jsondecode(output.home_dashboard_body).widgets[17].y == 64 && jsondecode(output.home_dashboard_body).widgets[11].y == 32
    error_message = "Sections stack below the relay's 32 grid rows, 32 each."
  }
  assert {
    condition = [
      for m in jsondecode(output.home_dashboard_body).widgets[15].properties.metrics : "${m[3]} ${m[4].region} ${m[4].stat} ${m[4].label}"
      ] == [
      "other-a eu-west-1 p50 other-a p50", "other-a eu-west-1 p99 other-a p99",
      "other-b eu-west-1 p50 other-b p50", "other-b eu-west-1 p99 other-b p99",
    ]
    error_message = "Duration reads p50 and p99 per function in the section's region."
  }
}

run "home_body_equals_the_dashboard_body_without_sections" {
  command = plan

  assert {
    condition     = output.home_dashboard_body == aws_cloudwatch_dashboard.this.dashboard_body
    error_message = "No sections, no change."
  }
}

run "an_extra_section_without_functions_is_rejected" {
  command = plan

  variables {
    extra_sections = [{ title = "T", region = "eu-west-1", functions = [] }]
  }

  expect_failures = [var.extra_sections]
}
