mock_provider "aws" {}

variables {
  app_id                   = "example"
  permissions_boundary_arn = "arn:aws:iam::123456789012:policy/push-relay-boundary-edge"
  function_arns = [
    "arn:aws:lambda:eu-central-1:123456789012:function:push-relay-example-register",
    "arn:aws:lambda:eu-central-1:123456789012:function:push-relay-example-push",
    "arn:aws:lambda:eu-west-1:123456789012:function:push-relay-example-register",
    "arn:aws:lambda:eu-west-1:123456789012:function:push-relay-example-push",
  ]
}

run "edge_principal_has_exactly_the_two_invoke_actions" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement : tolist(s.Action)
    ])) == toset(["lambda:InvokeFunctionUrl", "lambda:InvokeFunction"])
    error_message = "The edge principal may have exactly lambda:InvokeFunctionUrl and lambda:InvokeFunction, nothing else."
  }
  assert {
    condition     = length(jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement) == 2
    error_message = "Expected two statements, one per action."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement : s.Effect == "Allow"
    ])
    error_message = "The policy only allows; the narrowing is done by resources and conditions."
  }
}

run "edge_principal_invoke_function_is_limited_to_function_url_calls" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement :
      s.Condition.Bool["lambda:InvokedViaFunctionUrl"] == "true"
      if contains(tolist(s.Action), "lambda:InvokeFunction")
    ])
    error_message = "lambda:InvokeFunction must carry the lambda:InvokedViaFunctionUrl condition, else the Worker could invoke directly."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement :
      s.Condition.StringEquals["lambda:FunctionUrlAuthType"] == "AWS_IAM"
      if contains(tolist(s.Action), "lambda:InvokeFunctionUrl")
    ])
    error_message = "lambda:InvokeFunctionUrl must be limited to AWS_IAM function URLs."
  }
}

run "edge_principal_is_limited_to_the_apps_functions_in_both_regions" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_user_policy.invoke_function_urls.policy).Statement :
      toset(tolist(s.Resource)) == toset(var.function_arns)
    ])
    error_message = "Every statement must name exactly the app's function ARNs; no wildcard."
  }
}

run "edge_principal_has_no_other_permission_source" {
  command = plan

  assert {
    condition     = aws_iam_user.edge.name == "push-relay-example-edge"
    error_message = "The user name must follow the prefix the deploy role is scoped to."
  }
  # No managed policy, group or access key resource exists in the module; the
  # forbidden-resource script (infra/scripts/check-forbidden.sh) enforces that.
}

run "edge_principal_rejects_wildcard_function_arns" {
  command = plan

  variables {
    function_arns = ["arn:aws:lambda:eu-central-1:123456789012:function:*"]
  }

  expect_failures = [var.function_arns]
}

run "edge_user_carries_the_permissions_boundary" {
  command = plan

  assert {
    condition     = aws_iam_user.edge.permissions_boundary == "arn:aws:iam::123456789012:policy/push-relay-boundary-edge"
    error_message = "The edge user must carry the boundary; the deploy role may only create users that do."
  }
}