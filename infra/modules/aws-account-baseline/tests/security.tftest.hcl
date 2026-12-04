# Security properties of the account baseline. Applied against a mocked
# provider, so ARNs inside the policies are resolved and can be inspected.

mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::123456789012:role/push-relay-deploy"
    }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = {
      arn = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
    }
  }
  mock_resource "aws_iam_policy" {
    defaults = {
      arn = "arn:aws:iam::123456789012:policy/mock"
    }
  }
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::example-state-bucket"
    }
  }
}

variables {
  account_id                  = "123456789012"
  github_owner                = "example-owner"
  github_repository           = "example-repo"
  github_repository_id        = "1476774620"
  github_owner_id             = "155678024"
  state_bucket_name           = "example-state-bucket"
  state_access_principal_arns = ["arn:aws:iam::123456789012:role/owner-admin"]
  budget_email                = "owner@example.invalid"
}

run "deploy_role_trust_is_pinned_to_repository_id_owner_id_and_environment" {
  command = apply

  assert {
    condition = (
      jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-owner@155678024/example-repo@1476774620:environment:production"
      && jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    )
    error_message = "The trust policy must pin the immutable subject (owner id, repository id, protected environment) and the audience."
  }
  assert {
    condition     = toset(keys(jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition)) == toset(["StringEquals"]) && toset(keys(jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals)) == toset(["token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com:aud"])
    error_message = "The trust policy must hold exactly the subject and audience conditions, compared with StringEquals."
  }
  assert {
    condition     = length(jsondecode(aws_iam_role.deploy.assume_role_policy).Statement) == 1 && jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity"
    error_message = "The role must be assumable only through web identity, by one statement."
  }
  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Principal.Federated == aws_iam_openid_connect_provider.github.arn
    error_message = "Only the GitHub OIDC provider of this account may be the federated principal."
  }
  assert {
    condition     = alltrue([for k, v in jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals : v != "" && !can(regex("\\*", v))])
    error_message = "Trust conditions must be exact values, no wildcard and no empty value."
  }
}

run "deploy_role_cannot_read_key_parameters" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny"
      && toset(flatten([s.Action])) == toset(["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory"])
      && toset(flatten([s.Resource])) == toset(["arn:aws:ssm:*:123456789012:parameter/push-relay", "arn:aws:ssm:*:123456789012:parameter/push-relay/*"])
    ])
    error_message = "The deploy role must be explicitly denied ssm:GetParameter* on the key path prefix and below."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && flatten([s.Action]) == ["kms:Decrypt"] && s.Condition.StringLike["kms:ViaService"] == "ssm.*.amazonaws.com"
    ])
    error_message = "The deploy role must be explicitly denied kms:Decrypt through SSM."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "ssm:") || startswith(a, "kms:") || a == "*" || endswith(a, ":*")])
    ])
    error_message = "The deploy role must not be allowed any ssm or kms action, nor a wildcard action."
  }
}

run "deploy_role_cannot_create_access_keys" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "iam:CreateAccessKey")
    ])
    error_message = "The Worker's access key is created outside the state; the deploy role must be denied iam:CreateAccessKey."
  }
}

run "deploy_role_resources_are_scoped_to_the_prefix" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      alltrue([for r in flatten([s.Resource]) : r != "*"])
      if s.Effect == "Allow" && s.Sid != "DescribeAlarms"
    ])
    error_message = "Only DescribeAlarms (no resource-level support) may use the wildcard resource in an Allow."
  }
}

run "deploy_role_cannot_modify_itself" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && s.Resource == aws_iam_role.deploy.arn
      && alltrue([for a in ["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:DeleteRole", "iam:TagRole", "iam:AttachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"] : contains(flatten([s.Action]), a)])
    ])
    error_message = "The deploy role must be explicitly denied every IAM mutation of its own role."
  }
}

run "deploy_role_cannot_modify_the_oidc_provider" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && s.Resource == aws_iam_openid_connect_provider.github.arn
      && alltrue([for a in ["iam:DeleteOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint", "iam:AddClientIDToOpenIDConnectProvider", "iam:RemoveClientIDFromOpenIDConnectProvider"] : contains(flatten([s.Action]), a)])
    ])
    error_message = "The deploy role must be explicitly denied changes to the GitHub OIDC provider."
  }
}

run "deploy_role_cannot_create_or_change_a_role_or_user_without_the_boundary" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      !anytrue([for a in flatten([s.Action]) : contains(["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:CreateUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy"], a)])
      || can(s.Condition.StringEquals["iam:PermissionsBoundary"])
      if s.Effect == "Allow"
    ])
    error_message = "Every Allow of iam:CreateRole/CreateUser/PutRolePolicy/PutUserPolicy (and their siblings) must carry an iam:PermissionsBoundary condition."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "iam:CreateRole") && try(s.Condition.StringEquals["iam:PermissionsBoundary"] == "arn:aws:iam::123456789012:policy/push-relay-boundary-exec", false)
      ]) && anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "iam:CreateUser") && try(s.Condition.StringEquals["iam:PermissionsBoundary"] == "arn:aws:iam::123456789012:policy/push-relay-boundary-edge", false)
    ])
    error_message = "Roles must be created with the execution boundary and users with the edge boundary, not the other way round."
  }
}

run "deploy_role_cannot_attach_managed_policies" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && alltrue([for a in ["iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy"] : contains(flatten([s.Action]), a)])
    ])
    error_message = "Attaching managed policies must be denied outright."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "iam:Attach")])
    ])
    error_message = "No Allow may name an Attach action."
  }
}

run "deploy_role_cannot_remove_or_replace_a_boundary" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && s.Resource == "*" && alltrue([for a in ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"] : contains(flatten([s.Action]), a)])
    ])
    error_message = "Removing any boundary must be denied."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "iam:PutRolePermissionsBoundary") && try(s.Condition.StringNotEquals["iam:PermissionsBoundary"] == "arn:aws:iam::123456789012:policy/push-relay-boundary-exec", false)
      ]) && anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "iam:PutUserPermissionsBoundary") && try(s.Condition.StringNotEquals["iam:PermissionsBoundary"] == "arn:aws:iam::123456789012:policy/push-relay-boundary-edge", false)
    ])
    error_message = "Replacing a boundary with a different policy must be denied."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && toset(flatten([s.Resource])) == toset(["arn:aws:iam::123456789012:policy/push-relay-boundary-exec", "arn:aws:iam::123456789012:policy/push-relay-boundary-edge"]) && contains(flatten([s.Action]), "iam:CreatePolicyVersion") && contains(flatten([s.Action]), "iam:DeletePolicy")
    ])
    error_message = "Changing or deleting the boundary policies themselves must be denied."
  }
}

run "deploy_role_cannot_create_function_urls_without_iam_auth" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "lambda:CreateFunctionUrlConfig") && contains(flatten([s.Action]), "lambda:UpdateFunctionUrlConfig") && try(s.Condition.StringNotEquals["lambda:FunctionUrlAuthType"] == "AWS_IAM", false)
    ])
    error_message = "A function URL without AWS_IAM auth must be impossible to create or switch to."
  }
}

run "execution_boundary_has_no_action_outside_the_documented_maximum" {
  command = apply

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_policy.exec_boundary.policy).Statement : flatten([s.Action]) if s.Effect == "Allow"
    ])) == toset(["ssm:GetParametersByPath", "kms:Decrypt"])
    error_message = "The execution boundary may allow only ssm:GetParametersByPath (the one call of the key source) and kms:Decrypt."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_policy.exec_boundary.policy).Statement :
      s.Effect == "Deny" && toset(flatten([s.Action])) == toset(["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])
    ])
    error_message = "The execution boundary must deny log writes."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.exec_boundary.policy).Statement :
      alltrue([for r in flatten([s.Resource]) : r != "*"]) if s.Effect == "Allow"
    ])
    error_message = "The execution boundary has no wildcard resource in an Allow."
  }
}

run "edge_boundary_has_no_action_outside_the_two_invokes" {
  command = apply

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_policy.edge_boundary.policy).Statement : flatten([s.Action])
    ])) == toset(["lambda:InvokeFunctionUrl", "lambda:InvokeFunction"])
    error_message = "The edge boundary may contain exactly the two invoke actions."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.edge_boundary.policy).Statement :
      s.Resource == "arn:aws:lambda:*:123456789012:function:push-relay-*" && (can(s.Condition.Bool["lambda:InvokedViaFunctionUrl"]) || s.Condition.StringEquals["lambda:FunctionUrlAuthType"] == "AWS_IAM")
    ])
    error_message = "Both invoke actions must keep their conditions and be limited to the prefix's functions."
  }
}

run "boundary_arns_are_the_ones_the_live_configuration_computes" {
  command = apply

  assert {
    condition     = aws_iam_policy.exec_boundary.name == "push-relay-boundary-exec" && aws_iam_policy.edge_boundary.name == "push-relay-boundary-edge"
    error_message = "The boundary names are a contract with infra/live: arn:aws:iam::<account>:policy/<prefix>-boundary-exec and -edge."
  }
}
run "state_bucket_is_private_versioned_and_encrypted" {
  command = apply

  assert {
    condition = (
      aws_s3_bucket_public_access_block.state.block_public_acls
      && aws_s3_bucket_public_access_block.state.block_public_policy
      && aws_s3_bucket_public_access_block.state.ignore_public_acls
      && aws_s3_bucket_public_access_block.state.restrict_public_buckets
    )
    error_message = "All four public access blocks must be on."
  }
  assert {
    condition     = aws_s3_bucket_versioning.state.versioning_configuration[0].status == "Enabled"
    error_message = "State versioning must be enabled."
  }
  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.state.rule).apply_server_side_encryption_by_default).sse_algorithm == "AES256"
    error_message = "State must be encrypted with the S3-managed key."
  }
}

run "state_bucket_is_readable_only_by_deploy_role_and_named_principals_over_tls" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.state.policy).Statement :
      s.Effect == "Deny" && s.Condition.Bool["aws:SecureTransport"] == "false"
      if can(s.Condition.Bool)
    ])
    error_message = "Plain HTTP must be denied."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.state.policy).Statement :
      s.Effect == "Deny" && toset(s.Condition.StringNotEquals["aws:PrincipalArn"]) == toset([aws_iam_role.deploy.arn, "arn:aws:iam::123456789012:role/owner-admin"])
      if can(s.Condition.StringNotEquals)
    ])
    error_message = "Everyone except the deploy role and the named principals must be denied."
  }
}

run "budget_alert_is_one_dollar_and_mails_the_owner" {
  command = apply

  assert {
    condition     = aws_budgets_budget.monthly.limit_amount == "1" && aws_budgets_budget.monthly.limit_unit == "USD" && aws_budgets_budget.monthly.time_unit == "MONTHLY"
    error_message = "The budget must be 1 USD per month."
  }
  assert {
    condition = alltrue([
      for n in aws_budgets_budget.monthly.notification :
      contains(n.subscriber_email_addresses, "owner@example.invalid") && n.threshold == 100
    ])
    error_message = "Every notification must reach the configured address at 100 percent of the budget."
  }
}

run "deploy_role_may_manage_only_prefixed_dashboards_and_alarm_topics" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Sid == "ManageOwnDashboards"
      && toset(s.Resource) == toset(["arn:aws:cloudwatch::123456789012:dashboard/push-relay-*", "arn:aws:cloudwatch::123456789012:dashboard/CloudWatch-Default"])
      && toset(s.Action) == toset(["cloudwatch:PutDashboard", "cloudwatch:GetDashboard", "cloudwatch:DeleteDashboards"])
    ])
    error_message = "Dashboards must be manageable only under the name prefix and the CloudWatch-Default home dashboard, with exactly put, get and delete."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Sid == "ManageOwnAlarmTopicsAndSubscriptions"
      && s.Resource == "arn:aws:sns:*:123456789012:push-relay-*"
      && alltrue([for a in s.Action : startswith(a, "sns:")])
      && !contains(s.Action, "sns:Publish")
    ])
    error_message = "SNS must be manageable only for topics under the name prefix, and the deploy role must not publish."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      alltrue([for a in flatten([s.Action]) : !endswith(a, "*")])
      if s.Effect == "Allow"
    ])
    error_message = "No Allow statement may use a wildcard action."
  }
}

run "no_rotation_role_without_rotation_apps" {
  command = apply

  assert {
    condition     = length(aws_iam_role.rotate) == 0 && length(output.rotation_role_arns) == 0
    error_message = "Without rotation_apps there must be no rotation role."
  }
  assert {
    condition     = !anytrue([for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement : s.Sid == "DenyChangingTheRotationRoles"])
    error_message = "Without a rotation role the deploy policy must not carry the rotation deny."
  }
}

run "rotation_role_trust_is_pinned_to_repository_id_owner_id_audience_and_environment" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = (
      jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:example-owner@155678024/example-repo@1476774620:environment:rotation-example-app"
      && jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    )
    error_message = "The rotation trust must pin the immutable subject (owner id, repository id, environment rotation-APP) and the audience."
  }
  assert {
    condition     = toset(keys(jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Condition)) == toset(["StringEquals"]) && toset(keys(jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Condition.StringEquals)) == toset(["token.actions.githubusercontent.com:sub", "token.actions.githubusercontent.com:aud"])
    error_message = "The rotation trust must hold exactly the subject and audience conditions, compared with StringEquals."
  }
  assert {
    condition = (
      length(jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement) == 1
      && jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Action == "sts:AssumeRoleWithWebIdentity"
      && jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Principal.Federated == aws_iam_openid_connect_provider.github.arn
    )
    error_message = "The rotation role must be assumable only through web identity from the GitHub provider, by one statement."
  }
  assert {
    condition     = alltrue([for k, v in jsondecode(aws_iam_role.rotate["example-app"].assume_role_policy).Statement[0].Condition.StringEquals : v != "" && !can(regex("\\*", v))])
    error_message = "Rotation trust conditions must be exact values, no wildcard and no empty value."
  }
  assert {
    condition     = aws_iam_role.rotate["example-app"].name == "push-relay-example-app-rotate"
    error_message = "The role name is PREFIX-APP-rotate (ADR 0002, section 4.3)."
  }
}

run "rotation_role_trust_differs_from_the_deploy_trust_and_per_app" {
  command = apply

  variables {
    rotation_apps = ["app-one", "app-two"]
  }

  assert {
    condition = (
      jsondecode(aws_iam_role.rotate["app-one"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] != jsondecode(aws_iam_role.rotate["app-two"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]
      && jsondecode(aws_iam_role.rotate["app-one"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] != jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]
    )
    error_message = "Each app has its own environment, and the deploy environment must not be able to assume a rotation role."
  }
  assert {
    condition     = length(aws_iam_role.rotate) == 2 && toset(keys(output.rotation_role_arns)) == toset(["app-one", "app-two"])
    error_message = "One rotation role and one output entry per app."
  }
}

run "rotation_role_cannot_read_key_values" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Deny" && s.Resource == "*"
      && toset(flatten([s.Action])) == toset(["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory", "kms:Decrypt"])
    ])
    error_message = "The rotation role must be explicitly denied every SSM read and kms:Decrypt, on every resource."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : contains(["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory", "kms:Decrypt"], a) || a == "*" || endswith(a, ":*")])
    ])
    error_message = "No Allow of the rotation role may read a key, decrypt, or use a wildcard action."
  }
  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement : flatten([s.Action]) if s.Effect == "Allow" && startswith(s.Sid, "StageAndRetire")
    ])) == toset(["ssm:PutParameter", "ssm:DeleteParameter", "ssm:AddTagsToResource"])
    error_message = "Key parameters may be written, tagged and deleted, nothing else."
  }
}

run "rotation_role_writes_only_the_three_relay_key_types_in_both_regions" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Sid == "StageAndRetireRelayKeys" && toset(s.Resource) == toset([
        "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example-app/ticket/*",
        "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example-app/challenge/*",
        "arn:aws:ssm:eu-central-1:123456789012:parameter/push-relay/example-app/device-ref/*",
        "arn:aws:ssm:eu-west-1:123456789012:parameter/push-relay/example-app/ticket/*",
        "arn:aws:ssm:eu-west-1:123456789012:parameter/push-relay/example-app/challenge/*",
        "arn:aws:ssm:eu-west-1:123456789012:parameter/push-relay/example-app/device-ref/*",
      ])
    ])
    error_message = "Writes must be limited to ticket, challenge and device-ref of the one app, in exactly the two regions."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Deny" && s.Sid == "DenyOverwritingKeys" && s.Action == ["ssm:PutParameter"]
      && s.Condition.Bool["ssm:Overwrite"] == "true" && length(s.Resource) == 6
    ])
    error_message = "Overwriting an existing key parameter must be denied on the key paths."
  }
}

run "rotation_role_cannot_touch_the_apns_path" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Deny" && s.Action == ["ssm:*"] && s.Resource == "arn:aws:ssm:*:123456789012:parameter/push-relay/example-app/apns-*"
    ])
    error_message = "Every SSM action on apns-* parameters of the app, in every region, must be denied."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Allow" && anytrue([for r in flatten([s.Resource]) : can(regex("apns", r))])
    ])
    error_message = "No Allow may name an apns path."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      alltrue([for r in flatten([s.Resource]) : can(regex("/(ticket|challenge|device-ref)/\\*$", r))])
      if s.Effect == "Allow" && startswith(s.Action[0], "ssm:") && s.Sid != "ListKeyMetadata"
    ])
    error_message = "Apart from the metadata listing, every SSM Allow must stay on the three relay key types."
  }
}

run "rotation_role_manages_access_keys_of_the_edge_user_only" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Allow" && s.Sid == "EdgeUserKeysOnly"
      && s.Resource == "arn:aws:iam::123456789012:user/push-relay-example-app-edge"
      && toset(s.Action) == toset(["iam:ListAccessKeys", "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:DeleteAccessKey", "iam:GetAccessKeyLastUsed"])
    ])
    error_message = "Access key actions must be allowed on exactly the one edge user."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Resource == "arn:aws:iam::123456789012:user/push-relay-example-app-edge"
      if s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : startswith(a, "iam:")])
    ])
    error_message = "Every iam action must be limited to the edge user."
  }
  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Effect == "Allow" && anytrue([for a in flatten([s.Action]) : contains(["iam:CreateUser", "iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:CreateRole", "iam:PassRole", "iam:UpdateAssumeRolePolicy"], a)])
    ])
    error_message = "The rotation role must not be able to change identities or policies."
  }
}

run "rotation_role_other_permissions_are_the_adr_minimum" {
  command = apply

  variables {
    rotation_apps = ["example-app"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Sid == "Alert" && s.Action == ["sns:Publish"] && s.Resource == "arn:aws:sns:eu-central-1:123456789012:push-relay-example-app-alarms"
    ])
    error_message = "Alerts may be published to the one alarm topic of the app only."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Sid == "ReadFunctionUrls" && s.Action == ["lambda:GetFunctionUrlConfig"]
      && toset(s.Resource) == toset(["arn:aws:lambda:eu-central-1:123456789012:function:push-relay-example-app-*", "arn:aws:lambda:eu-west-1:123456789012:function:push-relay-example-app-*"])
    ])
    error_message = "Only the function URL configuration of the app's functions may be read."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      alltrue([for r in flatten([s.Resource]) : r != "*"])
      if s.Effect == "Allow" && s.Sid != "ListKeyMetadata"
    ])
    error_message = "Only the metadata listing (no resource-level support) may use the wildcard resource in an Allow."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.rotate["example-app"].policy).Statement :
      s.Sid == "ListKeyMetadata" && s.Action == ["ssm:DescribeParameters"]
    ])
    error_message = "The wildcard may carry only ssm:DescribeParameters, which returns names and metadata, never values."
  }
}

run "deploy_role_cannot_modify_a_rotation_role" {
  command = apply

  variables {
    rotation_apps = ["app-one", "app-two"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny"
      && toset(flatten([s.Resource])) == toset(["arn:aws:iam::123456789012:role/push-relay-app-one-rotate", "arn:aws:iam::123456789012:role/push-relay-app-two-rotate"])
      && alltrue([for a in ["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:DeleteRole", "iam:TagRole", "iam:AttachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"] : contains(flatten([s.Action]), a)])
    ])
    error_message = "The deploy role must be explicitly denied every IAM mutation of each rotation role."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && contains(flatten([s.Action]), "iam:CreateAccessKey")
    ])
    error_message = "The deploy role must still be denied iam:CreateAccessKey."
  }
}

run "rotation_apps_are_validated" {
  command = plan

  variables {
    rotation_apps = ["Bad App"]
  }

  expect_failures = [var.rotation_apps]
}
# Audit finding F-04. The deploy role may create push-relay-* roles, and IAM cannot constrain their
# trust policy. What it must not get is a role that can read keys when assumed from outside Lambda.
run "execution_boundary_lets_only_a_relay_function_read_key_parameters" {
  command = apply

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_policy.exec_boundary.policy).Statement :
      s.Effect == "Allow" && flatten([s.Action]) == ["ssm:GetParametersByPath"]
      && try(s.Condition.ArnLike["lambda:SourceFunctionArn"] == "arn:aws:lambda:*:123456789012:function:push-relay-*", false)
    ])
    error_message = "The boundary may let a role read key parameters only through the credentials of a relay function (lambda:SourceFunctionArn), so a role created with a foreign trust policy reads nothing."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.exec_boundary.policy).Statement :
      can(s.Condition) if s.Effect == "Allow" && contains(flatten([s.Action]), "ssm:GetParametersByPath")
    ])
    error_message = "No unconditioned Allow of ssm:GetParametersByPath may remain in the execution boundary."
  }
}

run "deploy_role_cannot_rewrite_a_trust_policy" {
  command = apply

  assert {
    condition = !anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "iam:UpdateAssumeRolePolicy")
    ])
    error_message = "The deploy role must not be allowed to rewrite a trust policy (the condition key it relies on is not supplied for that action)."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && flatten([s.Action]) == ["iam:UpdateAssumeRolePolicy"] && s.Resource == "arn:aws:iam::123456789012:role/push-relay-*"
    ])
    error_message = "Rewriting the trust policy of any role of the prefix must be denied outright."
  }
}

run "deploy_role_cannot_pass_the_pipeline_roles_to_a_function" {
  command = apply

  variables {
    rotation_apps = ["app-one"]
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Deny" && flatten([s.Action]) == ["iam:PassRole"]
      && toset(flatten([s.Resource])) == toset([aws_iam_role.deploy.arn, "arn:aws:iam::123456789012:role/push-relay-app-one-rotate"])
    ])
    error_message = "Passing the deploy role or a rotation role to a function must be denied."
  }
  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.deploy.policy).Statement :
      s.Effect == "Allow" && contains(flatten([s.Action]), "iam:PassRole")
      && s.Resource == "arn:aws:iam::123456789012:role/push-relay-*"
      && try(s.Condition.StringEquals["iam:PassedToService"] == "lambda.amazonaws.com", false)
    ])
    error_message = "Execution roles must stay passable to Lambda, and only to Lambda."
  }
}
