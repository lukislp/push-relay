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
  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::example-state-bucket"
    }
  }
}

variables {
  account_id                  = "123456789012"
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
      jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:repository_id"] == "1476774620"
      && jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:repository_owner_id"] == "155678024"
      && jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:environment"] == "production"
      && jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    )
    error_message = "The trust policy must pin repository id, owner id, the protected environment and the audience."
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
      alltrue([for r in flatten([s.Resource]) : r != "*" || contains(["DescribeAlarms", "DenyDecryptViaSsm", "DenyCreatingAccessKeys"], s.Sid)])
    ])
    error_message = "Only DescribeAlarms (no resource-level support) and the two Deny statements may use the wildcard resource."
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
