# Once per AWS account: GitHub OIDC trust, the deploy role, the OpenTofu state
# bucket and the 1 USD budget alert. Applied by the owner through infra/bootstrap
# before remote state exists; see docs/ops/aws-setup.md.

locals {
  oidc_host = "token.actions.githubusercontent.com"

  # GitHub's immutable subject prefix: owner and repository with their numeric ids.
  repo_subject_prefix = "repo:${var.github_owner}@${var.github_owner_id}/${var.github_repository}@${var.github_repository_id}"

  # The one subject that may assume the deploy role.
  deploy_subject = "${local.repo_subject_prefix}:environment:${var.github_environment}"

  # Official Lambda Web Adapter layer account. The deploy role may only read
  # layer versions of this publisher.
  web_adapter_layer_arn = "arn:aws:lambda:*:753240598075:layer:LambdaAdapterLayerArm64:*"

  exec_boundary_arn = "arn:aws:iam::${var.account_id}:policy/${var.name_prefix}-boundary-exec"
  edge_boundary_arn = "arn:aws:iam::${var.account_id}:policy/${var.name_prefix}-boundary-edge"

  # Every relay function, in every region: PREFIX-APP-register and PREFIX-APP-push.
  relay_function_arn_pattern = "arn:aws:lambda:*:${var.account_id}:function:${var.name_prefix}-*"

  key_path_arns = [
    "arn:aws:ssm:*:${var.account_id}:parameter${var.key_path_prefix}",
    "arn:aws:ssm:*:${var.account_id}:parameter${var.key_path_prefix}/*",
  ]
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://${local.oidc_host}"
  client_id_list = ["sts.amazonaws.com"]
  tags           = var.tags
}

# Trust is pinned to the exact subject of a deploy job and to the audience. AWS
# refuses a GitHub OIDC trust without a condition on `sub`. The subject is built
# in GitHub's immutable form, `repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:NAME`,
# so it carries the numeric owner and repository ids (a renamed or re-created
# repository cannot match) and the protected environment (a pull request from a
# fork, or a job outside that environment, cannot match). The repository must
# have immutable subject claims switched on; see docs/ops/aws-setup.md.
resource "aws_iam_role" "deploy" {
  name                 = "${var.name_prefix}-deploy"
  description          = "Assumed by GitHub Actions through OIDC to plan and apply the push relay infrastructure."
  max_session_duration = 3600
  tags                 = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsOidcPinnedToOneSubject"
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud" = "sts.amazonaws.com"
          "${local.oidc_host}:sub" = local.deploy_subject
        }
      }
    }]
  })
}

# Permissions boundaries (customer-managed policies cost nothing). They cap what
# any role or user the deploy role creates can ever do, whatever inline policy
# it writes: the deploy role may only create roles and users that carry them.
# Their ARNs are computed from the account id and prefix so the live
# configurations can refer to them without a data source.
resource "aws_iam_policy" "exec_boundary" {
  name        = "${var.name_prefix}-boundary-exec"
  description = "Maximum permissions of a relay function execution role: read key parameters and decrypt them through SSM. Never logs."
  tags        = var.tags

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Only with the credentials of a relay function. IAM has no condition key for the trust policy of
        # a role, so the deploy role cannot be stopped from creating a push-relay-* role that somebody
        # else may assume; what it can be stopped from is giving that role the keys. lambda:SourceFunctionArn is in
        # the request only when a function uses its own execution role credentials, so a role assumed
        # from outside Lambda reads nothing (audit finding F-04). A function the deploy role creates
        # with its own code still runs inside this boundary; that remains the documented limit
        # (docs/ops/aws-setup.md, "What a compromised deploy can do").
        Sid      = "ReadKeyParametersFromARelayFunctionOnly"
        Effect   = "Allow"
        Action   = ["ssm:GetParametersByPath"] # the one call the key source makes (docs/adapters/ssmkeys.md)
        Resource = local.key_path_arns
        Condition = {
          ArnLike = { "lambda:SourceFunctionArn" = local.relay_function_arn_pattern }
        }
      },
      {
        Sid      = "DecryptViaSsmForKeyParametersOnly"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = "arn:aws:kms:*:${var.account_id}:key/*"
        Condition = {
          StringLike = {
            "kms:ViaService"                      = "ssm.*.amazonaws.com"
            "kms:EncryptionContext:PARAMETER_ARN" = "arn:aws:ssm:*:${var.account_id}:parameter${var.key_path_prefix}/*"
          }
        }
      },
      {
        Sid      = "DenyLogWrites"
        Effect   = "Deny"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_policy" "edge_boundary" {
  name        = "${var.name_prefix}-boundary-edge"
  description = "Maximum permissions of an edge user: invoke relay function URLs, nothing else."
  tags        = var.tags

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InvokeFunctionUrl"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunctionUrl"]
        Resource = "arn:aws:lambda:*:${var.account_id}:function:${var.name_prefix}-*"
        Condition = {
          StringEquals = { "lambda:FunctionUrlAuthType" = "AWS_IAM" }
        }
      },
      {
        Sid      = "InvokeFunctionOnlyViaItsUrl"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = "arn:aws:lambda:*:${var.account_id}:function:${var.name_prefix}-*"
        Condition = {
          Bool = { "lambda:InvokedViaFunctionUrl" = "true" }
        }
      },
    ]
  })
}
resource "aws_iam_role_policy" "deploy" {
  name = "manage-push-relay-resources"
  role = aws_iam_role.deploy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "StateBucketList"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = aws_s3_bucket.state.arn
      },
      {
        Sid      = "StateObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${aws_s3_bucket.state.arn}/*"
      },
      {
        Sid    = "ManageOwnFunctions"
        Effect = "Allow"
        Action = [
          "lambda:CreateFunction", "lambda:DeleteFunction", "lambda:GetFunction",
          "lambda:GetFunctionConfiguration", "lambda:GetFunctionCodeSigningConfig",
          "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration",
          "lambda:ListVersionsByFunction",
          "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency", "lambda:GetFunctionConcurrency",
          "lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig",
          "lambda:DeleteFunctionUrlConfig", "lambda:GetFunctionUrlConfig",
          "lambda:AddPermission", "lambda:RemovePermission", "lambda:GetPolicy",
          "lambda:TagResource", "lambda:UntagResource", "lambda:ListTags",
        ]
        Resource = "arn:aws:lambda:*:${var.account_id}:function:${var.name_prefix}-*"
      },
      {
        Sid      = "UseOfficialWebAdapterLayer"
        Effect   = "Allow"
        Action   = ["lambda:GetLayerVersion"]
        Resource = local.web_adapter_layer_arn
      },
      {
        # Read, tag and delete. Changing what a role or user may DO needs the
        # boundary (next statements). The deploy role itself is denied below.
        Sid    = "InspectAndRemoveOwnRolesAndUsers"
        Effect = "Allow"
        Action = [
          "iam:GetRole", "iam:UpdateRole", "iam:DeleteRole", "iam:TagRole", "iam:UntagRole", "iam:ListRoleTags",
          "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
          "iam:GetUser", "iam:UpdateUser", "iam:DeleteUser", "iam:TagUser", "iam:UntagUser", "iam:ListUserTags",
          "iam:GetUserPolicy", "iam:ListUserPolicies", "iam:ListAttachedUserPolicies", "iam:ListGroupsForUser",
        ]
        Resource = [
          "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*",
          "arn:aws:iam::${var.account_id}:user/${var.name_prefix}-*",
        ]
      },
      {
        # No iam:UpdateAssumeRolePolicy: the trust of an execution role never changes after creation, and
        # the condition key below is not supplied for that action anyway (audit finding I-08). It is denied
        # outright further down, so a trust cannot be rewritten after the role exists.
        Sid      = "CreateOrChangeRolesOnlyWithTheExecutionBoundary"
        Effect   = "Allow"
        Action   = ["iam:CreateRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy"]
        Resource = "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*"
        Condition = {
          StringEquals = { "iam:PermissionsBoundary" = local.exec_boundary_arn }
        }
      },
      {
        Sid      = "CreateOrChangeUsersOnlyWithTheEdgeBoundary"
        Effect   = "Allow"
        Action   = ["iam:CreateUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy"]
        Resource = "arn:aws:iam::${var.account_id}:user/${var.name_prefix}-*"
        Condition = {
          StringEquals = { "iam:PermissionsBoundary" = local.edge_boundary_arn }
        }
      },
      {
        Sid      = "PassOwnRolesToLambdaOnly"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*"
        Condition = {
          StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" }
        }
        }, {
        Sid    = "ManageOwnAlarms"
        Effect = "Allow"
        Action = [
          "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms",
          "cloudwatch:TagResource", "cloudwatch:UntagResource", "cloudwatch:ListTagsForResource",
        ]
        Resource = "arn:aws:cloudwatch:*:${var.account_id}:alarm:${var.name_prefix}-*"
      },
      {
        Sid      = "DescribeAlarms"
        Effect   = "Allow"
        Action   = ["cloudwatch:DescribeAlarms"]
        Resource = "*"
      },
      {
        # Dashboards support resource-level permissions; the ARN has no region part. aws_cloudwatch_dashboard
        # reads with GetDashboard, so ListDashboards (no resource-level support) is not needed.
        Sid    = "ManageOwnDashboards"
        Effect = "Allow"
        Action = ["cloudwatch:PutDashboard", "cloudwatch:GetDashboard", "cloudwatch:DeleteDashboards"]
        # CloudWatch-Default is the one extra name: the console shows a dashboard of that exact name on its
        # Overview home page (live variable home_dashboard).
        Resource = [
          "arn:aws:cloudwatch::${var.account_id}:dashboard/${var.name_prefix}-*",
          "arn:aws:cloudwatch::${var.account_id}:dashboard/CloudWatch-Default",
        ]
      },
      {
        # Alarm notification topics and their e-mail subscription, named by the prefix. Topics and
        # subscriptions are addressed by the topic ARN, so the prefix scope covers both.
        Sid    = "ManageOwnAlarmTopicsAndSubscriptions"
        Effect = "Allow"
        Action = [
          "sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:SetTopicAttributes",
          "sns:TagResource", "sns:UntagResource", "sns:ListTagsForResource",
          "sns:Subscribe", "sns:Unsubscribe", "sns:GetSubscriptionAttributes", "sns:SetSubscriptionAttributes",
          "sns:ListSubscriptionsByTopic",
        ]
        Resource = "arn:aws:sns:*:${var.account_id}:${var.name_prefix}-*"
      },
      {
        # Keys are placed by the owner and are never visible to the pipeline.
        Sid      = "DenyReadingKeyParameters"
        Effect   = "Deny"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory"]
        Resource = local.key_path_arns
      },
      {
        Sid      = "DenyDecryptViaSsm"
        Effect   = "Deny"
        Action   = ["kms:Decrypt"]
        Resource = "*"
        Condition = {
          StringLike = { "kms:ViaService" = "ssm.*.amazonaws.com" }
        }
      },
      {
        # The Worker's access key is created and rotated outside the state.
        Sid      = "DenyCreatingAccessKeys"
        Effect   = "Deny"
        Action   = ["iam:CreateAccessKey", "iam:UpdateAccessKey"]
        Resource = "*"
      },
      {
        # The pipeline must not be able to rewrite its own guards.
        Sid    = "DenyChangingTheDeployRoleItself"
        Effect = "Deny"
        Action = [
          "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
          "iam:DeleteRole", "iam:TagRole", "iam:UntagRole", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
        ]
        Resource = aws_iam_role.deploy.arn
      },
      {
        # The deploy role could otherwise open any role of the prefix to a foreign principal. A new
        # role's trust is set at creation; its boundary (above) is what keeps such a role away from keys.
        Sid      = "DenyRewritingAnyTrustPolicy"
        Effect   = "Deny"
        Action   = ["iam:UpdateAssumeRolePolicy"]
        Resource = "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*"
      },
      {
        # Passing the deploy role or a rotation role to a function would run attacker code with their
        # permissions. Only execution roles are passed.
        Sid      = "DenyPassingThePipelineRoles"
        Effect   = "Deny"
        Action   = ["iam:PassRole"]
        Resource = concat([aws_iam_role.deploy.arn], values(local.rotation_role_arns))
      },
      {
        Sid    = "DenyChangingTheGitHubOidcProvider"
        Effect = "Deny"
        Action = [
          "iam:DeleteOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint",
          "iam:AddClientIDToOpenIDConnectProvider", "iam:RemoveClientIDFromOpenIDConnectProvider",
          "iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider",
        ]
        Resource = aws_iam_openid_connect_provider.github.arn
      },
      {
        Sid    = "DenyChangingTheBoundaryPolicies"
        Effect = "Deny"
        Action = [
          "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
          "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy",
        ]
        Resource = [local.exec_boundary_arn, local.edge_boundary_arn]
      },
      {
        Sid      = "DenyRemovingAnyBoundary"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
        Resource = "*"
      },
      {
        Sid      = "DenySwappingARoleBoundary"
        Effect   = "Deny"
        Action   = ["iam:PutRolePermissionsBoundary"]
        Resource = "*"
        Condition = {
          StringNotEquals = { "iam:PermissionsBoundary" = local.exec_boundary_arn }
        }
      },
      {
        Sid      = "DenySwappingAUserBoundary"
        Effect   = "Deny"
        Action   = ["iam:PutUserPermissionsBoundary"]
        Resource = "*"
        Condition = {
          StringNotEquals = { "iam:PermissionsBoundary" = local.edge_boundary_arn }
        }
      },
      {
        # The modules use inline policies only; a managed policy would be a way
        # around the boundary conditions above.
        Sid      = "DenyAttachingManagedPolicies"
        Effect   = "Deny"
        Action   = ["iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy"]
        Resource = "*"
      },
      {
        Sid      = "DenyFunctionUrlsWithoutIamAuth"
        Effect   = "Deny"
        Action   = ["lambda:CreateFunctionUrlConfig", "lambda:UpdateFunctionUrlConfig"]
        Resource = "*"
        Condition = {
          StringNotEquals = { "lambda:FunctionUrlAuthType" = "AWS_IAM" }
        }
    }, ], local.deny_changing_rotation_roles)
  })
}

# Rotation roles (ADR 0002, section 4.3): one per app, created here because the deploy role cannot
# create a role that may touch access keys. Each one rotates the Worker's access key and stages and
# retires relay keys for exactly one app, and can never read a key.
locals {
  rotation_key_types = ["ticket", "challenge", "device-ref"]

  rotation_role_names = { for app in var.rotation_apps : app => "${var.name_prefix}-${app}-rotate" }
  rotation_role_arns  = { for app, name in local.rotation_role_names : app => "arn:aws:iam::${var.account_id}:role/${name}" }

  # The deploy role matches role/PREFIX-* and could otherwise rewrite a rotation role's trust or policy.
  deny_changing_rotation_roles = length(var.rotation_apps) == 0 ? [] : [{
    Sid    = "DenyChangingTheRotationRoles"
    Effect = "Deny"
    Action = [
      "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:UpdateRole",
      "iam:DeleteRole", "iam:TagRole", "iam:UntagRole", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
      "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
    ]
    Resource = values(local.rotation_role_arns)
  }]

  # Relay key parameters of one app, in every rotation region: the only SSM names a rotation role may write.
  rotation_key_arns = { for app in var.rotation_apps : app => flatten([
    for region in var.rotation_regions : [
      for type in local.rotation_key_types :
      "arn:aws:ssm:${region}:${var.account_id}:parameter${var.key_path_prefix}/${app}/${type}/*"
    ]
  ]) }
}

# Same trust pattern as the deploy role, with the environment rotation-APP. Deployments to that
# environment are limited to main by its deployment branch policy (docs/ops/aws-setup.md, section 9).
resource "aws_iam_role" "rotate" {
  for_each = local.rotation_role_names

  name                 = each.value
  description          = "Assumed by GitHub Actions through OIDC to rotate the edge access key and the relay keys of one app. Writes keys, never reads them."
  max_session_duration = 3600
  tags                 = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsOidcPinnedToOneRotationEnvironment"
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud" = "sts.amazonaws.com"
          "${local.oidc_host}:sub" = "${local.repo_subject_prefix}:environment:rotation-${each.key}"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "rotate" {
  for_each = local.rotation_role_names

  name = "rotate-edge-key-and-relay-keys"
  role = aws_iam_role.rotate[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EdgeUserKeysOnly"
        Effect = "Allow"
        Action = [
          "iam:ListAccessKeys", "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:DeleteAccessKey",
          "iam:GetAccessKeyLastUsed",
        ]
        Resource = "arn:aws:iam::${var.account_id}:user/${var.name_prefix}-${each.key}-edge"
      },
      {
        # Metadata only, never values. DescribeParameters has no resource-level permissions.
        Sid      = "ListKeyMetadata"
        Effect   = "Allow"
        Action   = ["ssm:DescribeParameters"]
        Resource = "*"
      },
      {
        # Write and delete, never read.
        Sid      = "StageAndRetireRelayKeys"
        Effect   = "Allow"
        Action   = ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:AddTagsToResource"]
        Resource = local.rotation_key_arns[each.key]
      },
      {
        Sid      = "ReadFunctionUrls"
        Effect   = "Allow"
        Action   = ["lambda:GetFunctionUrlConfig"]
        Resource = [for region in var.rotation_regions : "arn:aws:lambda:${region}:${var.account_id}:function:${var.name_prefix}-${each.key}-*"]
      },
      {
        Sid      = "Alert"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = "arn:aws:sns:${var.alarm_topic_region}:${var.account_id}:${var.name_prefix}-${each.key}-alarms"
      },
      {
        # Keys are staged under a new kid and never replaced. The condition key is not verified; see ADR 0002.
        Sid      = "DenyOverwritingKeys"
        Effect   = "Deny"
        Action   = ["ssm:PutParameter"]
        Resource = local.rotation_key_arns[each.key]
        Condition = {
          Bool = { "ssm:Overwrite" = "true" }
        }
      },
      {
        Sid      = "DenyReadingKeys"
        Effect   = "Deny"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory", "kms:Decrypt"]
        Resource = "*"
      },
      {
        # APNs keys come from Apple's portal and stay manual (ADR 0002, section 2).
        Sid      = "DenyApnsKeys"
        Effect   = "Deny"
        Action   = ["ssm:*"]
        Resource = "arn:aws:ssm:*:${var.account_id}:parameter${var.key_path_prefix}/${each.key}/apns-*"
      },
    ]
  })
}

# State bucket. Encrypted with the S3-managed key (no customer-managed KMS key:
# that would cost money), versioned, private, TLS only, readable by the deploy
# role and the named recovery principals only.
#trivy:ignore:AVD-AWS-0089 Server access logging needs a second bucket with its own lifecycle; the state bucket is already limited to two named principals by its policy, and extra storage is avoided on purpose.
resource "aws_s3_bucket" "state" {
  bucket = var.state_bucket_name
  tags   = var.tags
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id

  versioning_configuration {
    status = "Enabled"
  }
}

#trivy:ignore:AVD-AWS-0132 A customer-managed KMS key costs money and ADR 0001 allows Always Free only; SSE-S3 (AES256) is used.
resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket = aws_s3_bucket.state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.state_noncurrent_version_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyEveryoneButDeployRoleAndNamedPrincipals"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
        Condition = {
          StringNotEquals = {
            "aws:PrincipalArn" = concat([aws_iam_role.deploy.arn], var.state_access_principal_arns)
          }
        }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.state]
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name_prefix}-monthly-cost"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }

  tags = var.tags
}
