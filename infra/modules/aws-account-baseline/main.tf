# Once per AWS account: GitHub OIDC trust, the deploy role, the OpenTofu state
# bucket and the 1 USD budget alert. Applied by the owner through infra/bootstrap
# before remote state exists; see docs/ops/aws-setup.md.

locals {
  oidc_host = "token.actions.githubusercontent.com"

  # Official Lambda Web Adapter layer account. The deploy role may only read
  # layer versions of this publisher.
  web_adapter_layer_arn = "arn:aws:lambda:*:753240598075:layer:LambdaAdapterLayerArm64:*"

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

# Trust is pinned to claims that cannot be renamed or spoofed from another
# repository: the repository id, the owner id and the protected environment.
# STS validates these claim keys for the GitHub provider (see the PR for the
# source). They are used instead of `sub` because the format of `sub` depends on
# a per-repository setting (immutable subject claims), while the claims below do
# not. A pull request from a fork gets no environment claim and cannot match.
resource "aws_iam_role" "deploy" {
  name                 = "${var.name_prefix}-deploy"
  description          = "Assumed by GitHub Actions through OIDC to plan and apply the push relay infrastructure."
  max_session_duration = 3600
  tags                 = var.tags

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActionsOidcPinnedToRepositoryOwnerAndEnvironment"
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Condition = {
        StringEquals = {
          "${local.oidc_host}:aud"                 = "sts.amazonaws.com"
          "${local.oidc_host}:repository_id"       = var.github_repository_id
          "${local.oidc_host}:repository_owner_id" = var.github_owner_id
          "${local.oidc_host}:environment"         = var.github_environment
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "deploy" {
  name = "manage-push-relay-resources"
  role = aws_iam_role.deploy.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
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
        Sid    = "ManageOwnRoles"
        Effect = "Allow"
        Action = [
          "iam:CreateRole", "iam:DeleteRole", "iam:GetRole", "iam:UpdateRole",
          "iam:UpdateAssumeRolePolicy", "iam:TagRole", "iam:UntagRole", "iam:ListRoleTags",
          "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy",
          "iam:ListRolePolicies", "iam:ListAttachedRolePolicies", "iam:ListInstanceProfilesForRole",
        ]
        Resource = "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*"
      },
      {
        Sid      = "PassOwnRolesToLambdaOnly"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = "arn:aws:iam::${var.account_id}:role/${var.name_prefix}-*"
        Condition = {
          StringEquals = { "iam:PassedToService" = "lambda.amazonaws.com" }
        }
      },
      {
        Sid    = "ManageOwnEdgeUsers"
        Effect = "Allow"
        Action = [
          "iam:CreateUser", "iam:DeleteUser", "iam:GetUser", "iam:UpdateUser",
          "iam:TagUser", "iam:UntagUser", "iam:ListUserTags",
          "iam:PutUserPolicy", "iam:GetUserPolicy", "iam:DeleteUserPolicy",
          "iam:ListUserPolicies", "iam:ListAttachedUserPolicies", "iam:ListGroupsForUser",
        ]
        Resource = "arn:aws:iam::${var.account_id}:user/${var.name_prefix}-*"
      },
      {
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
