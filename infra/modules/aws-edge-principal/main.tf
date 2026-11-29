# The identity the Cloudflare Worker of one app signs requests with.
#
# There is deliberately no access key here. A key resource would put the secret
# into the state. The owner creates and rotates the key outside OpenTofu
# (docs/ops/aws-setup.md).

#trivy:ignore:AVD-AWS-0143 The Cloudflare Worker has no AWS identity federation, so a per-app IAM user is the decided design (ADR 0001 section 10). It carries one inline policy of two actions on that app's functions; a group would add a shared object per app for no gain.
resource "aws_iam_user" "edge" {
  name                 = "${var.name_prefix}-${var.app_id}-edge"
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.tags
}

resource "aws_iam_user_policy" "invoke_function_urls" {
  name = "invoke-own-function-urls-only"
  user = aws_iam_user.edge.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "InvokeFunctionUrl"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunctionUrl"]
        Resource = var.function_arns
        Condition = {
          StringEquals = { "lambda:FunctionUrlAuthType" = "AWS_IAM" }
        }
      },
      {
        Sid      = "InvokeFunctionOnlyViaItsUrl"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = var.function_arns
        Condition = {
          Bool = { "lambda:InvokedViaFunctionUrl" = "true" }
        }
      },
    ]
  })
}
