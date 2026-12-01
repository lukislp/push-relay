# One relay instance in one region: two functions (register, push) behind
# function URLs with AWS_IAM auth. See docs/adr/0001, sections 4, 8, 9, 10.
#
# Forbidden here by design (enforced by infra/scripts/check-forbidden.sh):
# log groups, parameter values, access keys, KMS keys, API Gateway, Secrets
# Manager, DynamoDB, NAT, ECR.

locals {
  ssm_path = coalesce(var.ssm_path_prefix, "/${var.name_prefix}/${var.app_id}")

  functions = {
    register = { reserved_concurrency = var.register_reserved_concurrency, key_types = var.register_key_types }
    push     = { reserved_concurrency = var.push_reserved_concurrency, key_types = var.push_key_types }
  }

  # Official Lambda Web Adapter layer, arm64, zip deployment.
  web_adapter_layer_arn = "arn:aws:lambda:${var.region}:753240598075:layer:LambdaAdapterLayerArm64:${var.web_adapter_layer_version}"

  ssm_arn_prefix = "arn:aws:ssm:${var.region}:${var.account_id}:parameter${local.ssm_path}"

  # Environment carries names and locations, never values (ADR section 4).
  # The port the Lambda Web Adapter forwards to and the address the binary listens on are one value.
  listen_port = "8080"

  # Every RELAY_* name is read by cmd/relay (cmd/relay/config.go); AWS_* names are the adapter's.
  # The adapter documentation for zip packages (https://github.com/awslabs/aws-lambda-web-adapter,
  # section "Zip Packages"): attach the layer, set AWS_LAMBDA_EXEC_WRAPPER to /opt/bootstrap, set the
  # handler to the start-up executable; AWS_LWA_PORT is the traffic port and
  # AWS_LWA_READINESS_CHECK_PATH the readiness path.
  environment = {
    AWS_LAMBDA_EXEC_WRAPPER      = "/opt/bootstrap"
    AWS_LWA_PORT                 = local.listen_port
    AWS_LWA_READINESS_CHECK_PATH = "/healthz"
    RELAY_ADDR                   = ":${local.listen_port}"
    RELAY_PUBLIC_HOST            = var.public_host
    RELAY_PROFILE_PATH           = var.profile_path
    RELAY_KEY_SOURCE             = "ssm"
    RELAY_KEY_SSM_PATH           = local.ssm_path
  }

  alarm_throttles = var.alarms.throttles ? var.alarms.functions : toset([])
  alarm_invokes   = var.alarms.invocations_per_day ? var.alarms.functions : toset([])
  alarm_errors    = var.alarms.errors ? var.alarms.functions : toset([])

  # Whether an e-mail address was given. Only this boolean is used for count: the address itself is a
  # sensitive value and never reaches a plan or a log (public repository, public Actions logs).
  notify_by_email = nonsensitive(var.alarm_email != "")

  alarm_actions = concat(var.alarm_action_arns, [for t in aws_sns_topic.alarms : t.arn])
}

resource "aws_iam_role" "exec" {
  for_each = local.functions

  permissions_boundary = var.permissions_boundary_arn
  name                 = "${var.name_prefix}-${var.app_id}-${each.key}-${var.region}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
      Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
    }]
  })
  tags = var.tags
}

# One inline policy per role. No managed policy is attached: the managed basic
# execution role would grant log writes, which this design forbids.
resource "aws_iam_role_policy" "exec" {
  for_each = local.functions

  name = "instance-keys-and-no-logs"
  role = aws_iam_role.exec[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadOwnKeyTypesOnly"
        Effect = "Allow"
        # The key source makes one call, GetParametersByPath per key type (docs/adapters/ssmkeys.md).
        # Both resource forms stay until a real run shows which ARN IAM evaluates for a path without a
        # trailing slash (unverified).
        Action = ["ssm:GetParametersByPath"]
        Resource = flatten([
          for t in each.value.key_types : [
            "${local.ssm_arn_prefix}/${t}",
            "${local.ssm_arn_prefix}/${t}/*",
          ]
        ])
      },
      {
        # Decrypt only through Parameter Store and only for parameters of this
        # path. The AWS-managed key aws/ssm has no editable key policy, so the
        # identity policy is the only place to narrow this.
        Sid      = "DecryptViaSsmForOwnPathOnly"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = "arn:aws:kms:${var.region}:${var.account_id}:key/*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = "ssm.${var.region}.amazonaws.com"
          }
          StringLike = {
            "kms:EncryptionContext:PARAMETER_ARN" = [for t in each.value.key_types : "${local.ssm_arn_prefix}/${t}/*"]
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

#trivy:ignore:AVD-AWS-0066 X-Ray tracing needs xray:Put* permissions and trace storage; the design relies on built-in function metrics only (ADR section 10).
resource "aws_lambda_function" "this" {
  for_each = local.functions

  function_name = "${var.name_prefix}-${var.app_id}-${each.key}"
  role          = aws_iam_role.exec[each.key].arn

  runtime       = "provided.al2023"
  architectures = ["arm64"]
  handler       = var.handler
  layers        = [local.web_adapter_layer_arn]

  filename         = var.package_path
  source_code_hash = var.package_hash

  memory_size = var.memory_size
  timeout     = var.timeout_seconds

  reserved_concurrent_executions = each.value.reserved_concurrency

  environment {
    variables = merge(
      local.environment,
      { RELAY_FUNCTION = each.key, RELAY_KEY_TYPES = join(",", each.value.key_types) },
    )
  }

  tags = var.tags

  depends_on = [aws_iam_role_policy.exec]
}

resource "aws_lambda_function_url" "this" {
  for_each = local.functions

  function_name      = aws_lambda_function.this[each.key].function_name
  authorization_type = "AWS_IAM"
}

# Resource-based policy: the edge principal, and nobody else, may call the URL.
# Both statements are required since October 2025 (see the PR for the source).
resource "aws_lambda_permission" "edge_url" {
  for_each = local.functions

  statement_id           = "AllowEdgeInvokeFunctionUrl"
  function_name          = aws_lambda_function.this[each.key].function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = var.edge_principal_arn
  function_url_auth_type = "AWS_IAM"
}

resource "aws_lambda_permission" "edge_invoke" {
  for_each = local.functions

  statement_id             = "AllowEdgeInvokeViaFunctionUrl"
  function_name            = aws_lambda_function.this[each.key].function_name
  action                   = "lambda:InvokeFunction"
  principal                = var.edge_principal_arn
  invoked_via_function_url = true
}

resource "aws_cloudwatch_metric_alarm" "throttles" {
  for_each = local.alarm_throttles

  alarm_name          = "${var.name_prefix}-${var.app_id}-${each.key}-throttles"
  alarm_description   = "Throttled invocations of the ${each.key} function."
  namespace           = "AWS/Lambda"
  metric_name         = "Throttles"
  dimensions          = { FunctionName = aws_lambda_function.this[each.key].function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.alarms.throttle_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "invocations_per_day" {
  for_each = local.alarm_invokes

  alarm_name          = "${var.name_prefix}-${var.app_id}-${each.key}-invocations-per-day"
  alarm_description   = "More invocations of the ${each.key} function in one day than expected."
  namespace           = "AWS/Lambda"
  metric_name         = "Invocations"
  dimensions          = { FunctionName = aws_lambda_function.this[each.key].function_name }
  statistic           = "Sum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.alarms.invocations_per_day_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  for_each = local.alarm_errors

  alarm_name = "${var.name_prefix}-${var.app_id}-${each.key}-errors"
  # The Errors metric counts invocations that ended in a function error (crash, timeout, failed start).
  # Typed relay results are HTTP 200 answers of a healthy function and are not counted.
  alarm_description   = "Function errors (not typed relay results) of the ${each.key} function."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.this[each.key].function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = var.alarms.error_threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  tags                = var.tags
}

# Alarm notifications by e-mail. The topic lives in the region of its alarms (an alarm can only notify a
# topic of its own region), so each region gets one topic and one subscription.
# The address is supplied as a sensitive variable; OpenTofu shows it as "(sensitive value)" in plans.
# Every e-mail subscription stays "pending" until the recipient clicks the confirmation link AWS mails.
#trivy:ignore:AVD-AWS-0095 SSE needs a customer-managed key for CloudWatch alarms to publish (the AWS-managed alias/aws/sns key policy does not allow it) and customer-managed KMS keys are forbidden (cost, ADR 0001). The topic carries alarm names and states only.
resource "aws_sns_topic" "alarms" {
  count = local.notify_by_email ? 1 : 0

  name = "${var.name_prefix}-${var.app_id}-alarms"
  tags = var.tags
}

resource "aws_sns_topic_subscription" "email" {
  count = local.notify_by_email ? 1 : 0

  topic_arn = aws_sns_topic.alarms[0].arn
  protocol  = "email"
  endpoint  = var.alarm_email
}