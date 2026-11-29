#!/usr/bin/env bash
# Fails when OpenTofu code under infra/ declares something ADR 0001 forbids:
#  - services that cost money (API Gateway, Secrets Manager, customer-managed
#    KMS keys, DynamoDB, NAT gateways, ECR, CloudWatch log groups);
#  - anything that would put a key into the state (SSM parameters with values,
#    data sources that read secrets, generated keys, IAM access keys);
#  - managed policy attachments in the instance and edge modules (the managed
#    basic execution role would grant log writes).
# Usage: infra/scripts/check-forbidden.sh [infra-dir]
set -euo pipefail

root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
status=0

forbidden_resources='aws_(api_gateway|apigatewayv2|secretsmanager|kms|dynamodb|nat_gateway|ecr|cloudwatch_log|ssm_parameter|iam_access_key|iam_user_login_profile|eip)[a-z0-9_]*|random_(password|string|id|uuid|bytes|pet)|tls_private_key'
forbidden_data='aws_(ssm_parameter|ssm_parameters_by_path|secretsmanager)[a-z0-9_]*|aws_kms_(secrets|ciphertext)[a-z0-9_]*'

# Only real declarations: block headers at the start of a line (comments and
# strings inside policies cannot match).
if grep -rEn --include='*.tf' "^[[:space:]]*resource[[:space:]]+\"(${forbidden_resources})\"" "$root"; then
  echo "::error::forbidden resource type declared (see above)"
  status=1
fi
if grep -rEn --include='*.tf' "^[[:space:]]*data[[:space:]]+\"(${forbidden_data})\"" "$root"; then
  echo "::error::forbidden data source declared (see above)"
  status=1
fi
for module in aws-lambda-instance aws-edge-principal; do
  if grep -rEn --include='*.tf' "^[[:space:]]*resource[[:space:]]+\"aws_iam_(role|user|group)_policy_attachment\"|\"aws_iam_policy_attachment\"|\"aws_iam_user_group_membership\"" "$root/modules/$module"; then
    echo "::error::managed policy attachment in $module (see above)"
    status=1
  fi
done
# The word "studyatrium" must not appear in modules: app specifics are
# variables, never conditionals on an app name.
if grep -rniE 'studyatrium|mowdeck' "$root/modules"; then
  echo "::error::an app name appears in a module (see above)"
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "no forbidden resource, data source, attachment or app name found"
fi
exit "$status"