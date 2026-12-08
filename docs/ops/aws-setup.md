# AWS setup runbook (owner)

This is the order in which the owner sets up the AWS side of one relay
instance. The OpenTofu code is under `infra/`; nothing in it creates accounts,
keys or DNS. Decisions behind it: [ADR 0001](../adr/0001-relay-architecture-and-contract.md),
sections 4, 8, 9 and 10.

Conventions used below:

- `APP` is the app id (first app: `studyatrium`).
- `PREFIX` is `push-relay` (the default `name_prefix`).
- Regions: primary `eu-central-1`, secondary `eu-west-1`.
- Commands are for a POSIX shell with the AWS CLI v2 configured with the
  **owner's admin identity**. The deploy role cannot do the steps marked
  "owner only" on purpose.
- No command below puts a secret on a command line, into an environment
  variable or into a file that is not removed right away. Keep it that way if
  you adapt them.

## 1. Account and guardrails

1. Create the AWS account and choose the Paid plan. The design relies on the
   Always Free usage limits; the Paid plan is what allows the quota increase in
   step 2. (The plan's exact terms were not checked for this runbook; read them
   in the billing console before relying on them.)
2. Protect the root user: MFA, no access keys, a strong password in the
   password manager. Do the daily work with an admin identity that has MFA
   (IAM Identity Center or an IAM user), not as root.
3. In the billing console, turn on "IAM user and role access to billing" and
   "Receive Billing Alerts" so the admin identity can read billing data.
4. Pick the notification e-mail address for the budget. It is a variable
   (`budget_email`), supplied at apply time and never committed.
5. Do not enable API Gateway, Secrets Manager, customer-managed KMS keys,
   DynamoDB, NAT gateways, ECR or CloudWatch log groups for this project. The
   code does not create them and `infra/scripts/check-forbidden.sh` fails CI
   if it ever does.

## 2. Raise the Lambda concurrency quota in BOTH regions

Reserved concurrency can only reserve up to *unreserved account concurrency
minus 100* ([Lambda docs](https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html)).
New accounts start with a reduced concurrency quota
([Lambda quotas](https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html)),
so a reservation fails until the quota is raised. With the example values
(register 2, push 5 per region) each region needs an account limit of at least
107; asking for 1,000 (the standard default) leaves room for more apps.

Check what the account has now, per region:

```sh
for r in eu-central-1 eu-west-1; do
  echo "== $r"
  aws lambda get-account-settings --region "$r" \
    --query '{limit: AccountLimit.ConcurrentExecutions, unreserved: AccountLimit.UnreservedConcurrentExecutions}'
done
```

Find the quota code and request the increase in each region:

```sh
aws service-quotas list-service-quotas --service-code lambda --region eu-central-1 \
  --query "Quotas[?QuotaName=='Concurrent executions'].[QuotaCode,Value,Adjustable]" --output text

for r in eu-central-1 eu-west-1; do
  aws service-quotas request-service-quota-increase --region "$r" \
    --service-code lambda --quota-code <QUOTA_CODE_FROM_ABOVE> --desired-value 1000
done
```

Approval can take from minutes to days. Do not continue to step 5 before both
`get-account-settings` calls show `unreserved` of at least *the sum of the
reservations you want plus 100*. The check is part of the phase 0 gate (see
below).

## 3. Bootstrap (owner only, once per account)

**Why a bootstrap exists.** OpenTofu keeps its state in the S3 bucket and
deploys through the OIDC role. Both are created by OpenTofu code, but neither
can exist before the first run, and the first run cannot store its state in a
bucket that is not there yet. `infra/bootstrap` therefore runs once, from the
owner's machine, with the owner's admin credentials and **local** state, and
creates the account baseline: the GitHub OIDC provider, the deploy role, the
two permissions boundary policies (execution roles and edge users), the state
bucket and the 1 USD budget. The live configurations refer to the boundaries by
name, so the bootstrap has to run before the first deploy. Everything else is applied afterwards by the
pipeline.

1. Look up the immutable GitHub ids and check the subject format:

   ```sh
   gh api repos/lukislp/push-relay --jq '{repository_id: .id, owner_id: .owner.id}'
   gh api repos/lukislp/push-relay/actions/oidc/customization/sub
   ```

   The second call must show `"use_immutable_subject": true` and a
   `sub_claim_prefix` of the form `repo:OWNER@OWNER_ID/REPO@REPO_ID`. The deploy
   role trusts exactly `<sub_claim_prefix>:environment:production`; AWS refuses
   a GitHub OIDC trust that has no condition on `sub`. If the repository still
   uses the classic subject (`repo:OWNER/REPO:...`), switch immutable subject
   claims on first, or the role can never be assumed.

2. Write a tfvars file **outside the repository** (start from
   `infra/bootstrap/example.tfvars`):

   ```hcl
   account_id                  = "<12-digit account id>"
   github_owner                = "<owner login>"
   github_repository           = "<repository name>"
   github_repository_id        = "<repository_id>"
   github_owner_id             = "<owner_id>"
   state_bucket_name           = "<globally unique bucket name>"
   state_access_principal_arns = ["<ARN of the admin role or user running this step>"]
   budget_email                = "<notification address>"
   ```

   `state_access_principal_arns` must contain the identity that runs this
   step: the bucket policy denies everyone else, the root user included, apart
   from the deploy role. Use the role or user ARN, not a session ARN.

3. Apply:

   ```sh
   cd infra/bootstrap
   tofu init
   tofu plan  -var-file=/path/outside/repo/bootstrap.tfvars -out=bootstrap.tfplan
   tofu apply bootstrap.tfplan
   tofu output
   ```

   The state is the local file `terraform.tfstate` in that directory (ignored by
   git). It holds no key material (nothing here handles keys); keep it out of the
   repository anyway, like every state file.

4. Optional: move the bootstrap state into the bucket it created, so it is not
   only on one machine. Create `infra/bootstrap/backend.tf` (git-ignored):

   ```hcl
   terraform {
     backend "s3" {
       encrypt      = true
       use_lockfile = true
     }
   }
   ```

   then `tofu init -migrate-state -backend-config="bucket=<bucket>" -backend-config="region=eu-central-1" -backend-config="key=bootstrap/terraform.tfstate"`
   and delete the local state files after checking the bucket holds the state.

5. Note `deploy_role_arn` and `state_bucket` from `tofu output`; step 6 needs them.

6. Confirm the budget exists and the e-mail address is right:
   `aws budgets describe-budgets --account-id <ACCOUNT_ID> --query 'Budgets[].[BudgetName,BudgetLimit]'`.

**Adding permissions later.** The deploy role's policy lives in the baseline module, so a change to it
(for example the CloudWatch dashboard and SNS statements for monitoring) is applied the same way,
locally, with the same tfvars file; the pipeline cannot change its own role:

```sh
cd infra/bootstrap
tofu init
tofu plan  -var-file=/path/outside/repo/bootstrap.tfvars -out=bootstrap.tfplan
tofu apply bootstrap.tfplan
```

Read the plan first: only `aws_iam_role_policy.deploy` should change.

**Re-apply after the deploy-role hardening of 2026-12-04 (audit finding F-04).** The change touches two
resources in place: `aws_iam_role_policy.deploy` (the trust-policy and pass-role denies) and
`aws_iam_policy.exec_boundary` (key reads only from a relay function, section "What the deploy role can and
cannot do"). The plan should show exactly these two and nothing else. In Windows PowerShell 5.1, with the same
tfvars file as before:

```powershell
Set-Location infra\bootstrap
tofu init
tofu plan -var-file=C:\path\outside\repo\bootstrap.tfvars -out=bootstrap.tfplan
tofu apply bootstrap.tfplan
```

Then check that the relay still reads its keys. The functions hold their key rings for `RELAY_KEY_REFRESH`
(10 minutes by default), so a refused read shows up only at the next refresh or cold start. Wait 11 minutes
after the apply, then:

```powershell
$h = Invoke-RestMethod https://push.studyatrium.app/healthz
$h | ConvertTo-Json -Depth 5
```

Both regions must say `ok`. If one does not, undo the boundary first: check out the previous commit of
`infra/modules/aws-account-baseline`, run the same three commands, and report it. The edge's challenge
request (`POST /v1/challenge`) is a second check: it fails when a function cannot read the challenge keys.
## 4. Keys into SSM Parameter Store (owner only)

OpenTofu never sees a key. It only grants each function read access to its
instance's parameter path. The owner creates the parameters, in **both
regions**, as `SecureString` under the AWS-managed key `alias/aws/ssm`
(no customer-managed key, no cost).

### Naming scheme

```
/PREFIX/APP/<key-type>/<kid>
```

| Key (ADR section 4) | `<key-type>` | Example parameter |
| --- | --- | --- |
| Ticket key | `ticket` | `/push-relay/studyatrium/ticket/20261201-1` |
| Challenge key | `challenge` | `/push-relay/studyatrium/challenge/20261201-1` |
| Device reference key | `device-ref` | `/push-relay/studyatrium/device-ref/20261201-1` |
| APNs key (`.p8`), production | `apns-production` | `/push-relay/studyatrium/apns-production/<apple key id>` |
| APNs key (`.p8`), development | `apns-development` | `/push-relay/studyatrium/apns-development/<apple key id>` |

### Which function reads which key type

Each function's role can read only the types below, under its own instance
path, and decrypt only those parameters. This is enforced twice, by the role's
policy and by the permissions boundary, and each function is told its own list
in the environment variable `RELAY_KEY_TYPES` (names only). The type names are
the contract the relay's `KeySource` adapter follows.

| Key type | `register` | `push` |
| --- | --- | --- |
| `challenge` | yes | no |
| `ticket` | yes | yes |
| `device-ref` | yes | no |
| `apns-production` | no | yes |
| `apns-development` | no | yes |

The role and the permissions boundary allow one SSM action, `ssm:GetParametersByPath` (the one call of
the relay's key source, once per key type), and `kms:Decrypt` through SSM. Which resource ARN IAM evaluates
for `GetParametersByPath` on a path without a trailing slash (`.../ticket`, or `.../ticket/*`) is **not
verified**: both forms stay in the policy until a first real run shows it.

A key type that is not in this table has no reader. To add one, extend
`register_key_types` or `push_key_types` of the instance module.

The `kid` is the last path element and is also what the relay puts into

tickets and challenges. For keys the owner generates, use `YYYYMMDDHH-n`: the UTC hour from
which the key signs, and a counter. The relay loads the key as soon as it exists and signs with it only from
that hour (ADR 0002, section 3.1). The older `YYYYMMDD-n` is active from 00:00 UTC of that day, and the first key set
`20261130-1` is therefore already active. For the APNs key use the Apple key id. This naming is the
convention the relay's `KeySource` adapter has to implement; see the PR notes
for what the Go side must agree to.

### Creating a key without it touching history, logs or state

Generate the key into a private temporary file, send the file to both regions
and remove it. The value never appears on a command line, in an environment
variable or in the shell history, and OpenTofu never reads it.

```sh
APP=studyatrium; TYPE=ticket; KID=2026120912-1   # active from 12:00 UTC on 2026-12-09
( umask 077
  f="$(mktemp)"
  openssl rand -base64 32 | tr -d '\n' > "$f"
  for r in eu-central-1 eu-west-1; do
    aws ssm put-parameter --region "$r" --type SecureString --no-overwrite \
      --name "/push-relay/$APP/$TYPE/$KID" --value "file://$f" >/dev/null
  done
  shred -u "$f" 2>/dev/null || rm -f "$f"
)
```

The same for the challenge and device reference keys (`TYPE=challenge`,
`TYPE=device-ref`). For the APNs key, replace the generation line with a copy of
the downloaded file and use the `apns-production` / `apns-development` type and
the Apple key id as `KID`:

```sh
( f=/path/to/AuthKey_<KEYID>.p8
  for r in eu-central-1 eu-west-1; do
    aws ssm put-parameter --region "$r" --type SecureString --no-overwrite \
      --name "/push-relay/$APP/apns-production/<KEYID>" --value "file://$f" >/dev/null
  done )
```

Then remove the `.p8` file from the machine and keep the original only in the
password manager. `put-parameter` prints no value; the redirect only silences
the version number. Do not add `--debug`: it can print request bodies. Whether
CloudTrail records the value of a `PutParameter` call was **not verified**
here; check the event in CloudTrail once and say so in your notes before you
rely on it.

Verify without printing a value:

```sh
for r in eu-central-1 eu-west-1; do
  aws ssm get-parameters-by-path --region "$r" --path "/push-relay/$APP" --recursive \
    --query 'Parameters[].[Name,Type,Version]' --output text
done
```

The query selects metadata only, and `--with-decryption` is not set, so no value is printed.

### Rotation with an overlap

The relay accepts **every** `kid` it finds under a key type, and signs with the
highest one whose activation hour has come. [ADR 0002](../adr/0002-automated-key-rotation.md) automates this
rotation and sets the windows below. Until then, to rotate by hand:

1. Create the new key under a new `kid` in both regions (commands above). Put
   the activation hour in the `kid` (`YYYYMMDDHH-n`), at least three days ahead
   (at least one hour for a manual rotation). The old parameter stays.
2. Every function loads the new `kid` at its next key refresh (at most ten
   minutes, or the next cold start) and accepts it at once, but signs with it
   only from its activation hour. Every older `kid` is still accepted for as
   long as its parameter exists. Because activation is a point in time and not
   a write, the two regions and all functions switch together (ADR 0002,
   section 3). Write both regions before the activation hour, and never reuse a
   `kid`: a second value under one `kid` would split the regions.
3. After the overlap, counted from the **activation hour of the new key**,
   delete the old parameter in both regions:
   - ticket key: **97 days** after the new key became active. A ticket is
     valid for 30 days and can still be renewed for 60 days after it expires,
     and 7 days are margin (ADR 0002, section 3.2). Deleting it sooner makes
     those renewals fail with `ticket_invalid`.
   - device reference key: one day. It is rotated only on demand, for example
     after a compromise (ADR 0002, decision 1), and an old key is never used
     to verify anything;
   - challenge key: one day;
   - APNs key: after the new Apple key works in both regions, revoke the old one
     in the developer portal, then delete the parameter.

   ```sh
   for r in eu-central-1 eu-west-1; do
     aws ssm delete-parameter --region "$r" --name "/push-relay/$APP/$TYPE/<OLD_KID>"
   done
   ```

## 5. Deploy the infrastructure

Configure the GitHub environment first (step 6), then run the workflow
**Deploy infra** (`workflow_dispatch`) for `APP`. It plans, waits for the
reviewer, and applies the saved plan. The first apply needs the quota from
step 2.

The workflow input `package_source` is `build` (the default) or `stub`. `build` runs
`infra/scripts/build-package.sh`: `./cmd/relay` is compiled for `linux/arm64` with `CGO_ENABLED=0`,
`-trimpath` and no build id or VCS stamp, stored as `bootstrap` in a zip together with
`profiles/APP.json` at the path `TF_VAR_profile_path` names, and the base64 SHA-256 of the zip is
handed to OpenTofu (`TF_VAR_package_path`, `TF_VAR_package_hash`). The same inputs give the same
bytes. It stops when `profiles/APP.json` does not exist (`profiles/README.md` says what the
first app's profile still needs). `stub` is the inert placeholder of phase 0: a script that exits.

## 6. GitHub environment (required reviewer, variables)

Run once, as the repository owner. The environment must be named
`production`: the deploy role's trust policy requires that exact environment.

```sh
OWNER_ID=$(gh api repos/lukislp/push-relay --jq .owner.id)

# Environment with a required reviewer; deployments only from main.
# With a single maintainer, prevent_self_review has to be false, or nobody can
# approve. The environment still blocks forks and other branches.
gh api -X PUT repos/lukislp/push-relay/environments/production --input - <<JSON
{
  "reviewers": [{ "type": "User", "id": $OWNER_ID }],
  "prevent_self_review": false,
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON
gh api -X POST repos/lukislp/push-relay/environments/production/deployment-branch-policies \
  -f name=main -f type=branch

# Secrets that hold the account id (see "Why the account id and the role ARNs are secrets" below).
# The role ARN is an environment secret (from the bootstrap output deploy_role_arn); the account id is a
# repository secret. Neither prompt shows the value you type.
gh secret set AWS_DEPLOY_ROLE_ARN --env production
gh secret set AWS_ACCOUNT_ID

# Variables (not secrets: none of these is sensitive).
gh variable set AWS_REGION          --env production --body "eu-central-1"
gh variable set TF_STATE_BUCKET     --env production --body "<state_bucket>"
# Where the profile lies in the package: the build stores profiles/<APP>.json, and a Lambda package is
# unpacked to /var/task, so the function reads it from there.
gh variable set TF_VAR_profile_path --env production --body "/var/task/profiles/<APP>.json"
# The host name servers sign: lower case, no port when it is the default one of https. It is handed to
# the functions as RELAY_PUBLIC_HOST and must be the name of the edge in front of them.
gh variable set TF_VAR_public_host  --env production --body "<push host name, for example push.example.org>"
gh variable set TF_VAR_register_reserved_concurrency --env production --body "2"
gh variable set TF_VAR_push_reserved_concurrency     --env production --body "5"
```

The pipeline authenticates through OIDC only; AWS credentials are never stored. Until these
variables and secrets exist, the workflow stops at its first steps.

### Why the account id and the role ARNs are secrets

The account id is treated as public (owner decision of 2026-12-04). AWS does not count it as a secret, and it
can be derived anyway (the role id `AROA...` that the AWS login action prints, the state bucket name, the git
history). No security property of this repository relies on the id staying unknown, and nothing more is done to
hide it: if it shows up in a log, nothing needs to be cleaned up.

The values are still stored as secrets for a practical reason: GitHub prints a job's and a step's `env` and
`with` values in the log header from the first step on, before any `::add-mask::` step can run, and it never
masks a variable. The first runs showed the id in clear text (inside the role ARNs and as `TF_VAR_account_id`).
A secret is masked in every log line from the start, so `AWS_ACCOUNT_ID`, `AWS_DEPLOY_ROLE_ARN` (section 6) and
`AWS_ROTATION_ROLE_ARN` (section 9) are secrets, which keeps the public logs tidy. The workflows keep an explicit
mask step and the shape checks (12 digits, role ARN) for the same reason.
Migrating from variables, in Windows PowerShell 5.1 (run from a checkout of the repository, with `gh` signed in as the
owner; the commands copy each value from the old variable to the new secret without printing it, then
delete the variable):

```powershell
$repo = "lukislp/push-relay"

# Repository secret AWS_ACCOUNT_ID, from the environment variable TF_VAR_account_id of production.
$id = gh variable get TF_VAR_account_id --env production -R $repo
gh secret set AWS_ACCOUNT_ID -R $repo --body $id
gh variable delete TF_VAR_account_id --env production -R $repo

# Environment secret AWS_DEPLOY_ROLE_ARN of production, from the variable of the same name.
$arn = gh variable get AWS_DEPLOY_ROLE_ARN --env production -R $repo
gh secret set AWS_DEPLOY_ROLE_ARN --env production -R $repo --body $arn
gh variable delete AWS_DEPLOY_ROLE_ARN --env production -R $repo

# Environment secret AWS_ROTATION_ROLE_ARN of each rotation-APP environment (here studyatrium).
$arn = gh variable get AWS_ROTATION_ROLE_ARN --env rotation-studyatrium -R $repo
gh secret set AWS_ROTATION_ROLE_ARN --env rotation-studyatrium -R $repo --body $arn
gh variable delete AWS_ROTATION_ROLE_ARN --env rotation-studyatrium -R $repo
```

If the account id was also set as a repository variable `TF_VAR_account_id` or `AWS_ACCOUNT_ID`, delete that
too (`gh variable delete NAME -R $repo`). Check the result with `gh secret list -R $repo` (repository) and
`gh secret list --env production -R $repo`.

One **optional environment variable** also publishes the dashboard under the name `CloudWatch-Default`, which
the CloudWatch console shows on its Overview home page. CloudWatch allows only one dashboard of that name per
account and region, so only one app per account may set it. Unset means false. The deploy role's policy gained
the `CloudWatch-Default` dashboard name for this, so re-apply the baseline once first (section 3, "Adding
permissions later"):

```sh
gh variable set TF_VAR_home_dashboard --env production --body true
```

`CloudWatch-Default` can also show other projects of the account below the app's rows, for one overview of
everything. The optional environment variable `TF_VAR_home_dashboard_extra` is a JSON list; each entry has a
`title`, a `region` and the Lambda `functions`, and is only used while `TF_VAR_home_dashboard` is true.
Unset means `[]`. For the voice bridge (the function names are `voice-bridge-APP-skill` and
`voice-bridge-APP-link`; it runs in `eu-west-1` only):

```json
[
  {
    "title": "Voice bridge (StudyAtrium)",
    "region": "eu-west-1",
    "functions": ["voice-bridge-studyatrium-skill", "voice-bridge-studyatrium-link"]
  }
]
```

In PowerShell 5.1 pipe the JSON through standard input. A single-quoted here-string keeps every quote, and
a pipe avoids the argument parsing that strips quotes from a `--body` value (`gh variable set` has no
`--body-file`; without `--body` it reads standard input):

```powershell
$json = @'
[{"title":"Voice bridge (StudyAtrium)","region":"eu-west-1","functions":["voice-bridge-studyatrium-skill","voice-bridge-studyatrium-link"]}]
'@
$json | gh variable set TF_VAR_home_dashboard_extra --env production -R lukislp/push-relay
```

Run Deploy infra afterwards. The plan shows one in-place update, of `CloudWatch-Default` (its body gains a
header and five rows per entry), and nothing else.

Two **optional environment secrets** switch on the alarm notification. They are secrets, not
variables, because the repository and its Actions logs are public:

```sh
# Address of the alarm e-mail subscription. Read as TF_VAR_alarm_email; the variable is sensitive, so
# plans and logs show "(sensitive value)". Without it no topic and no subscription are created.
gh secret set ALARM_EMAIL --env production
# Encrypts the saved plan. A saved plan contains every variable value, and the workflow uploads it as an
# artifact that anyone who can read the repository can download. 24 or more letters and digits; the
# workflow refuses to run with ALARM_EMAIL but without it. Generate one: openssl rand -hex 16 (32 characters).
gh secret set PLAN_ENCRYPTION_PASSPHRASE --env production
```

`gh secret set` without `--body` asks for the value on standard input, so it stays out of the shell
history. AWS sends a confirmation e-mail **per region** (two topics: an alarm can only notify a topic of
its own region); the subscription stays pending, and no alarm mail is delivered, until the link in each is
clicked. Check with `aws sns list-subscriptions-by-topic --region <region> --topic-arn <arn>`
(`SubscriptionArn` is a real ARN once confirmed, `PendingConfirmation` before).

## Monitoring: dashboard and alarms

Each app gets one CloudWatch dashboard `push-relay-APP` in the primary region. It has one row per metric
(Invocations, Errors, Throttles as sums, Duration as p50 and p99, ConcurrentExecutions as maximum), the
`register` function on the left and `push` on the right, with one series per region (the dashboard reads
the secondary region's metrics through the per-metric `region` option). Period 5 minutes. It uses built-in
Lambda metrics only: no log group, no custom metric.

With `TF_VAR_home_dashboard=true` the same dashboard body is also published as `CloudWatch-Default`, the
dashboard the CloudWatch Overview home page shows. `TF_VAR_home_dashboard_extra` appends further Lambda
functions to that copy only: per entry a header with its title, then the same five metric rows (sums, p50
and p99, maximum; 5 minutes) with one series per function, read from the entry's region. `push-relay-APP`
itself never changes, and without entries `CloudWatch-Default` is identical to it. No IAM permission is
needed: the deploy role already manages `CloudWatch-Default`, and a dashboard reads the metrics with the
viewer's own rights. This stays within the free tier: still one dashboard per app plus `CloudWatch-Default`
(for example `push-relay-studyatrium`, `voice-bridge-studyatrium` and `CloudWatch-Default` are three), and
no new alarm.

Alarms (per function and region, 5-minute period, `treat_missing_data = notBreaching`):

| Alarm | Fires when | Why |
| --- | --- | --- |
| `push-relay-APP-FUNCTION-throttles` | Throttles >= 1 | Reserved concurrency is exhausted: calls are being refused. |
| `push-relay-APP-FUNCTION-errors` | Errors >= 3 | `Errors` counts only function errors (crash, timeout, failed start); typed relay results are HTTP 200 and are not counted. Three rather than one so a single transient failure does not mail; a real fault repeats within five minutes. |

That is 2 alarms x 2 functions x 2 regions = 8 per app. The free tier covers 10 standard alarms and 3
dashboards per account, so the first app fits; a second app does not unless its `alarms` are narrowed
(see the bookkeeping below). Re-applying the baseline is needed once because the deploy role's policy gained
the CloudWatch dashboard and SNS statements (section 3, "Adding permissions later").

## 7. The Worker's access key (owner only)

The Worker signs requests with the access key of the IAM user
`PREFIX-APP-edge`, created by OpenTofu without a key (a key resource would put
the secret into the state). The deploy role is explicitly denied
`iam:CreateAccessKey`, so only the owner can do this.

Create the key and hand it straight to the Worker, without an intermediate
variable, history entry or log line. The Worker reads one secret, `AWS_CREDENTIALS`: a JSON object with the
id and the secret, so that a change swaps both in one call (ADR 0002, section 4.1;
`docs/ops/cloudflare-setup.md`, section 4, describes the format):

```sh
U=push-relay-studyatrium-edge
( umask 077
  f="$(mktemp)"
  aws iam create-access-key --user-name "$U" --output json > "$f"
  jq -c '{access_key_id: .AccessKey.AccessKeyId, secret_access_key: .AccessKey.SecretAccessKey}' "$f" \
    | wrangler secret put AWS_CREDENTIALS
  shred -u "$f" 2>/dev/null || rm -f "$f"
)
```

The old pair `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` is only a legacy fallback: the Worker reads it
while `AWS_CREDENTIALS` is not set, and ignores it as soon as it is. Do not put new values there.

Rotation by hand (an IAM user can hold two keys, so there is no gap). This is the fallback; the scheduled
workflow of section 9 does it every 90 days:

```sh
aws iam list-access-keys --user-name "$U" --query 'AccessKeyMetadata[].[AccessKeyId,CreateDate,Status]' --output text
# 1. create the second key and put it into AWS_CREDENTIALS (block above)
# 2. check that signed calls still work (phase 0 gate, control request)
aws iam update-access-key --user-name "$U" --access-key-id <OLD_KEY_ID> --status Inactive
# 3. after a day with no errors:
aws iam delete-access-key --user-name "$U" --access-key-id <OLD_KEY_ID>
```

## 8. Phase 0 gate

Phase 0 is passed when all four checks below pass. Run them after the first
apply. The function URLs are in `tofu output function_urls`; the examples use
the push function in the primary region.

```sh
R=eu-central-1
FN=push-relay-studyatrium-push
URL=$(aws lambda get-function-url-config --region "$R" --function-name "$FN" --query FunctionUrl --output text)
```

### (a) An unsigned call is refused and never invokes the function

```sh
START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code}\n' "${URL}healthz"; done   # expect 403 three times
```

CloudWatch metrics arrive with a delay of a few minutes. After about ten
minutes:

```sh
aws cloudwatch get-metric-statistics --region "$R" --namespace AWS/Lambda \
  --metric-name Invocations --dimensions Name=FunctionName,Value="$FN" \
  --start-time "$START" --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --period 300 --statistics Sum --query 'Datapoints[].Sum'
```

Expected: an empty list, or only zeros. An empty list is also what a broken
metric would show, so run a **positive control**: one correctly signed call must
raise the metric.

```sh
# Needs curl 7.75 or newer (--aws-sigv4). Uses the admin identity's temporary credentials;\n# they are visible in the process list of this machine for the length of the call.
eval "$(aws configure export-credentials --format env)"
curl -s -o /dev/null -w '%{http_code}\n' --aws-sigv4 "aws:amz:$R:lambda" \
  --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" -H "x-amz-security-token: $AWS_SESSION_TOKEN" "${URL}healthz"
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
```

The stub package fails, so this call returns a server error (not 403) and
`Invocations` shows `Sum` of 1 a few minutes later. That proves the metric
counts invocations and that the three unsigned calls were not among them.
Repeat for the register function and for `eu-west-1`.

Whether a refused call is also **not billed** cannot be read from a metric. ADR
0001 lists this as unverified; check the next day's bill in Cost Explorer, or
treat it as open.

### (b) Reserved concurrency is set on every function

```sh
for r in eu-central-1 eu-west-1; do
  for fn in register push; do
    printf '%s %s: ' "$r" "$fn"
    aws lambda get-function-concurrency --region "$r" --function-name "push-relay-studyatrium-$fn" \
      --query ReservedConcurrentExecutions --output text
  done
done
```

Expected: four numbers, equal to the configured values (2 and 5 in the example).
`None` means the reservation is missing.

### (c) The budget alert fires


AWS Budgets updates its data **up to three times a day, typically 8 to 12 hours
apart**, and warns that there can be a delay between a charge and its
notification
([AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)).
So the test takes up to a day, not minutes.

A budget fires when real spend crosses its threshold. The real budget is 1 USD,
and the design aims at 0 USD, so it will not fire by itself. A truthful test
uses a **temporary second budget with a very low limit** and the same address:

```sh
ACCOUNT=<12-digit account id>
aws budgets create-budget --account-id "$ACCOUNT" \
  --budget '{"BudgetName":"push-relay-alert-test","BudgetType":"COST","TimeUnit":"MONTHLY","BudgetLimit":{"Amount":"0.01","Unit":"USD"}}' \
  --notifications-with-subscribers '[{"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":0.1,"ThresholdType":"PERCENTAGE"},"Subscribers":[{"SubscriptionType":"EMAIL","Address":"<budget e-mail address>"}]}]'
```

This fires once this month's actual cost exceeds 0.1 percent of 0.01 USD. If the
account's spend is exactly 0.00 (the aim), **nothing fires and the test is
inconclusive**; it then proves nothing about the e-mail path. AWS offers no
"send test notification" function that was found while writing this runbook. In
that case: confirm the real budget and its subscriber with
`aws budgets describe-notifications-for-budget --account-id "$ACCOUNT" --budget-name push-relay-monthly-cost`,
and treat the alert as verified only after the first real notification, or
after a deliberate, small and known charge crosses the temporary threshold.

When the test is over, delete it:

```sh
aws budgets delete-budget --account-id "$ACCOUNT" --budget-name push-relay-alert-test
```

Record the result (passed, or inconclusive and why) next to the phase 0 gate.

### (d) The OIDC trust holds, checked the safe way round

The deploy role's trust policy pins one exact subject,
`repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:production`, which carries the
owner id, the repository id and the environment. Verify it with both a positive
and a negative control, in this order:

1. **Must succeed.** Run the **Deploy infra** workflow from `main`, approve the
   plan job in the `production` environment, and check that
   `configure-aws-credentials` assumes the role (the log shows the assumed role
   ARN, no secret). This is the first `AssumeRoleWithWebIdentity` and proves the
   trust is usable at all.
2. **Must be refused.** Show that a run which is not in `production` cannot get
   the role. Do it on a throw-away branch of the repository, not in a fork:
   add a temporary workflow with `permissions: id-token: write` and a job that
   has **no** `environment:` and only runs
   `aws-actions/configure-aws-credentials` with the deploy role. Run it with
   `workflow_dispatch`. Expected: the step fails with "Not authorized to
   perform sts:AssumeRoleWithWebIdentity". Repeat with a second environment
   (for example `staging`, created without reviewers): also refused. Delete the
   temporary workflow and environment afterwards.

The subject is compared exactly: a wrong owner name, id or environment in the
bootstrap variables makes the condition never true, so the role is **always
refused** and never open. That is why step 1 matters: a trust
that is refused in step 1 has a wrong key or value; a trust that is accepted in
step 2 would be a real hole, and must be fixed before anything else is done.
Do not treat "step 2 was refused" as proof on its own, because a typo also
refuses.

## 9. Key rotation role and environment (owner only)

[ADR 0002](../adr/0002-automated-key-rotation.md) automates the rotation of the Worker's access key and of the
relay keys. The rotation workflow runs under its own role, `PREFIX-APP-rotate`, one per app. The deploy role
cannot create it (its boundary does not allow access key actions, on purpose), so the owner applies it with the
bootstrap, as in "Adding permissions later" (section 3). The workflow is `.github/workflows/rotate-keys.yml`,
the tool is `cmd/rotate` (`docs/rotation-tool.md`). Nothing rotates until the owner has done the steps below
and dispatched a first run: a scheduled run is skipped while the repository variable
`ROTATION_SCHEDULE_ENABLED` is not `true`, and a manual run is a dry run unless `dry_run` is switched off.

What the role can do:

- manage the access keys of exactly one IAM user, `PREFIX-APP-edge`: list, create, update, delete, read the
  last-used date;
- write and delete, never read, the SSM parameters `/PREFIX/APP/{ticket,challenge,device-ref}/*` in both
  regions, and list parameter names and metadata (`ssm:DescribeParameters`);
- read the function URL configuration of `PREFIX-APP-*` in both regions;
- publish to the alarm topic `PREFIX-APP-alarms` in the primary region.

What it is denied, whatever else is added: overwriting an existing key parameter (`ssm:Overwrite`), every SSM
read and `kms:Decrypt`, and every SSM action on `/PREFIX/APP/apns-*`. The APNs key stays manual. The deploy
role is denied every change to the rotation role.

1. **Re-apply the bootstrap.** In the bootstrap tfvars file outside the repository, add the apps:

   ```hcl
   rotation_apps = ["studyatrium"]
   ```

   Then plan and apply as in section 3:

   ```sh
   cd infra/bootstrap
   tofu init
   tofu plan  -var-file=/path/outside/repo/bootstrap.tfvars -out=bootstrap.tfplan
   tofu apply bootstrap.tfplan
   tofu output rotation_role_arns
   ```

   Read the plan first: it should add `aws_iam_role.rotate["studyatrium"]` and
   `aws_iam_role_policy.rotate["studyatrium"]`, and change `aws_iam_role_policy.deploy` (the new deny on the
   rotation role). Nothing else should change. The state bucket, the OIDC provider and the boundaries stay.

2. **Create the GitHub environment** `rotation-APP`, limited to `main`, without a required reviewer (ADR 0002,
   decision 3). The role's trust accepts only this environment of this repository. The branch policy is what
   keeps other branches out of it. Run this as the repository owner:

   ```sh
   gh api -X PUT repos/lukislp/push-relay/environments/rotation-studyatrium --input - <<'JSON'
   { "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
   JSON
   gh api -X POST repos/lukislp/push-relay/environments/rotation-studyatrium/deployment-branch-policies \
     -f name=main -f type=branch
   ```

3. **Set the environment secret** for the role. It is a secret, not a variable, because the ARN holds the
   account id (section 6, "Why the account id and the role ARNs are secrets"). `rotation_role_arns` is a map;
   take the entry of the app:

   ```powershell
   $arns = tofu -chdir=infra/bootstrap output -json rotation_role_arns | ConvertFrom-Json
   gh secret set AWS_ROTATION_ROLE_ARN --env rotation-studyatrium --body $arns.studyatrium
   ```

4. **Create the Cloudflare API token** (My Profile, API Tokens, Create Custom Token): name
   `push-relay-rotate-studyatrium`, permission Account, *Workers Scripts*, *Edit*, account resources: Include,
   the one account of the Worker, no client IP filtering, end date 12 months from today (ADR 0002, section
   4.4). Copy it once; it is shown only at creation. The token can edit every Worker of that account (ADR
   0002, section 4.4); the environment of step 2 is what limits its use.

5. **Set the rest of the environment.** The secret prompts for the value, so it never enters the shell history:

   ```sh
   gh variable set CLOUDFLARE_ACCOUNT_ID --env rotation-studyatrium --body "<Cloudflare account id>"
   gh variable set EDGE_WORKER_NAME      --env rotation-studyatrium --body "push-relay-edge-studyatrium"
   gh variable set EDGE_HOST             --env rotation-studyatrium --body "push.studyatrium.app"
   gh secret set CLOUDFLARE_API_TOKEN    --env rotation-studyatrium

   gh variable set ROTATION_APPS             --body '["studyatrium"]'
   gh variable set ROTATION_SCHEDULE_ENABLED --body false
   ```

   | Name | Where | Meaning |
   | --- | --- | --- |
   | `AWS_ROTATION_ROLE_ARN` | environment secret | the role of step 3 |
   | `CLOUDFLARE_ACCOUNT_ID` | environment variable | the account of the edge Worker |
   | `EDGE_WORKER_NAME` | environment variable | the Worker, `push-relay-edge-APP` |
   | `EDGE_HOST` | environment variable | the edge's public host, lower case, no scheme |
   | `CLOUDFLARE_API_TOKEN` | environment secret | the token of step 4; only the rotate step reads it |
   | `ROTATION_HEARTBEAT_URL` | environment secret, optional | the monitor's push URL of step 7; only the heartbeat step reads it |
   | `ROTATION_HEARTBEAT_HOST` | environment variable, optional | the monitor's host, for the egress allow-list |
   | `ROTATION_APPS` | repository variable | JSON list of app ids that scheduled runs rotate |
   | `ROTATION_SCHEDULE_ENABLED` | repository variable | `true` lets the schedule act; keep `false` until the first run is done |

   The workflow refuses to start, before it signs in to AWS, when a variable or the secret it needs is
   missing. `CLOUDFLARE_ACCOUNT_ID`, `EDGE_WORKER_NAME` and `CLOUDFLARE_API_TOKEN` are only needed for the scopes `edge`
   and `all`.

6. **Alerts by e-mail** reach you only when the alarm topic exists, that is, when `ALARM_EMAIL` is set and both
   subscriptions are confirmed (section 6). Without it the role's `sns:Publish` has no target, and only
   GitHub's failure notification arrives. What alerts in which case:

   | The run | SNS mail | GitHub failure mail | Visible in the run |
   | --- | --- | --- | --- |
   | fails after the AWS login (the tool raised an alert, or crashed) | yes | yes | yes |
   | is cancelled or times out after the login | yes ("was cancelled") | no | yes |
   | fails before the login (configuration check, checkout, setup, build, the login itself) | no, no credential yet | yes | yes, an error annotation and the summary say so |
   | is cancelled before the login | no | no | yes |
   | never starts (the schedule was switched off, or GitHub disabled it after 60 quiet days) | no | no | no run at all: only the heartbeat of step 7 notices |
   | is a dry run | no | yes, on a failure | yes |

   A GitHub failure mail needs your own notification setting: *Settings, Notifications, Actions, Send
   notifications for failed workflows only*, by e-mail.

7. **Heartbeat (optional, recommended).** The only signal for a schedule that never starts is the absence of
   something. After every successful acting run the workflow calls a URL of an external monitor with `curl`
   (`Send the heartbeat` step); the monitor alerts when no call has come for about 36 hours (daily run plus
   slack). It costs nothing on AWS. Create a push (heartbeat) monitor at the status page, with an interval of
   24 hours and a grace of 12 hours, then set its URL as a secret and its host as a variable of each rotation
   environment (the URL carries a token, the host is public and goes into the egress allow-list):

   ```sh
   gh secret set ROTATION_HEARTBEAT_URL --env rotation-studyatrium
   gh variable set ROTATION_HEARTBEAT_HOST --env rotation-studyatrium --body "status.example.org"
   ```

   Without both, the step is skipped and the 100-day calendar reminder of step 8 is the only backstop. The
   heartbeat is sent only by a run that acts (`dry_run: false`, or a scheduled run) and ends green, so a run
   that raised an alert does not count as alive.

8. **The first observed run** is done together, with the edge deployed (ADR 0002, section 8, steps 5 and 6).
   Dispatch *Rotate keys* from `main` in the Actions tab, or with `gh workflow run rotate-keys.yml`:

   1. `scope: all`, `dry_run: true` (the default), `force: none`; then again with `force: edge`, and with
      `force: ticket`. Read each job summary: kids, activation times and fingerprints, no value.
   2. `dry_run: false`, `scope: edge`, `force: edge`: the swap for real. Phase B follows in a later run, a
      day after (ADR 0002, section 9).
   3. `dry_run: false`, `scope: relay`, `force: challenge`, `lead_hours: 2`: staging for real, with the
      shortest lead the tool allows (2 hours). Rerun after the activation hour.
   4. Only after all of that, `gh variable set ROTATION_SCHEDULE_ENABLED --body true`.

   Do not cancel a run with `dry_run: false` while it acts. The tool runs as the step's own process (`exec`)
   and handles the runner's cancel signals: before the swap it deletes the new key, a half-staged kid is
   undone, and the lock is released. From the swap on it needs more time than the runner allows after a
   cancel (about ten seconds before a hard kill), so it ends its work after five seconds, releases the lock
   and leaves the rest to the next run. That next run decides again from what it observes, but it may hold
   with an alert first. A killed tool (a runner that dies, the 30-minute timeout) leaves the lock behind, and
   the next runs then stop with an alert until the lock is removed by hand, using the command the alert names
   (`docs/rotation-tool.md`). The alert says by when to remove it.

   Add a calendar reminder for 100 days: GitHub turns scheduled workflows off after 60 days without
   repository activity (ADR 0002, decision 8). Each run also warns in its job summary when the last commit on
   `main` is older than 45 days.

Two points are **not verified** and are settled by the first rotation run (ADR 0002, section 9):

- whether `ssm:PutParameter` of a `SecureString` under the AWS-managed key `alias/aws/ssm` needs
  `kms:Encrypt` in the role's own policy. If the first staging fails with an `AccessDenied` that names
  `kms:Encrypt`, a follow-up pull request adds it, limited by `kms:ViaService` and
  `kms:EncryptionContext:PARAMETER_ARN` to the three key paths;
- whether the condition key `ssm:Overwrite` is evaluated as documented. The planner never overwrites, so a
  failure here would not break a run. It only means the deny is weaker than described, and the no-overwrite
  guarantee rests on the tool alone.
## What the deploy role can and cannot do

The pipeline role is deliberately boxed in, so that a mistake or a stolen
workflow run cannot quietly remove the guards:

- It cannot change its own role (policy, trust, tags, deletion, boundary) or
  the GitHub OIDC provider, and cannot change or delete the two boundary
  policies.
- It can create roles and users named `PREFIX-*` only if they carry the
  boundary policy (`iam:PermissionsBoundary` condition on create and on
  inline-policy changes). The execution boundary allows nothing but the SSM key
  reads and the decrypt through SSM, and denies log writes; the edge boundary
  allows nothing but the two invoke actions on `PREFIX-*` functions. It cannot
  remove or swap a boundary, and cannot attach managed policies at all.
- It cannot rewrite the trust policy of any `PREFIX-*` role (`iam:UpdateAssumeRolePolicy` is denied), and
  it cannot pass the deploy role or a rotation role to a function (`iam:PassRole` is denied on them).
- **A role it creates with somebody else's trust policy reads no keys.** IAM has no condition key for the
  trust policy of a new role, so the deploy role cannot be stopped from creating `PREFIX-x` that a foreign
  account may assume. What stops the damage is the execution boundary: it allows `ssm:GetParametersByPath`
  only when the request carries `lambda:SourceFunctionArn` of a `PREFIX-*` function, a key that exists only
  when a function uses its own execution role credentials. A role assumed from outside Lambda gets
  `AccessDenied` on every key read, whatever inline policy it carries (audit finding F-04, 2026-12-04).
  The condition is the one place that relies on that key being present for the calls the functions make;
  it was checked against the AWS documentation, not against the live account, so the re-apply in section 3
  ends with a check that the relay still reads its keys.
- It cannot create an access key, read the key parameters, decrypt through SSM,
  or create or switch a function URL to anything but `AWS_IAM`.
- It cannot change a key rotation role (section 9), which is created by the bootstrap only.

**What this does not stop, and cannot.** Whoever can deploy the relay's code
can make that code read the keys: the functions are allowed to read them by
design, and the pipeline decides which code runs there, and a function the
deploy role creates with its own code and a `PREFIX-*` name runs inside the
boundary like any other. The boundary limits which keys a function could read
(its own instance's key types, and only from a function) and nothing else; it
does not tell good code from bad. The real control is the protected
`production` environment with a required reviewer who actually reads the plan
and knows what is being deployed. The explicit Deny on reading key parameters
protects against accidental exposure (state, plan output, logs), not against a
malicious approved deploy.

## Free-tier bookkeeping across apps

CloudWatch alarms and Lambda concurrency are per account. The first app's `alarms` default is
on (8 alarms of the free 10); a further app needs them narrowed or switched off
(`alarms = { functions = [] }`) unless the quota is paid for. Before enabling alarms for a further app, add up
`tofu output alarm_count` of every app and compare the total with the free alarm
quota shown on the CloudWatch pricing page. Also add up the reserved
concurrency of all apps per region: the sum plus 100 must stay below the
account's concurrency limit.
