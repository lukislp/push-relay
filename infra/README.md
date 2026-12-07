# infra

OpenTofu code for the push relay on AWS. The decisions are in
[ADR 0001](../docs/adr/0001-relay-architecture-and-contract.md), sections 4 and
8 to 10; the owner's runbook is [docs/ops/aws-setup.md](../docs/ops/aws-setup.md).

| Path | Purpose |
| --- | --- |
| `modules/aws-lambda-instance` | One app instance in one region: `register` and `push` functions, function URLs (`AWS_IAM`), reserved concurrency, execution roles, resource policies, optional alarms and e-mail notification. The AWS runtime is this one module. |
| `modules/aws-relay-dashboard` | One CloudWatch dashboard per app showing both functions in both regions. |
| `modules/aws-edge-principal` | The per-app IAM user of the Cloudflare Worker. No access key. |
| `modules/aws-account-baseline` | Once per account: GitHub OIDC provider, deploy role, rotation role, the two permissions boundaries, state bucket, 1 USD budget. |
| `bootstrap` | The one-time local-state run that creates the baseline. |
| `live/<app_id>` | The root configuration of one app: both regions, the edge principal, the S3 backend. |
| `scripts/check-forbidden.sh` | CI guard for forbidden services and anything that would put a key into the state. |

Every module has `tests/*.tftest.hcl` that pin the security properties against a
mocked provider (no credentials): `tofu -chdir=<dir> init -backend=false && tofu -chdir=<dir> test`.

## Key types per function (contract with the relay's `KeySource`)

Parameters live at `/<name_prefix>/<app_id>/<key-type>/<kid>`. Each function's
role may read, and decrypt through SSM, only the types listed for it, and is
told them in `RELAY_KEY_TYPES` (names only; the other variables of a function are `RELAY_ADDR`,
`RELAY_PUBLIC_HOST` (input `public_host`), `RELAY_PROFILE_PATH`, `RELAY_KEY_SOURCE=ssm`,
`RELAY_KEY_SSM_PATH` and `RELAY_FUNCTION`, all read by `cmd/relay`, plus the Lambda Web Adapter's own):

| Key type | `register` | `push` |
| --- | --- | --- |
| `challenge` | yes | no |
| `ticket` | yes | yes |
| `device-ref` | yes | no |
| `apns-production` | no | yes |
| `apns-development` | no | yes |

Change the lists with the `register_key_types` and `push_key_types` variables of
`aws-lambda-instance`. The `kid` is the last path element. For the three symmetric key types the highest
activated `kid` signs (a `kid` carries its activation date) and every `kid` present is accepted;
for the provider keys the highest `kid` in byte order signs (runbook, section 4).

## Permissions boundaries

The baseline creates two customer-managed boundary policies,
`<name_prefix>-boundary-exec` (the SSM key reads and the decrypt through SSM,
never logs) and `<name_prefix>-boundary-edge` (the two invoke actions on
`<name_prefix>-*` functions). The deploy role may create roles and users only
with these attached, cannot attach managed policies, cannot change itself, the
OIDC provider or the boundaries. The `aws-lambda-instance` and
`aws-edge-principal` modules take the ARN as `permissions_boundary_arn`; the live
configuration computes it from the account id and the prefix. The inherent limit
is in the runbook ("What the deploy role can and cannot do"): the boundary caps
what a deployed function can read, it cannot judge the code that is deployed.

## Adding a second app


`live/studyatrium` is the template: it contains no app name, only variables.

1. `cp -r infra/live/studyatrium infra/live/<app_id>`. Do not edit any file.
2. Supply the variables that differ (GitHub environment variables for the
   pipeline, or a tfvars file outside the repository):

   | Variable | Differs per app |
   | --- | --- |
   | `app_id` | yes |
   | `profile_path` | yes |
   | `register_reserved_concurrency`, `push_reserved_concurrency` | usually |
   | `alarms`, `alarm_action_arns_*` | optional; on by default (8 alarms); mind the free alarm quota |
   | `home_dashboard` | optional, default `false`; `true` also publishes the dashboard as `CloudWatch-Default` (CloudWatch Overview home page); only one app per account may set it |
   | `home_dashboard_extra` | optional JSON list, default `[]`; entries `{ title, region, functions }` add a header and the metric rows of other Lambda functions to `CloudWatch-Default` only (needs `home_dashboard = true`); `push-relay-APP` is unchanged |
   | `alarm_email` | sensitive; GitHub environment secret `ALARM_EMAIL`; empty means no subscription |
   | `account_id`, `primary_region`, `secondary_region`, `name_prefix` | no, same account |

3. The state key is passed at `tofu init` (`-backend-config="key=live/<app_id>/terraform.tfstate"`),
   so the copied directory needs no backend edit. The Deploy infra workflow does
   this from its `app` input.
4. Put the app's keys into SSM under `/push-relay/<app_id>/...` and create its
   Worker access key (runbook, sections 4 and 7).

CI proves step 1 on every run: it copies `live/studyatrium`, unchanged, and
validates and tests the copy.