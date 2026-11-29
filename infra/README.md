# infra

OpenTofu code for the push relay on AWS. The decisions are in
[ADR 0001](../docs/adr/0001-relay-architecture-and-contract.md), sections 4 and
8 to 10; the owner's runbook is [docs/ops/aws-setup.md](../docs/ops/aws-setup.md).

| Path | Purpose |
| --- | --- |
| `modules/aws-lambda-instance` | One app instance in one region: `register` and `push` functions, function URLs (`AWS_IAM`), reserved concurrency, execution roles, resource policies, optional alarms. The AWS runtime is this one module. |
| `modules/aws-edge-principal` | The per-app IAM user of the Cloudflare Worker. No access key. |
| `modules/aws-account-baseline` | Once per account: GitHub OIDC provider, deploy role, state bucket, 1 USD budget. |
| `bootstrap` | The one-time local-state run that creates the baseline. |
| `live/<app_id>` | The root configuration of one app: both regions, the edge principal, the S3 backend. |
| `scripts/check-forbidden.sh` | CI guard for forbidden services and anything that would put a key into the state. |

Every module has `tests/*.tftest.hcl` that pin the security properties against a
mocked provider (no credentials): `tofu -chdir=<dir> init -backend=false && tofu -chdir=<dir> test`.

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
   | `alarms`, `alarm_action_arns_*` | optional; mind the free alarm quota |
   | `account_id`, `primary_region`, `secondary_region`, `name_prefix` | no, same account |

3. The state key is passed at `tofu init` (`-backend-config="key=live/<app_id>/terraform.tfstate"`),
   so the copied directory needs no backend edit. The Deploy infra workflow does
   this from its `app` input.
4. Put the app's keys into SSM under `/push-relay/<app_id>/...` and create its
   Worker access key (runbook, sections 4 and 7).

CI proves step 1 on every run: it copies `live/studyatrium`, unchanged, and
validates and tests the copy.