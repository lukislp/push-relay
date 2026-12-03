# The rotation tool (`cmd/rotate`)

The tool of [ADR 0002](adr/0002-automated-key-rotation.md), PR 4 of its plan. It rotates the edge
access key and the relay keys (ticket, challenge, device reference). The workflow that runs it on a
schedule is PR 5 and does not exist yet. This page is the contract that workflow builds on.

## Layers

| Package | Role |
| --- | --- |
| `internal/rotation` | The pure planner. `PlanKeyType`/`PlanRelay` (section 3) and `PlanEdge` (section 4.2) turn an observation and the time into a plan. `JudgeSwap`, `JudgeProof`, `PhaseARollback`, `AbandonCheck`, `RetireCheck` and `JudgeLock` decide the steps of phase A and B, their rollbacks (section 4.5) and the run lock. No I/O, no clock, no key value. |
| `internal/rotationports` | The ports: key metadata, key writer, access keys (read and write), function endpoints, direct prober, edge config (read and write), edge, run lock, clock, masker, reporter. |
| `internal/rotator` | The application layer: observe, plan, report, act. `Refusing` stands in for every writer in a dry run. |
| `internal/adapters/awsrotate` | IAM (edge user keys), SSM (`DescribeParameters`, `PutParameter` without overwrite, `DeleteParameter`, and the run lock), Lambda (`GetFunctionUrlConfig`, the signed direct proof), SNS (the alert). SigV4 from `internal/adapters/internal/sigv4`, no SDK. |
| `internal/adapters/cfworker` | The Worker secret `AWS_CREDENTIALS` (one call), the secret names, the deployments (read the version, redeploy it), the legacy pair, the token check. |
| `internal/adapters/edgeprobe` | `GET /healthz`, `POST /v1/challenge`, and the probe envelope on `POST /v1/push`. |
| `internal/adapters/ghactions` | The log with annotations, `::add-mask::` for access key ids, the job summary. |

## Command line

```
rotate run   -app APP -edge-host HOST [flags]   observe, plan and, with -dry-run=false, act
rotate alert -app APP -alarm-topic-arn ARN -run-url URL
```

Exit codes: `0` done, `1` the run failed or raised an alert (the job must fail), `2` usage or
configuration error.

### `rotate run`

| Flag | Default | Meaning |
| --- | --- | --- |
| `-app` | (required) | The app id, for example `studyatrium`. |
| `-edge-host` | (required) | The edge's public host, lower case, no scheme and no default port (`EDGE_HOST`). Needed for every scope: the relay check goes through the edge too. |
| `-scope` | `all` | `edge`, `relay` or `all`. |
| `-dry-run` | `true` | Read-only. Pass `-dry-run=false` to act. Manual runs keep the default. |
| `-force` | `none` | `none`, `edge`, `ticket`, `challenge` or `device-ref`. Must lie inside the scope. The device reference key rotates only this way. |
| `-lead-hours` | `72` | Hours between staging a relay kid and its activation, 2 to 720. Scheduled runs use 72. The first run (section 9) uses 2. The minimum stays above the 1-hour repair window, so the next run can still repair a kid that a manual run wrote to one region only. |
| `-regions` | `eu-central-1,eu-west-1` | The relay's regions, primary first. |
| `-name-prefix` | `push-relay` | Gives the edge user `PREFIX-APP-edge` and the functions `PREFIX-APP-register` and `PREFIX-APP-push`. |
| `-key-path-prefix` | `/push-relay` | Gives the key path `PREFIX/APP/<type>/<kid>`. |
| `-cloudflare-account-id` | (edge scope) | `CLOUDFLARE_ACCOUNT_ID`. |
| `-worker-name` | (edge scope) | `EDGE_WORKER_NAME`, for example `push-relay-edge-studyatrium`. |
| `-summary-file` | none | Appends the Markdown summary. The workflow passes `"$GITHUB_STEP_SUMMARY"`. |
| `-github-actions` | `GITHUB_ACTIONS == "true"` | Emits annotations and `::add-mask::`. |

| Environment | Scope | Source in the workflow |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | all | The OIDC login step with the secret `AWS_ROTATION_ROLE_ARN`. |
| `CLOUDFLARE_API_TOKEN` | `edge`, `all` | The environment secret, given to this one step only. |

No other secret is read. No value is written to stdout, stderr, the summary file, `$GITHUB_ENV` or
`$GITHUB_OUTPUT`. `GITHUB_RUN_ID` and `GITHUB_RUN_ATTEMPT`, when set, name the run in the run lock.

### `rotate alert`

| Flag | Meaning |
| --- | --- |
| `-app` | The app id. |
| `-alarm-topic-arn` | `arn:aws:sns:eu-central-1:ACCOUNT:push-relay-APP-alarms`. The account comes from `AWS_ROTATION_ROLE_ARN`. |
| `-run-url` | `${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}` |

It publishes the fixed text "key rotation for APP failed in run RUN_URL", and nothing else. A missing
topic (no `ALARM_EMAIL`) is reported and exits `0`. The workflow calls it in an `if: failure()` step.

### Proposed workflow step (PR 5)

```yaml
- name: Rotate
  env:
    CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
  run: >
    go run ./cmd/rotate run
    -app "$APP" -edge-host "$EDGE_HOST" -scope "$SCOPE" -force "$FORCE"
    -dry-run="$DRY_RUN" -lead-hours "$LEAD_HOURS"
    -cloudflare-account-id "$CLOUDFLARE_ACCOUNT_ID" -worker-name "$EDGE_WORKER_NAME"
    -summary-file "$GITHUB_STEP_SUMMARY"
```

## Behaviour

**Run lock.** Every acting run takes a lock before it observes anything and releases it at its end,
also when it was stopped. A dry run takes no lock. The lock is the String parameter
`/push-relay/APP/ticket/rotate-lock/held` in the primary region:

- It is created with `Overwrite: false`, which Parameter Store refuses atomically when the parameter
  exists. Its description names the holder: `manual` or `run <GITHUB_RUN_ID>/<attempt>`, plus a
  random suffix so each run is unique.
- Its age and holder come from `DescribeParameters`; its value is never read.
- A held lock stops the run with an alert.
- **A stale lock (older than 2 hours) is never taken over.** Removing it and taking it would be two
  calls, so two runs could both end up holding it. A stale lock means a job was killed while it
  acted. The run stops with an alert that names the lock, its region, its holder, its age and the
  command to remove it, for example
  `aws ssm delete-parameter --region eu-central-1 --name /push-relay/APP/ticket/rotate-lock/held`.
  Before running it, a person checks that no rotation run is active. A run whose edge phase A was
  killed may have left a second key, which the next run handles by the state machine and its
  abandon guard.
- If a take fails with an unknown outcome (a timeout, say), the run reads the lock. If the lock
  carries this run's own holder, the run releases it. Either way the run changes nothing.
- A dry run takes no lock, but reports its state: free, held by whom and since when, or stale with
  the removal command.

**Never cancel an acting run.** A cancel during phase A runs the confirmation or the rollback to its
end, which can take minutes. GitHub then usually kills the job, and a killed job leaks the lock: the
next run stops with the stale-lock alert until a person removes it. Let an acting run finish. The
runbook of the workflow PR (ADR section 10, PR 5) must repeat this rule.

The lock works outside the workflow's `concurrency` group too, for example for a run started by hand
from another branch or a second workflow. It needs no new IAM permission: its name lies inside the
rotation role's existing `StageAndRetireRelayKeys` resource `parameter/push-relay/APP/ticket/*`, and
`DescribeParameters` is already allowed. It is nested one level below the ticket keys, so neither the
relay's key source (`GetParametersByPath`, not recursive) nor the rotator's listing (`Path`,
`OneLevel`) ever reads it as a key.

*Proposed infra addition, optional:* a dedicated resource `parameter/push-relay/APP/rotation-lock` in
the rotation role's policy, with `ssm:PutParameter` and `ssm:DeleteParameter`. The lock would then
leave the key path. This is a one-line change to `infra/modules/aws-account-baseline`, plus moving
`awsrotate.LockName`.

Because the tool never removes a lock itself, two runs can never both hold it. The abandon floor
(below) still protects the edge key against a run outside the lock.

**Relay keys.** For each key type, the planner reads the kids in both regions from metadata only.

- A kid present in only some regions is deleted when its activation is more than 1 hour away. It is
  never completed. Otherwise the type changes nothing and alerts.
- The exception is a kid present in only some regions that is the leftover of a retire whose delete
  failed halfway: it sorts below the current kid, and its successor has been active for the retire
  time. It is deleted as retired, not alerted, so one failed delete never blocks its type.
- A new kid `YYYYMMDDHH-n` is staged at the first full UTC hour at least the lead ahead, when the
  current kid is due (90 days) or forced, and no kid is staged yet. Its serial is one above any kid of
  that hour seen anywhere, so a deleted name is never reused. It must sort above every kid present.
- An old kid is deleted once its successor has been active for 97 days (ticket) or 1 day (challenge,
  device reference).
- The current kid, a staged kid and the last active kid are never deleted.
- Before any change, `/healthz` through the edge must be `ok`, and `POST /v1/challenge` must carry
  the expected current challenge kid. Otherwise nothing changes.

Staging draws 32 bytes from `crypto/rand` and stores them as standard base64 (44 characters, the
format `ssmkeys` decodes) in a `SecureString`, `Overwrite: false`, region by region. If a later
region fails, the copies already written are deleted again (retried), and a failure to undo raises
an alert.

**Edge key.** The table of ADR section 4.2, every row, with one guard added.

- **Abandoned key guard:** "two keys, the older one in use" deletes the newer key only on two facts:
  it is at least 1 hour old (the abandon floor, far above the 2 + 5 minutes a phase A takes from
  create to confirmed swap), and `GetAccessKeyLastUsed` reports it was never used. Otherwise the run
  changes nothing and alerts. A run that overlaps another one mid-phase-A therefore never pulls the
  key out from under that run's swap.
- **Phase A reads during planning:** when the plan is phase A, the Worker's current version and the
  four function URLs are read while planning, in a dry run too. The first dry run therefore shows a
  missing permission or a gradual deployment. Phase A reads them again when it acts, then:

1. creates the key;
2. proves it with signed `GET /healthz` calls, retried for 2 minutes;
3. stores `AWS_CREDENTIALS` in one call;
4. polls the edge's fingerprint for 5 minutes;
5. sends one challenge and one probe envelope, which must answer `ticket_invalid`.

Rollbacks follow section 4.5. After a redeploy, the new key is deleted only when the edge is `ok` on
the old fingerprint again. Otherwise both keys stay and the run alerts.

Stopping the run (SIGTERM) depends on when it happens:

- **Before the swap:** the new key is deleted and the edge is never touched.
- **From the swap on:** the confirmation or the rollback runs to its end on a context that ignores
  the cancellation.

The deletes of new keys, the reactivation of an old key and the lock release do the same.

**What the proof through the edge covers.** The edge sends the challenge and the probe envelope to
its primary region, and fails over to the secondary only when the primary does not answer. A
successful proof therefore shows the edge's signature accepted by the register and push URLs of
**one** region, normally the primary. The secondary region's two URLs are covered by the direct
proof of step 2, which signs with the same key and calls all four URLs.

**Legacy secret pair.** When the combined secret `AWS_CREDENTIALS` exists, the edge signs with it and
ignores the pair. Deleting a secret deploys the Worker's **latest** version, and the secret list
describes that latest version too. After a phase A rollback, though, the deployed version can be an
older one that still signs with the pair, while the latest holds an `AWS_CREDENTIALS` that names a
deleted key.

An acting run whose edge plan changes nothing else therefore deletes the pair only when all of these
hold:

- the active deployment is a single version at 100 %;
- that version is the latest version (highest `number` in `GET .../workers/scripts/NAME/versions`);
- the latest version holds `AWS_CREDENTIALS`, and at least one legacy name still exists;
- `/healthz` is `ok`, with the fingerprint of the key in use.

Otherwise the cleanup is skipped with an info line, and a later run retries under the same
conditions. A failed delete is a warning. Phase B also deletes the pair at its end, right after its
own proof through the edge. All the reads are within the token's *Workers Scripts Edit* permission:
deployments, versions and secret names.

Phase B:

1. runs the `LastUsedDate` check;
2. deactivates the old key;
3. waits 2 minutes;
4. repeats the edge proof, reactivating the old key on failure;
5. deletes the old key, then the legacy pair.

The edge interface is that of edge PR #32 (`feat/edge-combined-credentials`):

- `/healthz` is `{status, credential, regions}`;
- `credential` is the first 8 characters of base64url without padding of SHA-256 over the access
  key id;
- `AWS_CREDENTIALS` holds exactly `access_key_id` and `secret_access_key`.

The fingerprint test uses the same vectors as the edge's tests.

### The Cloudflare API token's end date (what happens when)

Every edge run reads the token's end date (`GET /user/tokens/verify`). Owner decision 2026-12-02: the
alert starts 14 days before the end, so the failure mail reaches a person while the token still works.

| Time to the end date | Finding | Run | Edge rotation |
| --- | --- | --- | --- |
| more than 30 days | none | green | as planned |
| 30 days down to more than 14 days | warning | green, no mail | as planned |
| 14 days or less, token active | **alert**: names the end date and says to create a new token (Account, Workers Scripts, Edit; one account; 12 months) and set it with `gh secret set CLOUDFLARE_API_TOKEN --env rotation-<app>` | exit 1: `rotate alert` publishes to SNS and GitHub sends its failure mail | **still performed**: the token works, so the planned phase runs to its end and the run then fails |
| reached, or token not active | alert | exit 1 | **held**: no swap can be made or undone without a working token |

In the planner the end-date alert is an ordinary `Alert` finding. What holds the edge is the pure
check `tokenUsable` (active and not past its end), not the severity, so the rotation and the alert are
independent. The provider-specific replacement instruction (token scope, the `gh secret set` command) is
text of the `cfworker` adapter: it arrives as `TokenState.RenewHint` and the planner only repeats it, so
`internal/rotation` names no provider. The windows are `Policy.TokenWarning` (30 days) and `Policy.TokenAlert` (14 days);
`Validate` requires `TokenAlert` to be positive and shorter than `TokenWarning`.

## Proposals (choices this PR made where the ADR leaves room)

- **Masking:** the access key ids are masked, but the new secret is not passed to `::add-mask::`.
  Masking it would print it to stdout as a workflow command. It never leaves memory and the two
  request bodies, which are wiped after use.
- **Known Go limit:** the tool wipes the buffers it controls: the new secret, the relay key, and the
  request and response bodies. Some copies are out of its reach:
  - the secret is converted to a Go `string` for the SigV4 signer of the direct proof;
  - the HTTP stack and `encoding/xml` keep internal copies;
  - the garbage collector may move or keep old copies;
  - strings cannot be overwritten in Go.

  These copies live only in the process memory of a short-lived job and are never written anywhere.
  `ssmkeys` has the same limit.
- **Alerting:** a separate `rotate alert` subcommand for the workflow's `if: failure()` step, not a
  publish inside `rotate run`. That way one failed job sends one alert, even when the tool itself
  crashed.
- **Per-type blocking:** a partly written kid near its activation stops that key type only. The
  other types still act.
- **The relay check runs on every relay run**, not only on the first run after an activation. It is
  a read-only call and catches a stuck instance on any day.
- **No tags on parameters:** the state comes from the kid names alone. `ssm:AddTagsToResource` stays
  unused.
- **The tool refuses a split (gradual) Worker deployment.** A rollback could not restore it.

## What the first observed run (ADR section 9) must prove

1. A dry run in the job's log shows the plan with kids, times and fingerprints, and no access key
   id, secret or token. The ids appear only inside `::add-mask::` commands, which the runner hides.
2. `PutParameter` of a `SecureString` under `alias/aws/ssm` works without an identity-policy
   `kms:Encrypt` (section 4.3, not verified).
3. The `ssm:Overwrite` deny does not refuse `Overwrite: false` (section 4.3, not verified).
4. `DescribeParameters` with the `Path`/`OneLevel` filter lists the kids under the rotation role.
5. The direct proof passes within 2 minutes of `CreateAccessKey`, at all four function URLs.
6. The swap shows the new fingerprint on `/healthz` within 5 minutes, and the probe envelope gets
   `ticket_invalid` through the edge.
7. A rollback to the previous Worker version restores the old secret (section 4.5, verified on
   2026-12-02: secrets are versioned with the deployment). The tool handles both outcomes. If a
   rollback did not restore the old secret, it keeps both keys and alerts. After phase B has deleted the
   old key, never roll the Worker back past the current secret version (see
   `docs/ops/cloudflare-setup.md`, section 4).
8. `GET /user/tokens/verify` works for the custom token, and the deployments API answers with the
   current version at 100 %.
9. `GetAccessKeyLastUsed` of the old key stays within the new key's creation plus 1 hour on the
   phase B day.
10. The run lock: `PutParameter` of the String `.../ticket/rotate-lock/held` with `Overwrite: false`
    succeeds under the rotation role, a second create is refused with `ParameterAlreadyExists`,
    `DescribeParameters` with the `Name`/`Equals` filter shows its date, and the relay's `/healthz`
    stays `ok` while it exists. The last point confirms that the relay never reads it.
11. `GET .../workers/scripts/NAME/secrets` lists the secret names under the custom token, and
    `GET .../versions` lists the versions with their `number`, the highest being the deployed one
    after a normal deploy.
12. The stale-lock alert's removal command works as printed.
