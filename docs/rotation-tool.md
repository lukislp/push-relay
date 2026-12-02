# The rotation tool (`cmd/rotate`)

The tool of [ADR 0002](adr/0002-automated-key-rotation.md), PR 4 of its plan. It rotates the edge
access key and the relay keys (ticket, challenge, device reference). The workflow that runs it on a
schedule is PR 5 and does not exist yet. This page is the contract that workflow builds on.

## Layers

| Package | Role |
| --- | --- |
| `internal/rotation` | The pure planner. `PlanKeyType`/`PlanRelay` (section 3) and `PlanEdge` (section 4.2) turn an observation and the time into a plan. `JudgeSwap`, `JudgeProof`, `PhaseARollback`, `AfterRedeploy` and `RetireCheck` decide the steps of phase A and B and their rollbacks (section 4.5). No I/O, no clock, no key value. |
| `internal/rotationports` | The ports: key metadata, key writer, access keys (read and write), function endpoints, direct prober, edge config (read and write), edge, clock, masker, reporter. |
| `internal/rotator` | The application layer: observe, plan, report, act. `Refusing` stands in for every writer in a dry run. |
| `internal/adapters/awsrotate` | IAM (edge user keys), SSM (`DescribeParameters`, `PutParameter` without overwrite, `DeleteParameter`), Lambda (`GetFunctionUrlConfig`, the signed direct proof), SNS (the alert). SigV4 from `internal/adapters/internal/sigv4`, no SDK. |
| `internal/adapters/cfworker` | The Worker secret `AWS_CREDENTIALS` (one call), the deployments (read the version, redeploy it), the legacy pair, the token check. |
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
| `-lead-hours` | `72` | Hours between staging a relay kid and its activation, 1 to 720. Scheduled runs use 72. The first run (section 9) uses 1. |
| `-regions` | `eu-central-1,eu-west-1` | The relay's regions, primary first. |
| `-name-prefix` | `push-relay` | Gives the edge user `PREFIX-APP-edge` and the functions `PREFIX-APP-register` and `PREFIX-APP-push`. |
| `-key-path-prefix` | `/push-relay` | Gives the key path `PREFIX/APP/<type>/<kid>`. |
| `-cloudflare-account-id` | (edge scope) | `CLOUDFLARE_ACCOUNT_ID`. |
| `-worker-name` | (edge scope) | `EDGE_WORKER_NAME`, for example `push-relay-edge-studyatrium`. |
| `-summary-file` | none | Appends the Markdown summary. The workflow passes `"$GITHUB_STEP_SUMMARY"`. |
| `-github-actions` | `GITHUB_ACTIONS == "true"` | Emits annotations and `::add-mask::`. |

| Environment | Scope | Source in the workflow |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | all | The OIDC login step with `AWS_ROTATION_ROLE_ARN`. |
| `CLOUDFLARE_API_TOKEN` | `edge`, `all` | The environment secret, given to this one step only. |

No other secret is read. No value is written to stdout, stderr, the summary file, `$GITHUB_ENV` or
`$GITHUB_OUTPUT`.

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

**Relay keys.** For each key type, the planner reads the kids in both regions from metadata only.

- A kid present in only some regions is deleted when its activation is more than 1 hour away. It is
  never completed. Otherwise the type changes nothing and alerts.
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

**Edge key.** The table of ADR section 4.2, every row. Phase A reads the Worker's current version
and the four function URLs first, then:

1. creates the key;
2. proves it with signed `GET /healthz` calls, retried for 2 minutes;
3. stores `AWS_CREDENTIALS` in one call;
4. polls the edge's fingerprint for 5 minutes;
5. sends one challenge and one probe envelope, which must answer `ticket_invalid`.

Rollbacks follow section 4.5. After a redeploy, the new key is deleted only when the edge is `ok` on
the old fingerprint again. Otherwise both keys stay and the run alerts. Phase B:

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

## Proposals (choices this PR made where the ADR leaves room)

- **Masking:** the access key ids are masked, but the new secret is not passed to `::add-mask::`.
  Masking it would print it to stdout as a workflow command. It never leaves memory and the two
  request bodies, which are wiped after use.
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
7. A rollback to the previous Worker version restores the old secret (section 4.5, not verified).
   The tool handles both outcomes. If secrets are not versioned, it keeps both keys and alerts.
8. `GET /user/tokens/verify` works for the custom token, and the deployments API answers with the
   current version at 100 %.
9. `GetAccessKeyLastUsed` of the old key stays within the new key's creation plus 1 hour on the
   phase B day.
