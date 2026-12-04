# ADR 0002: Automated key rotation (edge credential and relay keys)

- Status: accepted
- Date: 2026-12-01 (proposed); accepted 2026-12-02 with the decisions of section 12

## Context

Two kinds of secrets have to change regularly:

- The **Worker credential**: the access key of the IAM user `PREFIX-APP-edge`. The Cloudflare Worker uses it
  to sign its calls to the function URLs, which use `AWS_IAM` auth. Today the owner creates it by hand and
  stores it as the two Worker secrets `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
  (`edge/src/adapters/env.ts`). The steps are in `docs/ops/aws-setup.md`, section 7, and
  `docs/ops/cloudflare-setup.md`, section 6, and a 90-day reminder stands in for automation. ADR 0001,
  section 4, plans an automated rotation every 90 days.
- The **relay keys**: the ticket key (AES-256-GCM), the challenge key (HMAC-SHA-256) and the device
  reference key (HMAC-SHA-256). The owner keeps them as SSM `SecureString` parameters in both regions under
  `/push-relay/<app>/{ticket,challenge,device-ref}/<kid>`. The first set is
  `/push-relay/studyatrium/{ticket,challenge,device-ref}/20261130-1`.

**Owner decision (2026-12-01):** automate both rotations.

1. Edge access key: a scheduled GitHub workflow, using the existing GitHub OIDC role pattern, creates a new
   access key for the edge user and stores it as the Worker secret through the Cloudflare API. It uses a
   narrowly scoped Cloudflare API token held as a GitHub environment secret. It then checks that requests
   through the edge still work, and only then deletes the old key.
2. Relay keys (ticket, challenge, device reference) rotate with an overlap. A new kid signs. Old kids keep
   verifying until every ticket signed with them has expired, renewal window included. Only then are the
   old keys removed.

The **APNs key stays manual**. Apple's developer portal is the only place it can be created, and it does
not expire. Its rotation stays as ADR 0001, section 4, describes it: a new key in the portal, put into both
regions, then the old key revoked. The rotation workflow has no permission on the `apns-*` key types
(section 5).

This ADR is design only. Section 10 lists the pull requests that implement it.

## 1. Inventory: what the code does today

Source: `origin/main` at `806ef9b909603d2a9d9e8847c3745bd06a3f8be7`.

### 1.1 Several kids at once: yes, already

- `internal/core/keyring.go`: a `KeyRing` holds any number of kids for one purpose. One kid is *current*
  and issues; **every** kid in the ring is accepted when verifying or opening. `OpenTicket` and
  `VerifyChallenge` look up the kid named in the token and fail with `ErrTicketUnknownKey` or
  `ErrChallengeUnknownKey` only when the ring does not hold it.
- `internal/relay/keyrings.go`: `BuildRing` puts every key the source returns into the ring. `CurrentKID`
  picks the **highest kid in byte order**. Nothing else decides which key issues.
- `internal/adapters/ssmkeys`: one `GetParametersByPath` per key type returns every kid under
  `<prefix>/<type>/`. Adding a kid is enough to load it, and deleting the parameter removes it. One bad
  parameter fails the whole read, on purpose.
- `KeyRings` caches each ring for `RELAY_KEY_REFRESH`. The default is 10 minutes and the infra does not
  set it. A cold start always reads fresh. A failed refresh keeps the last good ring and marks it
  `Failing`, which `/healthz` reports as `degraded`. A redeploy is never needed to pick up a key.
- The device reference has nothing to verify. `DeviceRef` always uses the current key and nobody checks a
  reference against a key. Only the current kid matters; older kids are dead weight.
- The APNs adapter has its own rule (`selectKey` in `internal/adapters/apns/token.go`: the highest kid
  signs). This ADR does not change it.

So **multi-kid verification needs no change**. What needs a change is **how the current kid is
chosen** (1.3).

### 1.2 The overlap rules as written (at `806ef9b`)

The pull request that adds this ADR also corrects the runbook row below. The rows for ADR 0001 and the
contract README change with implementation PR 1 (section 10).

| Source | Ticket | Challenge | Device reference |
| --- | --- | --- | --- |
| ADR 0001, section 4 | current and previous key accepted for one ticket lifetime | overlap of ten minutes | only on compromise |
| Contract README, section 2 | the same | the same | the same; "a server MUST treat `device_ref` as a value that can change at any renewal" |
| `docs/ops/aws-setup.md`, section 4 | delete the old parameter after 30 days | after ten minutes | after 30 days |
| Code | every kid in the ring verifies, with no time limit | the same | not verified at all |

### 1.3 Gaps this ADR closes

1. **The ticket overlap is too short.** A ticket sealed just before the switch expires 30 days later and
   stays renewable for less than 60 days after that (`core.TicketRenewalGrace`, contract README, section
   4.3). If the old kid is deleted after 30 days, the renewal of such a ticket fails with
   `ticket_invalid` and the app has to attest again. The contract promises a renewal, so the old kid has
   to stay for 90 days after the switch, plus a margin (section 3.2).
2. **A new kid signs before every instance can verify it.** The highest kid becomes current on the first
   refresh after the parameter appears. Each warm instance refreshes on its own 10-minute clock, and each
   region gets its own parameter write. For up to 10 minutes (longer if an instance's refresh is
   failing), one instance can seal tickets or issue challenges under a kid that another instance does not
   know yet. If the other one is the secondary region the edge fails over to, it answers `ticket_invalid`.
   The server then **deletes the row** (ADR 0001, section 6). That is a failed request in the sense of the
   owner's decision, and it must not happen. The cause is that "known" and "signing" are the same event.
3. **The two regions are written one after the other.** A partly written kid (in one region only, or
   different values under one kid after a retry) is possible today and nothing detects it.
4. **The kid convention** (`YYYYMMDD-n`, the creation date) carries no meaning the relay could use.

## 2. Decision in short

- **Relay keys:** a kid carries its **activation time**. The relay loads a new kid as soon as it exists but
  signs with it only from that time on. The rotator writes the new kid to both regions well before that
  time. The old kid stays loaded until every token it signed is past its use, renewal window included.
  Then it is deleted.
- **Edge credential:** a daily, idempotent state machine in a GitHub workflow, running under its own
  narrow OIDC role. It creates the new key, proves the key works against all four function URLs, and only
  then swaps the Worker secret in **one atomic update**. It confirms through the edge that the Worker signs
  with the new key, lets it soak for a day, then deactivates the old key, checks again and deletes it.
- **One tool for both:** a Go program (`cmd/rotate`) with a pure planner, `dry_run` on by default for
  manual runs, no key value in any log, file or artifact.

## 3. Relay keys

### 3.1 Activation time in the kid

The kid syntax does not change (1 to 16 characters of `A-Z a-z 0-9 _ -`, contract README, section 1). The
**meaning** of its prefix changes:

```
kid = YYYYMMDDHH "-" n      written by the rotator: active from that full UTC hour
kid = YYYYMMDD   "-" n      the existing form: active from 00:00 UTC of that day
```

`20261130-1`, the kid of the first key set, is therefore already active, so no migration is needed. A kid
without a leading date (`k1` in tests, or a kid of the env and file sources) is active at once, as today.

New selection rule in `internal/relay/keyrings.go`. It is still a pure function, now with the time:

```
CurrentKID(keys, now) = the highest kid in byte order among those whose activation time is <= now;
                        if none is active yet, the lowest kid (a fresh install with a future kid
                        still works; the rotator never creates this case)
```

Byte order still sorts correctly: the hour form of a day sorts after the day form (`'0'..'9'` > `'-'`),
and later times sort higher.

The ring is not rebuilt at the activation time. `KeyRing` keeps every kid with its activation time and
evaluates `CurrentKID(now)` when it issues. An instance whose refresh has been failing since before the
activation, but which loaded the new kid earlier, therefore still switches on time.

### 3.2 Overlap windows, derived from the contract

Let `A(k)` be the activation time of kid `k`, and `succ(k)` the kid that replaced it.

| Key type | Last token signed with `k` | Last use of such a token | Retire `k` at |
| --- | --- | --- | --- |
| ticket | at `A(succ)` (+ lag, see below) | renewal until `exp + 60 d` = issue + 30 d + 60 d | `A(succ) + 97 d` (30 + 60 + 7 days margin) |
| challenge | at `A(succ)` | 300 s later | `A(succ) + 1 d` |
| device reference | at `A(succ)` | never verified | `A(succ) + 1 d` |

The 7-day margin covers instances that stay on the old kid after `A(succ)` because they never loaded the
new one. That is a refresh failure lasting longer than the staging lead of section 3.3, in a Lambda
execution environment, which is recycled every few hours anyway. It also covers clock skew and the
`exp` second boundaries. With a 90-day ticket cadence, a ticket ring holds at most four kids: staged,
current, previous, and for the 7 days of the margin, the one before. The adapter's limit is 50 parameters
per type.

### 3.3 Order of steps, so that no request fails

For one key type, in one rotator run:

1. **Stage.** Generate 32 random bytes in the rotator's process (`crypto/rand`) and write them as
   `SecureString` with `--no-overwrite` semantics under the new kid, first `eu-central-1`, then
   `eu-west-1`. The activation time is at least the **lead** ahead: 3 days for scheduled runs, and at
   least 2 hours for a manual run (the first run, section 9). The value exists only in the rotator's memory
   and in the two HTTPS request bodies.
2. **Propagation, without action.** Every function in both regions loads the new kid on its next refresh,
   at most 10 minutes later, or at its next cold start. From then on it verifies the new kid but does not
   sign with it.
3. **Activation, without action.** At the activation time every instance in both regions switches to the
   new kid for issuing. No instance can meet a kid it does not know, because each one had the lead time
   to load it.
4. **Check** (challenge only, the only one visible from outside). In the first run after the activation,
   `POST /v1/challenge` through the edge must return a challenge with the new kid. Tickets and device
   references cannot be checked from outside without a real device; the relay's tests cover them, and a
   `degraded` or `unavailable` `/healthz` through the edge fails the run.
5. **Retire.** Once the time of section 3.2 has passed, delete the old parameter in both regions. Each
   instance drops it at its next successful refresh.

Invariants the planner enforces, each with a test:

- It never deletes the current kid, a staged kid that is already active, or the last active kid of a
  type.
- It never writes to an existing kid. A partly written kid is never completed: the same value cannot be
  produced again, and a second value under the same kid would split the regions.
- **Partial staging:** if a kid exists in only one region and its activation is more than 1 hour away,
  the run deletes it and stages a fresh kid. If its activation is less than 1 hour away or already past,
  the run changes nothing and alerts (section 6). With a 3-day lead, three daily runs get a chance to
  repair a partial write before it could matter.
- If the second region's write fails, the run deletes the first region's copy before it ends. This
  compensating step is retried, and a failure to undo it raises an alert.

### 3.4 Cadence

| Key type | Cadence (decision 2) | Reason |
| --- | --- | --- |
| ticket | 90 days | Same rhythm as the edge credential. It limits how long a silently leaked key is useful, while the ring stays small. |
| challenge | 90 days, same run as the ticket | Cheap. A leaked challenge key only helps against the five-minute freshness check, and App Attest still guards registration. |
| device reference | on demand only, `force: device-ref` (decision 1) | The contract says "only on compromise". A scheduled rotation changes every device's reference at its next renewal. |

### 3.5 Lambda and the two regions

- **Pick-up:** cold start, or the 10-minute refresh (`RELAY_KEY_REFRESH`). No redeploy, no restart, no
  TTL change.
- **Both regions** read their own copy of each parameter. The rotator writes both before any activation,
  and activation is a point in time, not a write, so the two regions switch together, give or take
  clock skew.
- **A failing refresh** keeps the last good ring. The instance then still verifies everything it had
  loaded and switches at activation if it had loaded the new kid. Its `/healthz` is `degraded`, so the
  edge's `/healthz` and the rotator see it.

## 4. Edge credential

### 4.1 Two changes to the Worker that make the swap atomic and observable

1. **One secret instead of two.** Updating `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` with two API
   calls leaves a window in which the Worker has the new id with the old secret, and every signed call
   fails. The Worker gets a new secret, `AWS_CREDENTIALS`: a JSON object
   `{"access_key_id": "...", "secret_access_key": "..."}`. It takes precedence over the pair, and the pair
   is still read when it is absent, which keeps the migration safe. The rotator writes only
   `AWS_CREDENTIALS`, in one call. After the first successful rotation it deletes the legacy pair.
2. **A credential fingerprint in the edge `/healthz`:** `"credential": "<first 8 characters of
   b64(SHA-256(access key id))>"`. An access key id is an identifier, not a secret, and a truncated hash
   of it shows only which of the user's keys is in use. The rotator computes the same value for each key
   that `iam:ListAccessKeys` returns. It can therefore see which key the Worker signs with, without
   reading a secret, and every state of the state machine below is observable. This also settles the
   open `/healthz` shape question of ADR 0001, section 12, for this member: it belongs to the Worker's
   own body. Decision 6 makes it public.

### 4.2 The state machine (one daily run; every state is re-entrant)

Observations: the edge user's keys (id, status, creation time), the fingerprint and status of the edge's
`/healthz`, the age of the key in use, and the Cloudflare token's expiry
(`GET /user/tokens/verify`).

| Observed | Action |
| --- | --- |
| 1 active key, in use, younger than the cadence | nothing (warn when the Cloudflare token expires within 30 days, alert within 14 days) |
| 1 active key, in use, at or past the cadence, or `force` | **phase A** |
| 2 keys, the newer one in use, the newer one at least 24 h old | **phase B** |
| 2 keys, the newer one in use, younger than 24 h | nothing (soak) |
| 2 keys, the **older** one in use | a phase A died before the swap: the newer key's secret is gone and it was never used. Delete the newer key, then decide again. |
| fingerprint matches no key, `/healthz` not `ok`, a key in use that is inactive, or anything else | change nothing, alert |

**Phase A, the swap** (in order; each step only after the one before it succeeded):

1. `iam:CreateAccessKey` for the edge user. The id and the secret are masked at once.
2. **Direct proof:** with the new key, sign `GET /healthz` to all four function URLs (register and push,
   both regions). Retry for up to 2 minutes, because IAM is eventually consistent. Expect 2xx and never
   403. *Failure:* delete the new key and alert. The Worker was not touched.
3. `PUT` the Worker secret `AWS_CREDENTIALS` (one Cloudflare API call).
4. **Proof through the edge:** poll the edge's `/healthz` until `credential` is the new fingerprint and
   `status` is `ok` (up to 5 minutes). Then send one `POST /v1/challenge` (register path) and one probe
   envelope (push path): a well-formed envelope signed by a throw-away Ed25519 server key created for
   this run, with a ticket of valid syntax that the relay cannot open. The expected answer is the typed
   result `ticket_invalid`. It proves that the push function URL accepted the Worker's signature; a 403
   at the URL would surface as `unavailable`. *Failure:* roll the Worker back to its previous version
   (Cloudflare deployments API; that version still carries the old key, which is still active), check
   the old fingerprint on `/healthz`, delete the new key, and alert.
5. Stop. The old key stays **active** through the soak.

**Phase B, retiring the old key:**

1. The old key's `LastUsedDate` (`iam:GetAccessKeyLastUsed`) must not be later than the new key's
   creation time plus 1 hour. A later date means some Cloudflare location still signs with the old key:
   change nothing and alert.
2. `iam:UpdateAccessKey` the old key to `Inactive`. This step is reversible.
3. Wait 2 minutes, then repeat the edge proof of phase A, step 4. *Failure:* reactivate the old key at
   once and alert.
4. `iam:DeleteAccessKey` the old key. Delete the legacy `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`
   Worker secrets if they still exist.

At no point is the edge left without a working key: the Worker is switched only to a key that was proven
against every function URL, and the old key stays active until the Worker is proven to sign with the new
one, everywhere the runner can see, plus 24 hours.

### 4.3 Least privilege: the rotation role

A **new role per app**, `push-relay-<app>-rotate`, created by the account baseline (`infra/bootstrap`,
applied by the owner). The deploy role cannot create it: its boundary policies do not allow access-key
actions, and that is intended. The trust is the deploy role's pattern with a different environment:

```
token.actions.githubusercontent.com:aud = sts.amazonaws.com
token.actions.githubusercontent.com:sub = repo:OWNER@OWNER_ID/REPO@REPO_ID:environment:rotation-<app>
```

Inline policy (the exact actions; `ACCOUNT` and `APP` filled in by the module):

| Sid | Actions | Resource |
| --- | --- | --- |
| EdgeUserKeysOnly | `iam:ListAccessKeys`, `iam:CreateAccessKey`, `iam:UpdateAccessKey`, `iam:DeleteAccessKey`, `iam:GetAccessKeyLastUsed` | `arn:aws:iam::ACCOUNT:user/push-relay-APP-edge` |
| ListKeyMetadata | `ssm:DescribeParameters` (metadata only, never values; no resource-level support) | `*` |
| StageAndRetireRelayKeys | `ssm:PutParameter`, `ssm:DeleteParameter`, `ssm:AddTagsToResource` | `arn:aws:ssm:{eu-central-1,eu-west-1}:ACCOUNT:parameter/push-relay/APP/{ticket,challenge,device-ref}/*` |
| ReadFunctionUrls | `lambda:GetFunctionUrlConfig` | `arn:aws:lambda:{both regions}:ACCOUNT:function:push-relay-APP-*` |
| Alert | `sns:Publish` | `arn:aws:sns:eu-central-1:ACCOUNT:push-relay-APP-alarms` |
| **Deny** NoOverwrite | `ssm:PutParameter` when `ssm:Overwrite` is `true` | the key paths above |
| **Deny** NoKeyReads | `ssm:GetParameter*`, `ssm:GetParametersByPath`, `ssm:GetParameterHistory`, `kms:Decrypt` | `*` |
| **Deny** NoApnsKeys | `ssm:*` | `arn:aws:ssm:*:ACCOUNT:parameter/push-relay/APP/apns-*` |

The role can **write** relay keys but never **read** one. It can touch the access keys of exactly one
user, and nothing else in IAM. The baseline also adds this role to the deploy role's explicit
"do not change" denies, the same way the deploy role protects itself. Otherwise the deploy role's
`InspectAndRemoveOwnRolesAndUsers` statement (`role/push-relay-*`) would cover it.

Not verified, to check in the first run: that `PutParameter` of a `SecureString` under the AWS-managed
key `alias/aws/ssm` needs no identity-policy `kms:Encrypt` (that key's policy grants use through SSM to
the account). If it does, add `kms:Encrypt` with `kms:ViaService` and
`kms:EncryptionContext:PARAMETER_ARN` limited to the three paths. Also not verified: that the
`ssm:Overwrite` condition key is evaluated as documented. The planner never overwrites anyway.

### 4.4 The Cloudflare API token

| Setting | Value |
| --- | --- |
| Type | Custom token, owned by the owner's Cloudflare user |
| Permissions | **Account, Workers Scripts, Edit**. Nothing else: no zone, DNS, WAF or account settings permission. |
| Account resources | Include: only the account that holds `push-relay-edge-<app>` |
| Client IP filtering | none. GitHub-hosted runners have no stable address range small enough to list. Self-hosted runners would be needed for that, which is out of scope. |
| TTL | an end date 12 months out (decision 5). The rotator warns 30 days before it and alerts from 14 days before it (decision 5). |

Limit, stated plainly: Cloudflare's token permissions stop at the account. *Workers Scripts Edit* can
change **any** Worker in that account, its code included, not only this Worker's secret. A leaked token
could deploy Worker code that sees envelopes in transit: ciphertext, tickets and metadata, never alert
content. Mitigations: the token exists only in the `rotation-<app>` environment, which only workflows
from `main` can use. Only the one step that calls Cloudflare receives it. The account holds nothing else
of value. Moving the edge to a Cloudflare account of its own would shrink the blast radius further, and
is noted as an option rather than proposed.

### 4.5 Rollback

| Where it fails | State left | Rollback |
| --- | --- | --- |
| Phase A, steps 1–2 | Worker unchanged, new key unused | Delete the new key (automatic) |
| Phase A, step 3 (API error) | the Worker has the old or the new secret | Step 4 decides. With the old fingerprint, delete the new key. With the new one, continue. |
| Phase A, step 4 | the Worker has the new key, which the edge does not confirm | Roll back to the previous Worker version, confirm the old fingerprint, delete the new key (automatic) |
| Phase B, step 3 | the old key is inactive and the edge fails | Reactivate the old key (automatic, seconds) |
| Anything else | unchanged | Alert. The owner follows `docs/ops/cloudflare-setup.md`, section 6, by hand. |

Verified on 2026-12-02 in a live rotation test: a rollback to the previous Worker version restores the
previous secret values, that is, secrets belong to a version. A later deploy (or a rollback forward)
brings the newer value back. This is why the rollback of phase A is only valid while the old key is
active. After phase B has deleted it, a rollback to a deployment that carries the old key breaks the
edge, so recovery there goes forward (redeploy, put the secret again), never back.

## 5. Workflow and tool

- **Workflow** `.github/workflows/rotate-keys.yml`: `schedule` (daily, 03:17 UTC) and
  `workflow_dispatch` with the inputs `app`, `scope` (`edge`, `relay`, `all`), `dry_run` (default
  **true**), `force` (`none`, `edge`, `ticket`, `challenge`, `device-ref`) and `lead_hours` (minimum 2,
  above the 1-hour repair window of section 3.3; scheduled runs use 72).
- A scheduled run acts only when the repository variable `ROTATION_SCHEDULE_ENABLED` is `true`. It stays
  `false` until the first run is done (section 9). The apps come from `ROTATION_APPS` (a JSON list), one
  matrix job per app, in the environment `rotation-<app>`.
- `concurrency: rotate-<app>`, never cancelled. `permissions: id-token: write, contents: read`.
  `step-security/harden-runner` with `egress-policy: block` and an allow-list: the regional STS, SSM and
  Lambda endpoints, `iam.amazonaws.com`, `sns.eu-central-1.amazonaws.com`, `api.cloudflare.com`, the
  edge host, the four function URL hosts and the Go module proxy.
- As built (PR 5): a `prepare` job turns the trigger into the app list (a manual run: the `app` input; a
  scheduled run: `ROTATION_APPS`, and nothing at all while `ROTATION_SCHEDULE_ENABLED` is not `true`). The
  `rotate` job then checks every input, variable and secret it needs **before** the OIDC login, so a run
  that is not set up fails with nothing done. It warns in the summary when the last commit on `main` is
  older than 45 days (section 6, stale schedule). The `if: failure()` alert step runs only for runs that
  act, not for dry runs, and only after the AWS login succeeded. `tools/rotateworkflow` tests the file:
  no `upload-artifact`, no shell trace, no `--debug`, no `GITHUB_ENV`, only pinned actions.
- **Tool** `cmd/rotate` in Go, built in the job. It uses no AWS SDK: the SigV4 signer moves from
  `internal/adapters/ssmkeys/internal/sigv4` to a shared internal package. The layers follow the
  repository's architecture:
  - `internal/rotation`: the pure planner. It turns observed state and the time into a list of actions
    and has no I/O.
  - Ports: IAM keys, SSM metadata and write, Cloudflare secret and deployments, edge probe, alert, clock,
    randomness.
  - Adapters for each port; `cmd/rotate` wires them.
  - Table tests cover every row of sections 3.3 and 4.2 and every rollback of 4.5, against fakes.

## 6. Failure handling

- **Never without a working key:** sections 4.2 and 4.5. Every mutating step comes after a proof and has
  a compensating step.
- **Idempotent and safe to re-run:** each run derives its state from AWS and the edge only. It keeps no
  state file and no marker, and the planner is a function of what it observes. Running it twice in a
  row gives the same actions or none. Writes use no-overwrite, and a delete of something already gone
  counts as success.
- **Alerts:** a failed run fails the job, so GitHub notifies about the failed workflow. A final
  `if: failure()` step also publishes a fixed text without details ("key rotation for APP failed in
  run RUN_URL") to the existing alarm topic `push-relay-<app>-alarms` in `eu-central-1`, when that topic
  exists (it does once `ALARM_EMAIL` is set). States that need a person ("change nothing, alert") end
  the job as failed for the same reason.
- **Stale schedule:** GitHub turns off scheduled workflows in a public repository after 60 days without
  repository activity. Every run also fails, and so alerts, when the edge key in use is older than the
  cadence plus 14 days. That catches a schedule that came back late, but not one that never comes back
  (decision 8: a 100-day calendar reminder is the backstop for that case).

## 7. Security

- **No secret in a log.** The repository and its Actions logs are public. The tool writes no key value,
  access key id or secret, Cloudflare token, or API response body. Errors name the step and an error
  code, never a value. Access key ids are masked (`::add-mask::`) as soon as they are read and shown only
  as fingerprints. No step runs with `set -x` or `--debug`. Kids and activation times may be printed:
  they are public anyway, inside every ticket and challenge.
- **No secret on disk or in the environment.** Relay keys come from `crypto/rand` in the tool's memory
  and go straight into the two `PutParameter` request bodies. The new edge secret goes from the
  `CreateAccessKey` response straight into the Cloudflare request body. Neither is written to a file,
  `$GITHUB_ENV` or `$GITHUB_OUTPUT`. The tool zeroes its buffers after use, as `ssmkeys` does, with the
  same limits of Go.
- **No keys in plan artifacts.** The rotation runs no OpenTofu and uploads no artifact; a test of the
  workflow file fails on any `upload-artifact` step. The rotation role is created by the baseline as a
  role, and no `aws_iam_access_key` resource exists anywhere, so no state holds a key (ADR 0001,
  section 4).
- **Dry run.** `dry_run: true` (the default for manual runs) makes only the read-only calls, then writes
  the planned actions to the job summary: kids, activation times and fingerprints, no values. The
  mutating adapters are replaced by recorders, so a dry run cannot mutate, by construction.
- **Separation:** the deploy role still cannot create access keys or read keys. The rotation role cannot
  deploy, read keys or touch APNs keys. Neither role can change the other.

## 8. What the owner sets up (instructions; the owner does every Cloudflare and AWS step)

The concrete, current form of steps 1 to 3 is `docs/ops/aws-setup.md`, section 9, which also lists the
first observed run. This section stays as the overview.

Do these only after the implementation pull requests of section 10 are merged and PRs 1 and 2 are
deployed.

1. **AWS: re-apply the bootstrap**, as in `docs/ops/aws-setup.md`, section 3, "Adding permissions
   later". In the bootstrap tfvars file outside the repository, add:

   ```hcl
   rotation_apps = ["studyatrium"]
   ```

   Read the plan: it should only add `aws_iam_role.rotate["studyatrium"]` and its inline policy, and
   change `aws_iam_role_policy.deploy` (the new deny on the rotation role). Note the output
   `rotation_role_arns`.
2. **Cloudflare: create the API token** under My Profile, API Tokens, Create Custom Token:
   - name `push-relay-rotate-studyatrium`;
   - permission: Account, *Workers Scripts*, *Edit*;
   - account resources: Include, the one account of the Worker;
   - client IP filtering: none;
   - TTL: end date 12 months from today (decision 5).

   Copy the token once. It is shown only at creation.
3. **GitHub: the environment and its values.** Run this as the repository owner:

   ```sh
   gh api -X PUT repos/lukislp/push-relay/environments/rotation-studyatrium --input - <<'JSON'
   { "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
   JSON
   gh api -X POST repos/lukislp/push-relay/environments/rotation-studyatrium/deployment-branch-policies \
     -f name=main -f type=branch

   gh variable set AWS_ROTATION_ROLE_ARN --env rotation-studyatrium --body "<rotation_role_arns[studyatrium]>"
   gh variable set CLOUDFLARE_ACCOUNT_ID --env rotation-studyatrium --body "<Cloudflare account id>"
   gh variable set EDGE_WORKER_NAME      --env rotation-studyatrium --body "push-relay-edge-studyatrium"
   gh variable set EDGE_HOST             --env rotation-studyatrium --body "<push host, for example push.example.org>"
   # Prompts for the value; it never enters the shell history.
   gh secret set CLOUDFLARE_API_TOKEN    --env rotation-studyatrium

   gh variable set ROTATION_APPS             --body '["studyatrium"]'
   gh variable set ROTATION_SCHEDULE_ENABLED --body false
   ```

   The environment gets no required reviewer (decision 3).
4. **Alarm topic:** rotation alerts reach e-mail only when `ALARM_EMAIL` is set and both SNS
   subscriptions are confirmed (`docs/ops/aws-setup.md`, section 6). Otherwise only the GitHub failure
   notification arrives.
5. **Edge:** deploy the Worker with PR 2's code by hand, as today (`docs/ops/cloudflare-setup.md`), and
   check that `/healthz` shows a `credential` member.
6. **Relay:** run *Deploy infra* with PR 1's code. Nothing about the keys changes, because `20261130-1`
   is already active under the new rule.

## 9. The first run: a planned key-rotation exercise with the owner

The first real run is a planned exercise, done together with the owner and watched live. Proposed
script (each run is a manual `workflow_dispatch` of *Rotate keys* from `main`; `dry_run` first):

1. `dry_run: true`, `scope: all`, `force: edge` and `force: ticket` in turn. Read the job summaries
   together and check the planned actions, and that the log shows no value.
2. **Edge, phase A, for real** (`force: edge`). Watch the edge's `/healthz` fingerprint change. Then
   **test the rollback on purpose**: with the new key confirmed and the old key still active, the owner
   rolls the Worker back to the previous version in the dashboard. This settles the "not verified" point
   of section 4.5: does the fingerprint return to the old key? Then roll forward again.
3. **Relay, staging for real** (`force: challenge`, `lead_hours: 2`). Check in the SSM console (names
   only) that the kid exists in both regions. After the activation hour, rerun: the step 4 check of
   section 3.3 must see the new challenge kid through the edge. The run the next day retires the old
   challenge kid.
4. **Ticket** follows on the schedule, or by `force`, once 1 to 3 have passed. The **device reference**
   key rotates only on demand (decision 1). A run with `force: device-ref` in the exercise is optional.
5. **Edge, phase B,** in the next day's run, dispatched by hand and with the owner present.
6. Record the results, including the "not verified" points of sections 4.3 and 4.5, in the PR of
   section 10, step 5. Then set `ROTATION_SCHEDULE_ENABLED=true`.

## 10. Phased implementation plan

| PR | Content | Depends on |
| --- | --- | --- |
| 1 | **relay:** activation-aware `CurrentKID(keys, now)` and time-aware `KeyRing.CurrentKID`. Tests: staging, both regions, an instance with a failing refresh, legacy kids, no active kid. Contract README, section 2, and ADR 0001, section 4: overlap windows of section 3.2. `docs/ops/aws-setup.md`, section 4: the kid convention and the retire times. | - |
| 2 | **edge:** the `AWS_CREDENTIALS` secret with the fallback to the pair; the `credential` fingerprint in `/healthz`. Tests: precedence, malformed JSON named without its value, fingerprint vector. `docs/ops/cloudflare-setup.md`, section 4. | - |
| 3 | **infra:** `aws-account-baseline` gets the `rotation_apps` variable, one rotation role per app with the policy of section 4.3, the deploy role's deny on these roles, and the `rotation_role_arns` output. `tftest` checks that the role touches one user only, three key types only, cannot read keys and has no `apns-*` access. | - |
| 4 | **tool:** `cmd/rotate`, `internal/rotation` (planner), ports, adapters, shared SigV4. Dry run by default. Table tests for every state and rollback. No workflow yet. | 1, 2 (formats) |
| 5 | **workflow:** `rotate-keys.yml` (dispatch, plus a schedule behind `ROTATION_SCHEDULE_ENABLED`), a test that refuses `upload-artifact`, `set -x` and `--debug` in it, and a new runbook `docs/ops/key-rotation.md`. The manual sections become "fallback by hand". | 3, 4 |
| - | **Owner:** section 8, then the exercise of section 9, then `ROTATION_SCHEDULE_ENABLED=true`. | 1–5 deployed |

Each PR stands alone and ships green. Nothing rotates until the owner has done section 8 and dispatched
the first run.

## 11. Alternatives considered

| Alternative | Why not |
| --- | --- |
| **AWS Secrets Manager with managed rotation** | About 0.40 USD per secret and month, and a replica in the second region counts again: 3 key types × 2 regions plus the edge credential is over the 1 USD budget. It is also on the list of services the project does not enable (`infra/scripts/check-forbidden.sh`). It needs a rotation Lambda anyway, and it does not solve the Cloudflare side. |
| **A rotator Lambda** (EventBridge Scheduler plus Lambda) | It would run without GitHub, and the cost would fit the free tier. But it puts the Cloudflare token and the access-key powers into the account that also holds the edge user. It needs a new function with powers that the execution boundary deliberately forbids, and its logs are denied, so a run cannot be watched. GitHub OIDC is the pattern that exists and is reviewed. To be reconsidered if the GitHub schedule proves unreliable (decision 8). |
| **No static edge key: IAM Roles Anywhere** | It exchanges an X.509 client certificate for short-lived credentials, so the Worker would hold a private key and a certificate instead of an access key. That is still a long-lived secret with its own expiry and rotation. A private CA through ACM PCA costs hundreds of USD a month; a self-run CA is free but becomes one more thing to rotate. |
| **No static edge key: OIDC federation from the Worker** | Cloudflare Workers get no platform-issued identity token that AWS STS could trust. A token the Worker signs itself needs a signing key in the Worker: a static secret again. |
| **No static edge key: function URLs with `NONE` auth and a shared HMAC header** | ADR 0001, section 10, requires that an unsigned call is refused before the function runs (cost, abuse). With `NONE` every call would invoke the function. |
| **Access key managed by OpenTofu** (`aws_iam_access_key`) | The secret would be in the state and in the plan (ADR 0001, section 4). |
| **Staging through a second SSM path** (`.../next/`) instead of a time in the kid | It needs a second read, a new IAM path and a promotion step, which is one more partial-failure case. A time in the kid needs no IAM change, and activation becomes a point in time, not a write. |
| **KMS HMAC keys or KMS-derived keys** | A customer-managed key costs about 1 USD a month, and the project has no customer-managed keys by decision. |

## 12. Decisions (owner, 2026-12-02)

The proposal listed ten open questions. The owner accepted every recommended answer on 2026-12-02:

1. **Device reference key: on demand only.** It rotates only through `force: device-ref`, for example
   after a suspected compromise, and never on the schedule. The contract's "only on compromise" stays
   unchanged.
2. **Cadence: 90 days** for the edge key, the ticket key and the challenge key, all in the same week.
3. **No required reviewer** on the `rotation-<app>` environment. Deployments come from `main` only, and
   manual runs default to a dry run.
4. **The old edge key is deleted after the 24-hour soak** (phase B, with the `LastUsedDate` check), not in
   the run that swaps the secret.
5. **The Cloudflare token expires after 12 months**, and the rotator warns 30 days ahead. No IP filter.
   Owner decision 2026-12-02: from 14 days before the end date the rotator **alerts** instead of
   warning (the run exits 1, so SNS and GitHub's failure mail fire). The token still works then, so
   the alert does not hold the rotation; only an expired or inactive token does.
6. **The public edge `/healthz` shows the 8-character fingerprint** of the access key id in use.
7. **Alerts go to both** the SNS alarm topic (when `ALARM_EMAIL` is set) and GitHub's failure
   notification.
8. **Stale schedule:** the check on the next run (key older than the cadence plus 14 days) stays, and the
   owner keeps one calendar reminder at 100 days as the backstop. If the schedule ever lapses, the
   trigger moves to a rotator Lambda (section 11).
9. **Ticket kids retire 97 days** after their successor activates (90 days plus a 7-day margin).
10. **New kids use hour granularity** (`YYYYMMDDHH-n`). The existing day form keeps working.

## Consequences

- Rotation is no longer a reminder in someone's calendar. It is a daily, observable, re-runnable job
  that changes nothing until a check says it may.
- The relay gains one rule (the activation time in the kid) and one test matrix. The Worker gains one
  secret format and one `/healthz` member.
- One more OIDC role and one more Cloudflare token exist, each scoped as narrowly as its platform allows.
  The Cloudflare token can still edit any Worker in its account (section 4.4).
- The overlap rules in ADR 0001, the contract README and the runbook change to the windows of section
  3.2. The 30-day rule they replace would have broken renewals of expired tickets.
- The APNs key remains a manual, documented procedure.

## Amendment 2026-12-04: version guard, cancel handling, alert coverage, deploy-role boundary

Found by the audit of 2026-12-03/04 (findings F-04 to F-08). Nothing above changes in intent; these
sections are refined as follows.

- **Section 4.2 and 4.5, the deployed version (F-05, F-06).** Storing the credential and deleting a secret
  build on the Worker's latest version and deploy it. Phase A and phase B therefore change nothing, and
  every run alerts, while the version the edge serves is not the latest one (a rollback). Phase A reads the
  deployment again right before it creates a key. The alert of a rolled-back phase A says that the latest
  version still holds the deleted key and that nobody should deploy by hand. Clearing it is manual: put a
  working credential again, then deploy the intended version (`docs/ops/cloudflare-setup.md`, section 4).
  This trades a stuck rotation, loudly, for a silent return of an old credential or of unreviewed code.
- **Section 5, the process (F-07).** The workflow `exec`s the tool, so the runner's SIGINT (then SIGTERM
  after about 7.5 seconds, then a kill after about 2.5 more) reaches it. The tool stops on both. A stop
  never leaves a relay kid in one region (the undo ignores the cancel); phase A, from the swap on, ends its
  work after five seconds and the run gives its lock back, so the next run decides again. A tool that is
  killed anyway leaves the lock; the stale-lock alert now says what may be half done and by when to act.
- **Section 6, alerts (F-08).** SNS alerts now also cover a cancelled run and a timeout after the AWS login
  (text "was cancelled"). An end before the login cannot reach SNS and relies on GitHub's failure mail,
  and a step makes that visible in the run. The 60-day schedule shutdown and a schedule that never starts
  are caught by an optional heartbeat to an external monitor (about 36 hours without a ping), which costs
  nothing on AWS. The 100-day calendar reminder stays as the last backstop. Relay keys still have no age
  alert (a known gap).
- **Section 4.3 and the deploy role (F-04).** The execution boundary allows `ssm:GetParametersByPath` only
  with `lambda:SourceFunctionArn` of a `PREFIX-*` function, and the deploy role can neither rewrite a trust
  policy nor pass the deploy or rotation roles to a function. A role created with a foreign trust policy
  therefore reads no key. The rotation role's own powers are unchanged. Whoever can deploy function code
  still reaches the keys, as `docs/ops/aws-setup.md` says.
