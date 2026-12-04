# Cloudflare setup of the edge worker

Runbook for the owner. It covers one app; a second app repeats it with its own values (last section).
Nothing here is automated by this repository: the Worker is deployed by hand, and no deploy
workflow exists. The code is in `edge/`; the design is in ADR 0001 sections 6, 8, 9 and 10.

What the Worker is and is not: a public entry in front of the relay. It limits traffic, checks the
envelope signature (and the strict structure the signature is read from, section 9) so that limits
cannot be abused, signs the call to the relay's function URL and
fails over between the two regions. It is never trusted for authorisation: the relay verifies
everything again. Its code stores nothing (no KV, Durable Object, D1, R2, Analytics Engine, Queue)
and writes no log, and its configuration switches Workers Logs, Logpush and tail consumers off.
Cloudflare itself keeps two things the code cannot prevent: the counters of the Rate Limiting
binding (keyed by a keyed hash, section 4) and, for requests the WAF rule of section 3 blocks,
security events with the client IP (section 7).

## 0. What you need

- A Cloudflare account on the Free plan and the app's domain as a zone in it (for example
  `example.test`; the worker answers on `push.example.test`).
- The two function URL origins per region (the relay's `register` and `push` functions, from the
  OpenTofu outputs), the region names, and the IAM user's access key for this app's worker
  (ADR 0001 section 10).
- Node 24 and pnpm (`edge/.node-version`, `packageManager` in `edge/package.json`), and
  `wrangler login` on the machine that deploys.

## 1. The per-app configuration file

The repository holds `edge/wrangler.json` as a template with placeholder values
(`example-app`, `*.example.invalid`). It must stay a template: no real origin, account id or key is
committed. Make the real configuration next to it and keep it out of the repository (or in your
private infrastructure repository):

```
cp edge/wrangler.json edge/wrangler.<app>.json
```

Change these fields and nothing else:

| Field | Value |
| --- | --- |
| `name` | `push-relay-edge-<app>`, unique in the account. |
| `vars.APP_CONFIG.app_id` | The app id of the relay profile. |
| `vars.APP_CONFIG.regions` | Exactly two entries, primary first: region name (`eu-central-1`), `register_origin`, `push_origin` (https origins, no path). |
| `vars.APP_CONFIG.limit_periods` | One window per limiter, 10 or 60 seconds. Must equal the `period` of the matching `ratelimits` entry (a test pins the template; check your copy by eye). `ip_public` is optional and defaults to `ip`. |
| `vars.APP_CONFIG.deny_list` | `server_id` values, section 5. |
| `vars.APP_CONFIG.forward_headers` | Headers that may reach the relay. Default `content-type`, `relay-signature`. The configuration refuses client-identifying names. |
| `ratelimits[*].namespace_id` | Five positive integers (four if you leave out `RL_IP_PUBLIC`), unique per limiter in the account. Use a different set for each app. |
| `ratelimits` entry `RL_IP_PUBLIC` | Optional second per-address limiter for the routes that need no signed envelope (`/v1/challenge`, `/v1/register`, `/v1/apps/<app>`, `/healthz`), never for `/v1/push`. Set it far below `RL_IP`: a device registers once in a while, so a few requests a minute are enough (the template has 10 a minute). Without the binding the Worker works as before and these routes share `RL_IP` with the pushes. See section 8 for why it exists. |
| `ratelimits[*].simple` | `limit` per `period` per Cloudflare location. The per-server limits carry the numbers of the app's profile (`limits` in `profiles/<app>.json`). **The per-IP limit is checked first, for every request, a signed push included**, and a server sends all its pushes from one address: set `RL_IP` clearly above the sum of the per-server limits, or it becomes the real limit of a server (for the first app: 600 a minute per IP, 60 `normal` and 300 `time_sensitive` per server). |
| `routes` | Add `"routes": [{ "pattern": "push.example.test/*", "zone_name": "example.test" }]`. |

`workers_dev` and `preview_urls` stay `false`, `observability` stays exactly `{ "enabled": false }`,
`logpush` stays `false` and no `tail_consumers` is added (Cloudflare turns observability on by default
for new Workers, so the template says it outright). Section 7 has the command that checks your copy.

Check the file bundles without uploading anything:

```
cd edge
pnpm install --frozen-lockfile
pnpm exec wrangler deploy --dry-run -c wrangler.<app>.json
```

The Worker validates its configuration on the first request of every isolate. A wrong value does
not half-work: the request fails with an error that names every problem (visible in the dashboard's
error list and in `wrangler tail`; it contains no request data).

## 2. The route and the failure mode

1. DNS: in the zone, create `push` as a proxied (orange cloud) record. The target is never used
   because the Worker answers every request; use a placeholder such as `AAAA 100::`.
2. Deploy once: `pnpm exec wrangler deploy -c wrangler.<app>.json`. This attaches the route from
   the configuration.
3. Set the route to **fail closed**: dashboard, Workers & Pages, the Worker, Settings, Domains &
   Routes, the route, Failure mode, "Fail closed".

Why: on the Free plan the Worker has 100,000 requests a day. Over the limit, Cloudflare returns
error 1027 ("fail closed") or, with "fail open", skips the Worker and sends the request to the
origin. Here there is no origin worth reaching, and the abuse limits live in the Worker, so a
request must never bypass it. Servers then see an error that is not a typed result and must treat
it like `unavailable`.

## 3. A WAF rate limiting rule in front of the Worker

The Worker's own limit (the Rate Limiting binding) is per Cloudflare location and eventually
consistent, so it is approximate ("about 60 a minute", never "60"). A zone rate limiting rule is the
second layer, and it runs before the Worker where a request costs nothing against the Worker's
daily budget.

The Free plan allows one rate limiting rule, counted per IP, with a 10 second window and a 10
second block. Create it under Security, WAF, Rate limiting rules:

- When: `http.host eq "push.example.test"`
- Characteristic: IP
- Requests: at least the per-IP limit of the Worker, as a 10 second share with room for a burst (for
  the first app: 100 in 10 seconds). A lower number caps a server below its per-server limits, because
  a server sends from one address.
- Action: Block, for 10 seconds

The rule editor of the Free plan may not offer "Hostname" in its field list; "Edit expression" accepts
`(http.host eq "push.example.test")`.

The two layers do different jobs. The WAF rule is a coarse flood guard and cheap. The binding
inside the Worker counts per app and per verified server and answers with the relay's
`rate_limited` result and a retry time, which the WAF rule cannot do.

The Worker counts an IPv4 address as itself and an IPv6 address as its /64 (an IPv4-mapped IPv6
address as the IPv4 address inside it), because one subscriber is handed a whole /64 and could
otherwise take a fresh bucket with every request. Whether the WAF rule above also aggregates IPv6
addresses is Cloudflare's behaviour and only visible in the dashboard: read the rule's documentation
for the "IP" characteristic and, if it counts single addresses, treat the Worker's counter as the only
IPv6 limit.

### 3.1 A second WAF rule: nothing but the five calls of the contract

A custom rule (Security, WAF, Custom rules; the Free plan has five) that blocks every request which
is not one of the five calls the Worker serves stops scanners and junk before they reach the Worker,
so they never spend the daily budget of section 8. Blocked requests are not Worker requests. The rule
is optional and lives only in the dashboard, so no test sees it:

- When (Edit expression), with your host and app id:

  ```
  (http.host eq "push.example.test") and not (
    (http.request.method eq "POST" and http.request.uri.path in {"/v1/challenge" "/v1/register" "/v1/push"})
    or (http.request.method eq "GET" and http.request.uri.path in {"/healthz" "/v1/apps/example-app"})
  )
  ```

- Action: Block.

It does not stop a caller who sends valid-looking calls at a rate the rate limiting rule allows;
section 8 says what is left of that risk.

## 4. Secrets without shell history

The worker needs the signing credential, as `AWS_CREDENTIALS` (see below) or, during the transition, as
the legacy pair `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN` only with the pair,
if you use temporary credentials), and `RATE_LIMIT_KEY_SECRET`. Never put a value on a command line or in
a pipe from `echo`: both land in shell history or process lists.

```
pnpm exec wrangler secret put AWS_CREDENTIALS -c wrangler.<app>.json
pnpm exec wrangler secret put RATE_LIMIT_KEY_SECRET -c wrangler.<app>.json
```

**`AWS_CREDENTIALS`** holds the access key id and the secret access key of the edge user in one value
(ADR 0002 section 4.1), so that a rotation swaps both with one call and the Worker never has a new id
with the old secret. The value is one JSON object:

```json
{"access_key_id": "AKIA...", "secret_access_key": "..."}
```

- Exactly these two members, no others, none repeated. The id must look like an access key id
  (16 to 128 characters of `A-Z` and `0-9`) and the secret must be at least 16 characters.
- **It wins over the legacy pair** whenever it is set. **The pair is read only while it is not set**, which
  keeps the switch safe.
- **A malformed value fails closed.** The first request of the isolate throws a `ConfigError` that says
  `secret AWS_CREDENTIALS is malformed` and why in general terms (never the value), and no request is served
  or forwarded. The Worker does not fall back to the legacy pair behind a broken combined secret: that
  would sign with a key the rotation is about to delete, unnoticed. `AWS_SESSION_TOKEN` must not be set
  together with it.
- Wrangler prompts for the value and does not echo it: paste the one-line JSON from your password manager.
  To avoid typing it at all, hand a freshly created key straight over, the way `aws-setup.md` section 7 does:
  `jq -c '{access_key_id: .AccessKey.AccessKeyId, secret_access_key: .AccessKey.SecretAccessKey}' "$f" | pnpm exec wrangler secret put AWS_CREDENTIALS -c wrangler.<app>.json`.

**Switching an existing deployment to the combined secret** (you deploy by hand; there is no deploy job).
The order matters, because the code that reads `AWS_CREDENTIALS` and the code that does not must both keep
working at every step:

1. **Set the secret first**, with the key the Worker uses today or a new one:
   `pnpm exec wrangler secret put AWS_CREDENTIALS -c wrangler.<app>.json`. The code deployed now ignores it
   and keeps signing with the pair, so nothing changes yet.
2. **Deploy the new code**: `pnpm exec wrangler deploy -c wrangler.<app>.json`. It reads `AWS_CREDENTIALS`
   and ignores the pair.
3. **Check** `https://push.example.test/healthz`: both regions `ok`, and a `credential` member that equals the
   fingerprint of the id you put into `AWS_CREDENTIALS`. Make the fingerprint from the access key id
   (the id is public, not a secret): `printf %s "AKIA..." | openssl dgst -sha256 -binary | basenc --base64url | cut -c1-8`.
   Without a `credential` member the new code is not live yet. Push once from the test server.
4. **Only then delete the old secrets**, which the code no longer reads:
   `pnpm exec wrangler secret delete AWS_ACCESS_KEY_ID -c wrangler.<app>.json`, then the same for
   `AWS_SECRET_ACCESS_KEY` and, if you ever set it, `AWS_SESSION_TOKEN`. Deleting them before step 2 makes the
   old code fail closed. Check the names with `wrangler secret list`.
5. If step 1 used a **new** key, delete the old access key in AWS afterwards (section 6, step 4).

If something goes wrong after step 2, the legacy pair is still set until step 4, so putting the previous code
back with `wrangler deploy` from the previous commit works again. `wrangler rollback` works too, but read the
paragraph below first: it restores secret values as well.

**Secrets are versioned with the Worker deployment.** Verified in a live rotation test on 2026-12-02:
`wrangler rollback` to an earlier deployment restored the earlier value of `AWS_CREDENTIALS` (`/healthz`
showed the earlier `credential` fingerprint again), and a later `wrangler deploy` (or a rollback forward)
brought the newer value back. So a rollback of the Worker can silently bring back an old credential:

- **Before the old AWS access key is deleted** (the rotation's phase B, or step 4 of section 6), a rollback
  is a valid fast undo. Check `credential` on `/healthz` afterwards.
- **After the old key is deleted**, never roll the Worker back past the current secret version. A rollback
  to a deployment that carries the deleted key makes every SigV4 call fail, and the edge answers with 5xx.
  Redeploy forward instead (`wrangler deploy`), and put the current secret again if `/healthz` shows a
  different `credential` than the key in use.
- Deleting the old key therefore also closes the way back to every deployment that still carries it.

The fingerprint is the first 8 characters of `base64url(SHA-256(access key id))`. It identifies which of the
user's access keys the Worker signs with and is not secret: it is public in `/healthz`. It is an unkeyed hash,
so it is not a way back to the secret, but it is not a way back to nothing either. An access key id is 20
characters, of which the first four are the prefix and the rest vary only in part; someone who knows the AWS
account id can narrow the id down and test a guess against the fingerprint, and a guessed account id can be
confirmed the same way. The fingerprint also shows the moment a key was replaced to anyone who polls it. The
secret is never an input, and an access key id alone opens nothing.

Owner decision of 2026-12-04: the AWS account id is treated as public. AWS does not count it as a secret. It
stays out of the repository and out of logs wherever that is easy (the workflows still mask it), but no
security property of the relay depends on it staying unknown, and nothing here is written on the assumption
that it does.

**`RATE_LIMIT_KEY_SECRET`** is the key of the hash behind every key the Worker gives the Rate
Limiting binding. Cloudflare documents that the key "can be any string" and advises against raw IP
addresses, and the binding's counters live at Cloudflare for a time it does not state. So the Worker
never hands over an address or a server id: the key is `HMAC-SHA-256(secret, domain NUL parts)`,
truncated to 128 bits (22 characters), where the domain is `ip` or `server`. Cloudflare sees only
those opaque keys.

- Generate a random value of at least 32 characters in your password manager (for example 32 random
  bytes as base64), and paste it at the prompt. One secret per app; do not reuse another secret.
- **Missing or shorter than 32 characters: the Worker fails closed.** Like a missing AWS secret, it is
  a deployment error: the first request of the isolate throws a `ConfigError` that names
  `RATE_LIMIT_KEY_SECRET`, and no request is served or forwarded. Nothing falls back to raw keys.
- **Rotating it only resets the counters.** Every key changes, so each IP and each server starts from
  an empty bucket for one window (10 or 60 seconds). No ticket, signature or stored state depends on
  it. Run `wrangler secret put RATE_LIMIT_KEY_SECRET` again to rotate; it is live with the next
  deployment version.
- **Deploy order for the first time:** set the secret first (`wrangler secret put` on an existing
  Worker creates a new version with it), then deploy the new code. Deploying the new code without the
  secret makes the Worker fail closed until you set it.

Wrangler prompts for the value and does not echo it. Copy it from the password manager and paste at
the prompt. Do not use `wrangler secret bulk` with a file unless the file lives on a memory-backed
location and is deleted straight after. Check the names, not the values:
`pnpm exec wrangler secret list -c wrangler.<app>.json`.

## 5. The deny list

A denied server is refused after its signature verified and before any per-server limiter or the relay
(the per-address limiters, like every request, have already counted it),
with HTTP 403 and no body (the contract has no typed result for a denial, so the Worker does not
invent one; a server reads it as no answer). It matters only for a server that signs correctly;
garbage is already refused.

1. Take the server's public key from the abusive envelope (`pub`, base64url) and compute its id:

   ```
   node -e "const c=require('crypto');console.log(c.createHash('sha256').update(Buffer.from(process.argv[1],'base64url')).digest('base64url'))" <pub>
   ```

   The result has 43 characters.
2. Add it to `vars.APP_CONFIG.deny_list` in `wrangler.<app>.json`.
3. `pnpm exec wrangler deploy -c wrangler.<app>.json`.

To lift a denial, remove the entry and deploy again. A ticket cannot be revoked (ADR 0001
section 5); the deny list stops a server from reaching the relay at all.

## 6. Rotating the AWS credential

ADR 0001 section 4 and ADR 0002 describe the automated rotation, which runs on a schedule (see
[rotation-tool.md](../rotation-tool.md)). This is the fallback by hand, with no downtime (an IAM user
can hold two access keys):

1. In AWS, create a second access key for this app's worker user.
2. `wrangler secret put AWS_CREDENTIALS` with the new id and secret in one value (section 4). One call
   changes both. The change is live with the next deployment version, within seconds. (A Worker that still
   uses the legacy pair needs the switch of section 4 first.)
3. Check `https://push.example.test/healthz` (both regions `ok`, and `credential` is the fingerprint of the
   new key id) and push once from the test server.
4. Delete the old key in AWS. An old key that stays valid is the only risk of this procedure. Once it is
   deleted, do not `wrangler rollback` the Worker to a deployment from before step 2: secrets are versioned
   with the deployment, so that would bring the deleted key back (section 4).

If a key leaked: delete it first, then create and set the new one; pushes fail with `unavailable`
until the secret is set.

## 7. Turning logs off, and checking it

The configuration sets `observability.enabled` to `false` and `logpush` to `false` and declares no
tail consumer. The code never calls `console`. Tests in the repository pin this for the committed
template (the parsed configuration and a console spy), but the **deployed** file
`edge/wrangler.<app>.json` is gitignored, so no test sees it. Check it with the same function the
tests use, after every edit and before every deploy:

```
cd edge
pnpm run check:logs wrangler.<app>.json
```

It prints `OK` or one `FAIL` line per problem and exits non-zero on a problem. It fails when
`observability` is missing or not exactly `{ "enabled": false }`, when `logpush` is not `false`,
when `tail_consumers` exists, when `workers_dev` or `preview_urls` is not `false`, or when an `env`
section switches one of these back on. The file must be plain JSON, as the template is. The dashboard
still has the last word:

- Workers & Pages, the Worker, Observability: Workers Logs shows as disabled.
- Account Home, Analytics & Logs, Logpush: no job for this Worker.
- Settings: no tail consumer.
- `wrangler deploy --dry-run` lists only the bindings you expect (the rate limits and the
  variable).
- After every deployment, repeat the first check once; a deployment from an old copy of the
  configuration can switch the setting back on.

`wrangler tail` streams exceptions live while you run it and stores nothing; use it only while
debugging. What Cloudflare keeps that this configuration cannot switch off:

- Edge analytics (request counts, status codes).
- The counters of the Rate Limiting binding, keyed by the keyed hash of section 4, per location, for
  a time Cloudflare does not state.
- **Security Events of the WAF rate limiting rule (section 3):** for a request the rule blocks,
  Cloudflare records the client IP, path, user agent and country, kept up to 31 days (the
  documented figure, which includes the Free plan). Decision of 2026-12-02: the rule is kept, and
  the privacy text names it openly. Without the rule these events would not exist; the cost is the
  flood protection that runs before the Worker.

The privacy text names Cloudflare as a recipient and promises nothing about what Cloudflare keeps
beyond this list (see `docs/privacy-claims.md`).

## 8. Alerting on the daily request count

The Free plan stops serving at 100,000 requests a day and the count resets at midnight UTC. The
relay is best effort, but a silent stop is worse than a noisy one.

- Uptime: monitor `https://push.example.test/healthz` from the status page; it answers 200 with
  `ok` or `degraded` while the primary region is up and 503 when it is down. `degraded` names the
  region that is down. The body is `{"status": ..., "credential": "<8 characters>", "regions": {...}}`:
  `credential` is the public fingerprint of the access key the Worker signs with (section 4). It carries no
  secret and is how the key rotation (ADR 0002) sees which key is in use.
- Daily count: create a Cloudflare notification for Workers usage if the account offers one for the
  Free plan (Notifications, Add). If it does not, query the GraphQL Analytics API once an hour with a
  token that has only "Account Analytics: Read" and alert at 70,000 requests.

When the count approaches the limit, look at the WAF rule's blocks first: a flood is the likely
cause. The Paid plan lifts the daily limit; ADR 0001 section 1 reviews the plan at the cut-over.

### The daily budget is the one availability risk the code cannot remove

Every request that reaches the Worker counts against the 100,000 a day, including the ones the Worker
itself refuses (404, 405, 429): the count is made before the code runs, so no check inside the Worker
can save budget. A single address that stays below the WAF rule of section 3 (100 requests in 10
seconds, about 9 a second) would use the whole budget in about three hours, after which every server
gets error 1027 until midnight UTC. What is done about it, in order of effect:

1. **Section 3.1, the allow-list rule** (dashboard, free): requests outside the five calls never reach
   the Worker. It leaves the five calls themselves.
2. **`RL_IP_PUBLIC`** (the Worker, free): the routes that need no signed envelope get their own, much
   smaller per-address bucket, so an anonymous caller cannot make the relay run a function more than a
   few times a minute. This protects the relay functions and the register function's concurrency. It
   does not reduce the Worker request count, for the reason above.
3. **A tighter WAF rate limiting rule** (dashboard, free, owner option): the single Free-plan rule of
   section 3 can be lowered, for example to 50 requests in 10 seconds. The cost is that one server
   cannot send more than that from one address in 10 seconds; check it against the busiest server's
   per-server limits first.
4. **Workers Paid** (owner option, not free): lifts the daily limit and has no hard stop.

Remaining risk with 1 and 2 in place: one address can still send valid-looking calls at the rate the
WAF rule allows and use up the budget in hours. The alert of this section reports it; it does not stop
it. A deliberate attacker with many addresses is not stopped by any of these on the Free plan.

## 9. What the Worker reads and answers itself

The Worker follows the wire contract `contract/relay.v1/` (README sections 1, 6 and 7, and the shared
vectors in `contract/relay.v1/vectors/`, which its tests read directly). It makes only the decisions
the relay's core would make the same way, so a server sees one contract whichever side answered.

**Order of the checks.** Plain http (403), then the route allow-list (404, 405), then the declared
length against the body cap, then the per-address limiters (`RL_IP`, and `RL_IP_PUBLIC` for the routes
without a signed envelope), and only then is the body read, capped again while streaming. A push is
then verified (strict structure, signature, deny list, per-server bucket). So an over-cap declared
length is refused before any limiter; a streamed body that has no declared length is counted by the
limiter first and refused while it is read.

**Body caps**, checked by declared length before the limiter and again while the body streams:

| Route | Cap | Why |
| --- | --- | --- |
| `/v1/push` | 8192 bytes | The relay's own envelope limit. The 4096-byte figure is the provider's payload limit, which applies to the payload a gateway builds, not to the envelope (the largest valid alert is about 5 KB as an envelope). |
| `/v1/register` | 16384 bytes | The wrapper `{"challenge","request","attestation"\|"assertion"}`: an attestation of up to about 8 KB as base64, the request (at most 4096 bytes) and the challenge (at most 256 characters). Equal to the relay's own cap for that body, `core.MaxRegisterBytes` (16384). |
| `/v1/challenge` | 1024 bytes | A few small fields. |

A body over its cap is answered `rejected` / `too_large`.

**What it reads of an envelope**, in this order, each step ending the request on failure:

1. The size, then the strict structure: valid UTF-8, exactly one JSON object, no repeated key at any
   depth (names compared after unescaping, so `"pub"` and `"pu\u0062"` are one key), nesting of at most
   16 levels. Reasons: `too_large`, `malformed`, `duplicate_key`. The platform's own JSON parser is
   never used on a signed body, because it keeps the last of two equal keys and the relay refuses both.
2. `pub`, the base64url of 32 bytes (`bad_public_key`), and the signature over `relay.v1`, the host and
   the exact body bytes (`bad_signature`). A signature whose scalar is not below the group order is
   refused as the contract requires.
3. Only after the signature holds are other members read: `delivery.urgency`, which is **required**
   (a missing `delivery` or urgency is `malformed`; nothing defaults it to `normal`) and picks the
   per-server bucket, `type`, which picks the retry class, and `app`, which must be this Worker's app
   (`app_mismatch`). Everything else, the ticket, the profile and the typed body included, is the relay's.

**Answers.** A refusal that the relay would also give is a typed result with HTTP 200 and the contract's
JSON, for example `{"result":"rejected","reason":"bad_signature"}`. Two typed results carry a real
status because they describe the edge: `rate_limited` (429, with `Retry-After`) and `unavailable`
(503). Requests that are not calls of the contract get a real status and no body: 403 for plain http
or a denied server, 404 for an unknown path, 405 with `Allow` for a wrong method.

## 10. A second app

The code never changes. For the next app:

1. New zone (or a new subdomain of an existing zone) and its DNS record (section 2).
2. `cp edge/wrangler.json edge/wrangler.<app2>.json` and set the fields of section 1: `name`,
   `app_id`, the two regions' origins from that app's own functions, four new `namespace_id` values.
3. Create that app's IAM user and secrets (section 4). Never share a credential between apps.
4. Deploy with `-c wrangler.<app2>.json`, set fail closed, add the WAF rule.

The repository's tests assert that no source file knows an app by name or branches on an app id.
