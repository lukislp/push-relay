# Cloudflare setup of the edge worker

Runbook for the owner. It covers one app; a second app repeats it with its own values (last section).
Nothing here is automated by this repository: the Worker is deployed by hand, and no deploy
workflow exists. The code is in `edge/`; the design is in ADR 0001 sections 6, 8, 9 and 10.

What the Worker is and is not: a public entry in front of the relay. It limits traffic, checks the
envelope signature so that limits cannot be abused, signs the call to the relay's function URL and
fails over between the two regions. It is never trusted for authorisation: the relay verifies
everything again. It stores nothing (no KV, Durable Object, D1, R2, Analytics Engine, Queue) and
writes no log.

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
| `vars.APP_CONFIG.limit_periods` | One window per limiter, 10 or 60 seconds. Must equal the `period` of the matching `ratelimits` entry (a test pins the template; check your copy by eye). |
| `vars.APP_CONFIG.deny_list` | `server_id` values, section 5. |
| `vars.APP_CONFIG.forward_headers` | Headers that may reach the relay. Default `content-type`, `relay-signature`. The configuration refuses client-identifying names. |
| `ratelimits[*].namespace_id` | Four positive integers, unique per limiter in the account. Use a different set for each app. |
| `ratelimits[*].simple` | `limit` per `period` per Cloudflare location. Starting point: 60 a minute per IP, 60 a minute `normal`, 30 a minute `time_sensitive` and `critical` per server. |
| `routes` | Add `"routes": [{ "pattern": "push.example.test/*", "zone_name": "example.test" }]`. |

`workers_dev` stays `false` and `observability.enabled` stays `false`.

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
- Requests: 30 in 10 seconds (leave room for a burst from one server)
- Action: Block, for 10 seconds

The two layers do different jobs. The WAF rule is a coarse flood guard and cheap. The binding
inside the Worker counts per app and per verified server and answers with the relay's
`rate_limited` result and a retry time, which the WAF rule cannot do.

## 4. Secrets without shell history

The worker needs `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN` only if
you use temporary credentials). Never put a value on a command line or in a pipe from `echo`: both
land in shell history or process lists.

```
pnpm exec wrangler secret put AWS_ACCESS_KEY_ID -c wrangler.<app>.json
pnpm exec wrangler secret put AWS_SECRET_ACCESS_KEY -c wrangler.<app>.json
```

Wrangler prompts for the value and does not echo it. Copy it from the password manager and paste at
the prompt. Do not use `wrangler secret bulk` with a file unless the file lives on a memory-backed
location and is deleted straight after. Check the names, not the values:
`pnpm exec wrangler secret list -c wrangler.<app>.json`.

## 5. The deny list

A denied server is refused after its signature verified and before any limiter or the relay, with
`rejected` (HTTP 403). It matters only for a server that signs correctly; garbage is already
refused.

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

ADR 0001 section 4 plans an automated rotation every 90 days. By hand, with no downtime (an IAM user
can hold two access keys):

1. In AWS, create a second access key for this app's worker user.
2. `wrangler secret put AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` with the new pair (section 4).
   The change is live with the next deployment version, within seconds.
3. Check `https://push.example.test/healthz` (both regions `ok`) and push once from the test server.
4. Delete the old key in AWS. An old key that stays valid is the only risk of this procedure.

If a key leaked: delete it first, then create and set the new one; pushes fail with `unavailable`
until the secret is set.

## 7. Turning logs off, and checking it

The configuration sets `observability.enabled` to `false` and `logpush` to `false` and declares no
tail consumer. The code never calls `console`. Two tests in the repository pin this (the parsed
configuration and a console spy), but the dashboard has the last word:

- Workers & Pages, the Worker, Observability: Workers Logs shows as disabled.
- Account Home, Analytics & Logs, Logpush: no job for this Worker.
- Settings: no tail consumer.
- `wrangler deploy --dry-run` lists only the bindings you expect (the four rate limits and the
  variable).
- After every deployment, repeat the first check once; a deployment from an old copy of the
  configuration can switch the setting back on.

`wrangler tail` streams exceptions live while you run it and stores nothing; use it only while
debugging. Cloudflare keeps its own edge analytics (request counts, status codes) that cannot be
switched off; the privacy text names Cloudflare as a recipient and promises nothing about what
Cloudflare keeps.

## 8. Alerting on the daily request count

The Free plan stops serving at 100,000 requests a day and the count resets at midnight UTC. The
relay is best effort, but a silent stop is worse than a noisy one.

- Uptime: monitor `https://push.example.test/healthz` from the status page; it answers 200 with
  `ok` or `degraded` while the primary region is up and 503 when it is down. `degraded` names the
  region that is down.
- Daily count: create a Cloudflare notification for Workers usage if the account offers one for the
  Free plan (Notifications, Add). If it does not, query the GraphQL Analytics API once an hour with a
  token that has only "Account Analytics: Read" and alert at 70,000 requests.

When the count approaches the limit, look at the WAF rule's blocks first: a flood is the likely
cause. The Paid plan lifts the daily limit; ADR 0001 section 1 reviews the plan at the cut-over.

## 9. A second app

The code never changes. For the next app:

1. New zone (or a new subdomain of an existing zone) and its DNS record (section 2).
2. `cp edge/wrangler.json edge/wrangler.<app2>.json` and set the fields of section 1: `name`,
   `app_id`, the two regions' origins from that app's own functions, four new `namespace_id` values.
3. Create that app's IAM user and secrets (section 4). Never share a credential between apps.
4. Deploy with `-c wrangler.<app2>.json`, set fail closed, add the WAF rule.

The repository's tests assert that no source file knows an app by name or branches on an app id.
