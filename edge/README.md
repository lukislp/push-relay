# edge

Cloudflare Worker in front of the relay: limits traffic, checks the envelope signature, signs the call
to the relay's function URL and fails over between two regions. The full runbook is
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md); the design is in ADR 0001.

## Layout

```
src/core        pure: handler, limits, config, credentials, envelope; imports only sibling core modules
src/adapters    platform: bindings (env.ts), SigV4 signing, upstream fetch, keyed hash, credential fingerprint
src/index.ts    wiring only
check/          the log-settings check (below)
wrangler.json   template with placeholder values; the real file is edge/wrangler.<app>.json (gitignored)
```

## Secrets

Set with `wrangler secret put <NAME> -c wrangler.<app>.json` (the value is prompted, never put on a
command line):

| Name | Purpose | If missing |
| --- | --- | --- |
| `AWS_CREDENTIALS` | Signs the calls to the relay's function URLs: one JSON value `{"access_key_id": "...", "secret_access_key": "..."}`, so a rotation swaps both in one call (ADR 0002 section 4.1). Wins over the legacy pair. | Falls back to the legacy pair below. Present but malformed: the Worker throws a `ConfigError` (`secret AWS_CREDENTIALS is malformed`, never the value) and serves nothing; it does **not** fall back to the pair (fail closed). |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | Legacy signing credential, read only while `AWS_CREDENTIALS` is not set. Delete both after the switch. | With no `AWS_CREDENTIALS` either: the Worker throws a `ConfigError` naming the secret and serves nothing. |
| `AWS_SESSION_TOKEN` | Only with the legacy pair and temporary credentials. Refused next to `AWS_CREDENTIALS`. | Not needed. |
| `RATE_LIMIT_KEY_SECRET` | Key of the HMAC-SHA-256 that turns a client IP or a server id into the opaque key of the Rate Limiting binding (at least 32 characters). | The Worker throws a `ConfigError` naming the secret and serves nothing (fail closed). It never falls back to raw keys. |

Secrets are versioned together with the Worker deployment: `wrangler rollback` restores the earlier
secret values too, so it can bring back an old `AWS_CREDENTIALS` whose access key is already deleted. After
that key is gone, redeploy forward and put the secret again instead of rolling back
([docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), section 4).

`RATE_LIMIT_KEY_SECRET` exists so that Cloudflare's rate limiting service never receives a raw client
address or server id. **Rotating it only resets the counters**: every key changes, so each bucket
starts empty for one window. Nothing else depends on it. Details and deploy order:
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), section 4.

## Switching to `AWS_CREDENTIALS`

The owner deploys by hand (there is no deploy job). Order matters; the full text with the checks is in
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), section 4:

```
pnpm exec wrangler secret put AWS_CREDENTIALS -c wrangler.<app>.json   # 1. secret first; the old code ignores it
pnpm exec wrangler deploy -c wrangler.<app>.json                       # 2. then the new code
# 3. https://<push host>/healthz must show "credential": "<8 characters>" of the key you set
pnpm exec wrangler secret delete AWS_ACCESS_KEY_ID -c wrangler.<app>.json          # 4. only then the old secrets
pnpm exec wrangler secret delete AWS_SECRET_ACCESS_KEY -c wrangler.<app>.json
```

## `/healthz` and the credential fingerprint

`GET /healthz` answers `{"status": "ok" | "degraded" | "down", "credential": "<8 characters>", "regions": {...}}`.
`credential` is the first 8 characters of `base64url(SHA-256(access key id))` of the key the Worker signs
with. The access key id is an identifier, not a secret, and the hash is not a way back to the secret
access key, which never enters it. The hash is unkeyed, so the value is not a disguise for the id either:
a guess of the id can be tested against it, and polling it shows when a key was replaced
([docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), section 4). The key rotation compares it with the same value for each key of the IAM user
(ADR 0002 section 4.1; the owner accepted that it is public, decision 6).

## Rate limiting and the daily request budget

Every request is counted per client address: an IPv4 address as itself, an IPv6 address as its /64.
The routes that need no signed envelope (`challenge`, `register`, `apps`, `healthz`) have a second,
tighter bucket when the optional binding `RL_IP_PUBLIC` is set. These limits protect the relay; they
cannot protect the Free plan's daily Worker budget, because Cloudflare counts a request before the
Worker runs. What does, and what is left, is in
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), sections 3.1 and 8.

## Logs stay off

`wrangler.json` sets `observability` to `{ "enabled": false }` and `logpush` to `false`, and has no
`tail_consumers`. The deployed copy `wrangler.<app>.json` is not in this repository and must keep
those settings. Check it before every deploy:

```
pnpm run check:logs wrangler.<app>.json
```

## Development

```
pnpm install --frozen-lockfile
pnpm run typecheck
pnpm run lint
pnpm test
```
