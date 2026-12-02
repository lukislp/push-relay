# edge

Cloudflare Worker in front of the relay: limits traffic, checks the envelope signature, signs the call
to the relay's function URL and fails over between two regions. The full runbook is
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md); the design is in ADR 0001.

## Layout

```
src/core        pure: handler, limits, config, envelope; imports only sibling core modules
src/adapters    platform: bindings (env.ts), SigV4 signing, upstream fetch, keyed hash
src/index.ts    wiring only
check/          the log-settings check (below)
wrangler.json   template with placeholder values; the real file is edge/wrangler.<app>.json (gitignored)
```

## Secrets

Set with `wrangler secret put <NAME> -c wrangler.<app>.json` (the value is prompted, never put on a
command line):

| Name | Purpose | If missing |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | Sign the calls to the relay's function URLs. | The Worker throws a `ConfigError` naming the secret and serves nothing. |
| `AWS_SESSION_TOKEN` | Only with temporary credentials. | Not needed. |
| `RATE_LIMIT_KEY_SECRET` | Key of the HMAC-SHA-256 that turns a client IP or a server id into the opaque key of the Rate Limiting binding (at least 32 characters). | The Worker throws a `ConfigError` naming the secret and serves nothing (fail closed). It never falls back to raw keys. |

`RATE_LIMIT_KEY_SECRET` exists so that Cloudflare's rate limiting service never receives a raw client
address or server id. **Rotating it only resets the counters**: every key changes, so each bucket
starts empty for one window. Nothing else depends on it. Details and deploy order:
[docs/ops/cloudflare-setup.md](../docs/ops/cloudflare-setup.md), section 4.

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
