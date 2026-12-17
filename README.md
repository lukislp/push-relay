# push-relay

[![License: AGPL-3.0](https://img.shields.io/github/license/lukislp/push-relay)](LICENSE)

A stateless push relay for self-hosted servers of App Store apps.

Only the publisher of an App Store app can send push notifications to it,
because the provider keys (APNs, later FCM) belong to the publisher. A
self-hosted server of that app therefore cannot reach its own users' phones.
This relay closes the gap: a server sends a signed envelope to the relay, and
the relay delivers it with the publisher's key.

## Design goals

- **Stateless.** No database of users, devices or servers. Permission to push
  is proven on every request by a ticket the relay issued earlier and by the
  signature of the sending server.
- **End-to-end encrypted alert text.** The title and body of an alert, and an
  optional destination name for the tap, are encrypted between the user's server and the device; the relay and the push
  provider see the ciphertext and the delivery metadata. Live Activity updates
  are not encrypted (ADR 0001, section 7). What each party sees:
  [docs/privacy-claims.md](docs/privacy-claims.md).
- **One codebase, one instance per app.** Each app runs its own deployed
  instance with its own keys; everything app-specific is configuration.
- **Vendor neutral.** The core is forwarding logic behind ports. The runtime
  (AWS Lambda, a container), the key source and the push gateways are
  adapters.

## Status

Deployed for StudyAtrium: AWS Lambda in eu-central-1 and eu-west-1 behind a
Cloudflare Worker. The contract `relay.v1` is not frozen. The architecture
decisions are recorded under `docs/adr/`.

Platforms: `ios` and `macos` (Mac Catalyst, [ADR 0003](docs/adr/0003-mac-catalyst-as-platform-macos.md)).
The StudyAtrium profile names both; a relay built before ADR 0003 refuses to start with it, so the
profile and the code that serves `macos` are deployed together.

The binary serves every endpoint (`challenge`, `register`, `push`, `apps`,
`healthz`) with real adapters: the App Attest verifier for registrations, the
push gateway for Apple's push service, and the environment, directory or cloud
(SSM Parameter Store) key source. One binary serves the two functions of a
deployment (`RELAY_FUNCTION=register|push`), and `infra/scripts/build-package.sh`
packs it for the cloud function. The automated tests run against local fakes of
the provider, the cloud service and the device proof; the deployed stack has
been tried end to end with a real device (a manual check, not a test), so the
adapters have run against the real services, and `docs/privacy-claims.md` says
which claims the tests prove and which only the providers can guarantee.

## Repository layout

```
cmd/relay                 wiring only: configuration from the environment, adapters, server
cmd/rotate                the key rotation tool (docs/rotation-tool.md), run by .github/workflows/rotate-keys.yml
edge/                     the Cloudflare Worker in front of the relay, TypeScript (edge/README.md)
infra/                    OpenTofu for AWS: Lambda functions, roles, account baseline (infra/README.md)
profiles/                 app profiles (profiles/README.md)
tools/                    vector generator, the function package builder
internal/core             the domain: no I/O, standard library only
internal/ports            interfaces: Clock, KeySource, PushGateway, AttestationVerifier
internal/relay            the application layer: the use cases; imports core and ports only
internal/rotation         the rotation's domain: the schedule and the rules, no I/O
internal/rotationports    interfaces of the rotation tool
internal/rotator          the rotation use case, written against those ports
internal/adapters/...     implementations of ports and entry points (httpserver, keys, ssmkeys, apns,
                          appattest, system; for the rotation tool awsrotate, cfworker, edgeprobe, ghactions)
internal/architecture     tests that guard the layering
internal/e2e              end-to-end, security and privacy tests over real HTTP servers
contract/                 relay.v1 (OpenAPI, JSON Schema, test vectors), Apache-2.0
clients/                  server and app client libraries, Apache-2.0
docs/                     architecture notes, runbooks (docs/ops/), decision records (docs/adr/)
```

How the layers depend on each other and how CI enforces it:
[docs/architecture.md](docs/architecture.md).

## Development

You need the Go version named in `go.mod` ([go.dev/dl](https://go.dev/dl/)).

```sh
go test ./...            # unit tests, no network
go test -race ./...      # what CI runs (needs cgo)
golangci-lint run        # linters and the architecture import rules (golangci-lint v2)
reuse lint               # licence check
```

Run the relay in a container with the example profile and throwaway keys
(listens on `:8080`, override with `RELAY_ADDR`; every setting is described
in [docs/ops/running.md](docs/ops/running.md)):

```sh
docker build -t push-relay .
docker run --rm -p 8080:8080 \
  -v "$PWD/contract/relay.v1/example-profile.json:/profile.json:ro" \
  -e RELAY_PUBLIC_HOST=push.example.test \
  -e RELAY_PROFILE_PATH=/profile.json \
  -e RELAY_FUNCTION=register \
  -e RELAY_KEY_SOURCE=env \
  -e RELAY_KEY_TICKET__k1="$(openssl rand -base64 32)" \
  -e RELAY_KEY_CHALLENGE__k1="$(openssl rand -base64 32)" \
  -e RELAY_KEY_DEVICE_REF__k1="$(openssl rand -base64 32)" \
  push-relay
curl http://localhost:8080/healthz                       # {"status":"ok"} (the push function also needs provider keys)
curl -X POST -H 'Content-Type: application/json' http://localhost:8080/v1/challenge
```

Or without a container: set the same variables and `go run ./cmd/relay`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full checklist.

## Licence

The relay service is licensed under [AGPL-3.0-only](LICENSE). The contract,
the test vectors and the client libraries (`contract/` and `clients/`) are
licensed under Apache-2.0 so that any server can embed them. The licence of
every file is set in [`REUSE.toml`](REUSE.toml), and the texts are in
[`LICENSES/`](LICENSES/).
