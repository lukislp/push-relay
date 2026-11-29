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
- **End-to-end encrypted.** Alert content is encrypted between the user's
  server and the device. The relay and the push provider see ciphertext.
- **One codebase, one instance per app.** Each app runs its own deployed
  instance with its own keys; everything app-specific is configuration.
- **Vendor neutral.** The core is forwarding logic behind ports. The runtime
  (AWS Lambda, a container), the key source and the push gateways are
  adapters.

## Status

Phase 0 (foundations). Nothing is deployed yet and the contract `relay.v1` is
not frozen. The architecture decisions are recorded under `docs/adr/`.

The code is a skeleton: the layers and their CI guards, a plain HTTP server
with `GET /healthz`, and a container image. There is no push logic yet.

## Repository layout

```
cmd/relay                 wiring only: the plain HTTP entry point
internal/core             the domain: no I/O, standard library only
internal/ports            interfaces: Clock, KeySource, PushGateway, AttestationVerifier
internal/adapters/...     implementations of ports and entry points (httpserver)
internal/architecture     tests that guard the layering
contract/                 relay.v1 (OpenAPI, JSON Schema, test vectors), Apache-2.0
clients/                  server and app client libraries, Apache-2.0
docs/                     architecture notes and decision records (docs/adr/)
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

Run the relay in a container (listens on `:8080`, override with `PUSH_RELAY_ADDR`):

```sh
docker build -t push-relay .
docker run --rm -p 8080:8080 push-relay
curl http://localhost:8080/healthz   # {"status":"ok"}
```

Or without a container: `go run ./cmd/relay`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full checklist.

## Licence

The relay service is licensed under [AGPL-3.0-only](LICENSE). The contract,
the test vectors and the client libraries (`contract/` and `clients/`) are
licensed under Apache-2.0 so that any server can embed them. The licence of
every file is set in [`REUSE.toml`](REUSE.toml), and the texts are in
[`LICENSES/`](LICENSES/).
