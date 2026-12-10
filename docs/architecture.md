# Architecture

This page describes the code layout and the two guards that keep it honest. The reasons behind
the layout, and the `relay.v1` contract, are in
[ADR 0001](adr/0001-relay-architecture-and-contract.md); this page does not repeat them.

## The layers

```
cmd/relay                 wiring only: reads configuration, builds adapters, starts the server
internal/core             the domain: no I/O, standard library only, no app or provider names
internal/ports            interfaces (Clock, KeySource, PushGateway, AttestationVerifier) and their plain types
internal/relay            the application layer: the use cases; imports core and ports only
internal/adapters/...     implementations of ports and entry points (httpserver, keys, system)
```

Dependencies point inwards only:

- **Core** is the middle of the onion. It imports the standard library and nothing else, so it
  can be tested without a network, a clock or a key.
- **Ports** state what the application layer needs from the outside as interfaces. They may use
  core types (for example `core.Push` and `core.Result`) and the standard library, and nothing
  else. Randomness is not a port: it is an `io.Reader` handed in at wiring.
- **Relay** (`internal/relay`) is the application layer. Each use case is a small type with one
  method: `Challenge.Issue`, `Register.Run` (first registration and renewal), `Push.Run`,
  `AppInfo.Get`, `Health.Check`. It combines the domain with the ports, builds the key rings from
  a `KeySource` (the highest kid in byte order whose activation time has come signs, the cache refreshes on an interval and keeps
  the last good ring when a refresh fails), selects the gateway and the verifier of a platform from
  a registry, and turns every outcome into a typed `core.Result`. It imports the standard library,
  the core and the ports, and it knows no app and no provider: whatever differs per app comes from
  the profile.
- **Adapters** implement ports (a key source, later a push gateway and an attestation verifier) or
  expose the relay (the HTTP server). They may import core, ports, the application layer and any SDK
  they need. No adapter imports another.
- **`cmd/relay`** is the only place that knows which adapters exist. It reads the configuration,
  chooses a key source (`env`, `file` or `ssm`) and registers the gateway and the verifier of each
  platform of the profile, building only what the route group of the process needs: the register
  routes get the verifier, the push route gets the gateway, and neither builds nor asks for what
  the other needs (`cmd/relay/wire.go`). The adapters that carry a provider's name (`apns`,
  `appattest`, `ssmkeys`) are named nowhere else; per-app values reach them through the profile
  (`platforms.<name>.delivery_settings`), which the core carries without reading. The map of platforms
  in `wire.go` pairs each with its verifier and gateway: `ios` (`appattest.New`) and `macos`, Mac Catalyst
  (`appattest.NewMacOS`, [ADR 0003](adr/0003-mac-catalyst-as-platform-macos.md)), each with an APNs gateway
  configured for its platform.

An app-specific need becomes a profile field any app could use, or a new adapter behind an
existing port. It never becomes a branch in the core or in the application layer.

### The rotation tool

The key rotation tool of [ADR 0002](adr/0002-automated-key-rotation.md) has the same shape, in
packages of its own ([`rotation-tool.md`](rotation-tool.md) has the details):

```
cmd/rotate                wiring only: flags and environment, builds adapters, runs the rotator
internal/rotation         the pure planner: observed state and the time in, a plan out; no I/O, no clock
internal/rotationports    interfaces of the rotator (key metadata and writes, access keys, endpoints, edge)
internal/rotator          the application layer: observes, plans, reports, carries the plan out
internal/adapters/...     awsrotate, cfworker, edgeprobe, ghactions (and system for the clock)
```

Reading and writing are separate ports, so a dry run is wired with the readers and with a writer
that refuses every call. The shared SigV4 signer lives in `internal/adapters/internal/sigv4`, where
only adapters can import it.

## The two guards

Both run in the required check `lint` or `test`, so a violation cannot merge.

### 1. Import rules (`golangci-lint` with `depguard`, and a Go test)

[`.golangci.yml`](../.golangci.yml) has six strict depguard rules:

| Package | May import |
| --- | --- |
| `internal/core` | the standard library only (`$gostd`) |
| `internal/ports` | the standard library and `internal/core` |
| `internal/relay` | the standard library, `internal/core` and `internal/ports` |
| `internal/rotation` | the standard library and `internal/core` |
| `internal/rotationports` | the standard library and `internal/rotation` |
| `internal/rotator` | the standard library, `internal/core`, `internal/rotation` and `internal/rotationports` |

A further test checks that the planner's production files import no I/O, randomness or logging
package and never read the clock.

"Strict" means an allow list: anything not listed fails, so an adapter, a cloud SDK or a provider
SDK is rejected without having to name it. The rules cover test files too, so a fake in a test
cannot smuggle an adapter in. The same rules are repeated as plain Go tests in
[`internal/architecture`](../internal/architecture/architecture_test.go), which parse the imports
of every file, so `go test ./...` fails on a violation even where the linter is not installed.

### 2. No app ids or provider names in the core and the application layer

The same test package scans every Go file in `internal/core`, `internal/relay` and the three
rotation layers `internal/rotation`, `internal/rotationports` and `internal/rotator` (tests included)
for the whole words `studyatrium`, `mowdeck`, `apns`, `fcm`, `aws`, `lambda` and `cloudflare`,
ignoring case, and fails on a hit. The scanner has its own test with positive and negative samples,
and the test fails if a directory has no Go files, so the guard cannot pass by checking nothing.

If a word is legitimately needed in the core or the application layer, the design is wrong: move it
to configuration or to an adapter.

## Tests

- Table tests for core types and for every use case, next to the code, with fakes of the ports
  that live in test files only.
- Adapters are tested through `net/http/httptest`, with no network, and the key sources against a
  temporary directory and a fake environment.
- [`internal/e2e`](../internal/e2e) starts the two functions (`register` and `push`) as real HTTP
  servers on loopback sockets, built from the real handlers and use cases, with fakes only for the
  gateway, the verifier, the clock, the randomness and the key store. It holds the end-to-end flow,
  the security tests and the privacy tests that back [`privacy-claims.md`](privacy-claims.md).
- Every adapter of a port will have to pass that port's contract tests (ADR 0001, section 2);
  the key sources pass theirs here, the gateway and the verifier will with their adapters.
