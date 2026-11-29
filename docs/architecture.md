# Architecture

This page describes the code layout and the two guards that keep it honest. The reasons behind
the layout, and the `relay.v1` contract, are in
[ADR 0001](adr/0001-relay-architecture-and-contract.md); this page does not repeat them.

## The three layers

```
cmd/relay                 wiring only: reads configuration, builds adapters, starts the server
internal/core             the domain: no I/O, standard library only, no app or provider names
internal/ports            interfaces (Clock, KeySource, PushGateway, AttestationVerifier)
internal/adapters/...     implementations of ports and entry points (httpserver today)
```

Dependencies point inwards only:

- **Core** is the middle of the onion. It imports the standard library and nothing else, so it
  can be tested without a network, a clock or a key.
- **Ports** state what the core needs from the outside as interfaces. They may use core types
  (for example `core.DeliveryResult`) and the standard library, and nothing else. Every method
  set is provisional until the ADR is accepted.
- **Adapters** implement ports (a push gateway, a key source, an attestation verifier) or expose
  the relay (the HTTP server). They may import core, ports and any SDK they need.
- **`cmd/relay`** is the only place that knows which adapters exist.

An app-specific need becomes a profile field any app could use, or a new adapter behind an
existing port. It never becomes a branch in the core.

## The two guards

Both run in the required check `lint` or `test`, so a violation cannot merge.

### 1. Import rules (`golangci-lint` with `depguard`, and a Go test)

[`.golangci.yml`](../.golangci.yml) has two strict depguard rules:

| Package | May import |
| --- | --- |
| `internal/core` | the standard library only (`$gostd`) |
| `internal/ports` | the standard library and `internal/core` |

"Strict" means an allow list: anything not listed fails, so an adapter, a cloud SDK or a provider
SDK is rejected without having to name it. The same two rules are repeated as plain Go tests in
[`internal/architecture`](../internal/architecture/architecture_test.go), which parse the imports
of every file, so `go test ./...` fails on a violation even where the linter is not installed.

### 2. No app ids or provider names in the core

The same test package scans every Go file in `internal/core` (tests included) for the whole
words `studyatrium`, `mowdeck`, `apns`, `fcm`, `aws`, `lambda` and `cloudflare`, ignoring case,
and fails on a hit. The scanner has its own test with positive and negative samples, and the
test fails if `internal/core` has no Go files, so the guard cannot pass by checking nothing.

If a word is legitimately needed in the core, the design is wrong: move it to configuration or to
an adapter.

## Tests

- Table tests for core types, next to the code.
- Adapters are tested through `net/http/httptest`, with no network.
- Every adapter of a port will have to pass that port's contract tests (ADR 0001, section 2);
  the first ones arrive with the first real adapters.
