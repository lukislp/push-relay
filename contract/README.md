# contract

The `relay.v1` contract: the OpenAPI description, the JSON Schemas and the test vectors that
every implementation and every client library is checked against.

The first draft is in [`relay.v1/`](relay.v1/README.md): normative prose for every byte format, the
verification order and the result table, the OpenAPI description, the schemas, an example profile and the
test vectors. It is a draft, not frozen. The decisions behind it and the open questions are in
[ADR 0001](../docs/adr/0001-relay-architecture-and-contract.md).

This directory is licensed under Apache-2.0 (the rest of the repository is AGPL-3.0-only), so any
server can embed the contract. The licence is set in [`REUSE.toml`](../REUSE.toml).
