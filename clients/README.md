# clients

The client libraries for `relay.v1`: the library a self-hosted server uses to talk to the relay,
and the library an app uses to register and to decrypt what it receives. One subdirectory per
language, each tested against the vectors in [`../contract/`](../contract/).

| Directory | Library |
| --- | --- |
| [dotnet/](dotnet/) | Server-side client for .NET (identity, signed envelopes, encrypted alerts, typed results). |

The app-side libraries, a Python and a Swift server library follow the contract (see
[ADR 0001](../docs/adr/0001-relay-architecture-and-contract.md)). The rules every server-side library
implements identically are in [BEHAVIOUR.md](BEHAVIOUR.md).

This directory is licensed under Apache-2.0 (the rest of the repository is AGPL-3.0-only), so any
server or app can embed it. The licence is set in [`REUSE.toml`](../REUSE.toml).
