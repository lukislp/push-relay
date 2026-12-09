# clients

The client libraries for `relay.v1`: the library a self-hosted server uses to talk to the relay.
One subdirectory per language, each tested against the vectors in [`../contract/`](../contract/).

| Directory | Library |
| --- | --- |
| [dotnet/](dotnet/) | Server-side client for .NET (identity, signed envelopes, encrypted alerts, typed results). |

A Python and a Swift server library follow the contract (see
[ADR 0001](../docs/adr/0001-relay-architecture-and-contract.md)). The rules every server-side library
implements identically are in [BEHAVIOUR.md](BEHAVIOUR.md).

There is no app-side library here. The app-side reference implementation (registration, renewal,
reading the answers, opening alert content) lives in the app repository for now:
[`lukislp/studyatrium-app`](https://github.com/lukislp/studyatrium-app), `src/StudyLife.App.Core/Relay/`.
A shared app-side library in this directory may follow. What an app does with the relay's answers is
part of the contract ([`relay.v1`](../contract/relay.v1/README.md), sections 4.5, 7.3 and 9).

This directory is licensed under Apache-2.0 (the rest of the repository is AGPL-3.0-only), so any
server or app can embed it. The licence is set in [`REUSE.toml`](../REUSE.toml).
