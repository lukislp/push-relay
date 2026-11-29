# Contributing to push-relay

Thanks for taking the time. push-relay is a stateless push relay; it is at phase 0, so the most
useful contributions right now are reviews of the architecture decision in
[`docs/adr/`](docs/adr/) and small, focused fixes.

## How changes get in

The maintainer aims to answer new issues and pull requests within 14 days.

1. Open an issue first for anything bigger than a typo, so the direction can be agreed before you
   spend time on it. Changes to the `relay.v1` contract start as a change to the ADR.
2. Fork the repository (or branch, if you have write access) and make your change on a branch.
3. Open a pull request against `main`.
4. `main` is protected: a PR merges only after the required checks are green and a code owner has
   approved. Nobody pushes to `main` directly, not even the maintainer. Commits on `main` carry
   verified signatures: sign yours if you can (SSH or GPG); an unsigned commit from a fork is
   squash-merged by the maintainer after the review, so a missing signature does not block a
   contribution.

## Your first pull request

1. **Fork and clone** the repository and create a feature branch.
2. **Set up:** install the Go version named in `go.mod` (see <https://go.dev/dl/>). Optional:
   [golangci-lint](https://golangci-lint.run/) v2 and [REUSE](https://reuse.software/) for the
   same checks CI runs.
3. **Check the baseline:** run `go test ./...` before making changes.
4. **Make your change** and follow the [architecture](docs/architecture.md) and the
   [coding style](#coding-style).
5. **Run the checks:**

   ```sh
   gofmt -l .            # prints nothing when formatting is clean
   go vet ./...
   golangci-lint run
   go test -race ./...
   reuse lint
   ```

6. **Commit** with a Conventional Commit message and sign off:

   ```sh
   git commit -s -m "docs: describe your change"
   ```

7. **Open a pull request** against `main` and link the related issue.

## What a pull request needs

- **Conventional Commits.** Commit and pull-request titles follow Conventional Commits (`feat:`,
  `fix:`, `docs:`, `ci:`, and so on); they decide whether and how a release is cut. Squash-merge
  keeps the PR title as the commit message.
- **Green checks.** The required checks `lint` and `test` run exactly the commands above.
- **Architecture.** Read [`docs/architecture.md`](docs/architecture.md) first. `internal/core`
  does no I/O and imports only the standard library, `internal/ports` holds interfaces only,
  adapters implement ports, and an app or provider name never appears in the core. CI fails on a
  violation.
- **Pin every action by SHA.** New or bumped `uses:` references carry the full commit SHA with the
  human-readable version as a trailing comment, for example
  `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`. Base images in the
  `Dockerfile` are pinned by digest.
- **Say what breaks.** A change to the contract or to the configuration affects every deployed
  instance and every client. Describe the migration in the PR body.

## Tests

- **New behaviour comes with tests**, next to the code it changes.
- **Every defect fix comes with a regression test** that fails without the fix. Security fixes
  always get one. Exempt: dependency updates, and fixes without testable behaviour
  (documentation, CI or build configuration); the pull request says why no test was added.
- **Adapters need no network.** Tests use `httptest` and fakes of the ports.
- Run the suite with `go test -race ./...`; CI also reports coverage.

## Coding style

- **Go**, formatted with `gofmt` and checked by `go vet` and the linters in `.golangci.yml`.
  Errors are returned, not logged and swallowed; a `//nolint` names the linter and says why.
- **Licence:** there are no per-file headers. [`REUSE.toml`](REUSE.toml) assigns the licence:
  everything is AGPL-3.0-only except `contract/` and `clients/`, which are Apache-2.0. `reuse
  lint` runs in CI; a new directory that needs a different licence gets its own annotation there.
- **Everything:** `.editorconfig` (UTF-8, LF, final newline), English, comments that explain why
  rather than what.

## Developer Certificate of Origin

By contributing you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
you wrote the change, or otherwise have the right to submit it under the licence of the files you
change (AGPL-3.0-only, or Apache-2.0 under `contract/` and `clients/`). Sign off every commit with
`git commit -s`. Dependency and bot pull requests are exempt.

## Security issues

Please do not open a public issue for a vulnerability - use the private reporting path described
in [SECURITY.md](SECURITY.md). The [Code of Conduct](CODE_OF_CONDUCT.md) applies to every
interaction in this repository.
