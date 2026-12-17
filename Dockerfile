# Plain HTTP relay in a minimal image. Both base images are pinned by digest;
# Dependabot (docker ecosystem) moves the tag and the digest together.

FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/relay ./cmd/relay

# distroless "static" has no shell and no package manager; the :nonroot variant runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/relay /relay
USER 65532:65532
EXPOSE 8080
# Configuration is environment only (docs/ops/running.md): RELAY_PUBLIC_HOST, RELAY_PROFILE_PATH and
# RELAY_KEY_SOURCE are required (env, file or ssm); the profile and the keys are mounted or passed in, never baked into
# the image. RELAY_ADDR overrides the listen address (default :8080).
ENTRYPOINT ["/relay"]
