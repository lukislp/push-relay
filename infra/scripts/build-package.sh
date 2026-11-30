#!/usr/bin/env bash
# Builds the deployment zip of a relay function: ./cmd/relay for linux/arm64 as "bootstrap",
# plus the profile of the app at the path RELAY_PROFILE_PATH names (docs/ops/aws-setup.md).
#
# Usage: infra/scripts/build-package.sh <app> <profile path as the function sees it> <output dir>
#
# The profile is read from profiles/<app>.json (override with PROFILE_SOURCE, for tests). The
# output directory receives relay.zip. The last two lines printed are TF_VAR_package_path and
# TF_VAR_package_hash, ready to append to $GITHUB_ENV. The build is reproducible: no cgo, no
# build paths, no VCS stamp, a fixed zip time.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <app> <profile path in the package> <output dir>" >&2
  exit 2
fi
app="$1"
profile_path="$2"
out_dir="$3"

if ! [[ "$app" =~ ^[a-z][a-z0-9-]{1,23}$ ]]; then
  echo "the app must be a lowercase identifier" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
profile_source="${PROFILE_SOURCE:-$root/profiles/$app.json}"
if [ ! -f "$profile_source" ]; then
  echo "the profile of the app is missing: profiles/$app.json (see profiles/README.md)" >&2
  exit 1
fi
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"

(
  cd "$root"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$out_dir/bootstrap" ./cmd/relay
  go run ./tools/package \
    -binary "$out_dir/bootstrap" \
    -profile "$profile_source" \
    -profile-path "$profile_path" \
    -out "$out_dir/relay.zip"
)
