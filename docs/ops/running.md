# Running the relay

How to start one instance of the relay: locally, in a container, or as one of the
two functions of a deployment. Everything is configured through the environment;
nothing is read from a file but the app profile and, with the `file` key source,
the key files. The process validates all settings at startup and prints every
problem at once, one per line, before it exits with status 2. An error names a
variable and the defect, never a value.

## Settings

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `RELAY_PUBLIC_HOST` | yes | | The host name servers sign (README of the contract, section 6.1): the public name of this instance, lower case, written as in the URL servers send to, without a port when it is the default one of https (`:443` is refused at start). The relay verifies every envelope against this value and never against a request header. |
| `RELAY_PROFILE_PATH` | yes | | The app profile (`contract/relay.v1/example-profile.json` is an example). |
| `RELAY_KEY_SOURCE` | yes | | `env`, `file` or `ssm`. The cloud source (`ssm`) is built only when named here; nothing selects it implicitly. |
| `RELAY_KEY_FILE_ROOT` | with `file` | | The key directory, see below. |
| `RELAY_KEY_SSM_PATH` | with `ssm` | | The parameter path of the instance's keys, for example `/push-relay/studyatrium`. Set by `infra/modules/aws-lambda-instance`. |
| `AWS_REGION` | with `ssm` | | The region of the parameters. Set by the Lambda runtime. The credentials come from the runtime's `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`, read on every request. |
| `RELAY_KEY_REFRESH` | no | `10m` | How long a loaded key ring is used before the source is asked again, between `10s` and `24h`. A rotation is picked up at the next refresh, without a restart. The key rotation tool stages a new key at least 2 hours before it is used (`-lead-hours`, see [rotation-tool.md](../rotation-tool.md)) and does not know this value: keep `RELAY_KEY_REFRESH` well below that lead (the default is far below it), or a function that has not yet read the new key cannot open what another function sealed with it once the new key is active. |
| `RELAY_KEY_TYPES` | with `ssm` | | Names of the key types the function may read (set by the infrastructure). With `ssm` it is the allow-list of the cloud source and is required: it must list every type the function needs (the three rings of its route group, and with a push gateway one provider key type per environment of the profile), otherwise startup fails. With the other sources it is checked when set. |
| `RELAY_FUNCTION` | no | `all` | The route group served: `register` (challenge, register, apps, healthz), `push` (push, healthz) or `all`. Production runs two functions from one binary. |
| `RELAY_ADDR` | no | `:8080` | The listen address. (Called `PUSH_RELAY_ADDR` before the cloud function existed; every variable now carries the prefix `RELAY_`, and the infrastructure module sets this one to the port of the Lambda Web Adapter.) |

## Key types and key encodings

A key source returns the keys of one key type as a map from key id (`kid`) to bytes.
The type names are those of [aws-setup.md](aws-setup.md), section 4:

| Key type | Used by | Value |
| --- | --- | --- |
| `ticket` | `register`, `push` | 32 bytes |
| `challenge` | `register` | 32 bytes |
| `device-ref` | `register` | 32 bytes |
| `apns-production`, `apns-development` | the push gateway, one per environment of the profile, asked for on first use and at renewal | the provider's key file, verbatim; the key id of the provider is the `kid` |

A 32-byte key is written as standard base64 with padding, 44 characters, which is what
`openssl rand -base64 32` prints. A key file may end with one line feed; nothing else
is tolerated around the text. A different length, a different alphabet or a missing
padding is an error. A provider key is not decoded.

The **highest `kid` in byte order whose activation time has come signs**; every `kid` present is
accepted when verifying. A `YYYYMMDDHH-n` kid is active from that UTC hour, a `YYYYMMDD-n` kid from 00:00 UTC of
that day, any other kid at once (ADR 0002, section 3.1). Pad a counter if it can exceed nine (`20261201-02`, not `20261201-2`),
because `20261201-10` sorts before `20261201-2`.

### Source `env`

One variable per key type and `kid`:

```
RELAY_KEY_<TYPE>__<KID>=<value>
```

`<TYPE>` is the key type in upper case with `-` written as `_` (`TICKET`, `CHALLENGE`,
`DEVICE_REF`, `APNS_PRODUCTION`), then two underscores, then the `kid` exactly as it is
(case included). Example: `RELAY_KEY_TICKET__k1=…`. A `kid` with `-` cannot be exported by most
shells; set such a variable from a Compose file or an env file, or use kids of letters,
digits and `_`. An environment is visible to every process of the same user and often to
`docker inspect`: use this source for local runs and tests, not in production.

### Source `file`

```
<RELAY_KEY_FILE_ROOT>/<key-type>/<kid>
```

One file per key. Entries whose name starts with `.` are ignored (a mounted secret volume
keeps its bookkeeping there); a link is followed only if it stays inside the directory. A
file readable by its group or by others is refused wherever the operating system reports
permission bits: use mode `0400` or `0600` and let the user the relay runs as own it (the
container runs as uid 65532). The directory is read again at every refresh.

## Container

The image holds the binary and nothing else; the profile and the keys are mounted or passed
in. A full example is in the README. With the `file` source:

```sh
mkdir -p keys/ticket keys/challenge keys/device-ref
for t in ticket challenge device-ref; do (umask 077; openssl rand -base64 32 > keys/$t/k1); done
sudo chown -R 65532:65532 keys
docker run --rm -p 8080:8080 \
  -v "$PWD/keys:/keys:ro" \
  -v "$PWD/contract/relay.v1/example-profile.json:/profile.json:ro" \
  -e RELAY_PUBLIC_HOST=push.example.test -e RELAY_PROFILE_PATH=/profile.json \
  -e RELAY_KEY_SOURCE=file -e RELAY_KEY_FILE_ROOT=/keys \
  push-relay
```

## What each route group contains

| `RELAY_FUNCTION` | Routes | Adapters it builds | Keys it asks for |
| --- | --- | --- | --- |
| `register` | challenge, register, apps, healthz | the attestation verifier of each platform in the profile | `challenge`, `ticket`, `device-ref` |
| `push` | push, healthz | the push gateway of each platform in the profile | `ticket`, `apns-production`, `apns-development` (the environments of the profile) |
| `all` (local runs) | every route | both | all of the above |

A register function never builds a gateway (a profile whose delivery settings the gateway would refuse
still starts as `register`) and never asks for a provider key; a push function never builds a verifier and
never asks for the challenge or device reference key. `GET /healthz` of a push function also asks the gateway
whether it can sign for the provider (it reads its provider keys and signs a token, and calls nothing), so a
push function without its provider key reports `unavailable`.

## The profile and the delivery settings

The profile's platform entry may carry `delivery_settings`, a flat map the core does not read and the
gateway interprets (names in [../adapters/apns.md](../adapters/apns.md)). A name the gateway does not know,
or a setting it needs and does not find, stops a push function at start with one error listing every problem.
The profile of the first app is described in [../../profiles/README.md](../../profiles/README.md).

## Starting each function locally

With the file source and throwaway keys (the profile is the example one; the provider keys are your own
test keys, for example a P-256 key in PKCS#8 PEM named by a ten-character key id):

```sh
export RELAY_PUBLIC_HOST=push.example.test RELAY_PROFILE_PATH=contract/relay.v1/example-profile.json
export RELAY_KEY_SOURCE=file RELAY_KEY_FILE_ROOT=./keys   # keys/<type>/<kid>, see above
RELAY_FUNCTION=register RELAY_ADDR=127.0.0.1:8081 go run ./cmd/relay &
RELAY_FUNCTION=push     RELAY_ADDR=127.0.0.1:8082 go run ./cmd/relay &
curl -s http://127.0.0.1:8081/healthz        # {"status":"ok"}
curl -s -X POST -H 'Content-Type: application/json' http://127.0.0.1:8081/v1/challenge
curl -s http://127.0.0.1:8082/healthz        # ok when keys/apns-production and keys/apns-development hold a provider key
```

## The cloud function

In the cloud each function runs the same binary behind the Lambda Web Adapter: the layer is attached,
`AWS_LAMBDA_EXEC_WRAPPER=/opt/bootstrap`, the handler is the executable `bootstrap`, the adapter forwards
to `AWS_LWA_PORT` (8080, equal to `RELAY_ADDR` of the function) and treats `GET /healthz` as the readiness
check ([adapter documentation, "Zip Packages"](https://github.com/awslabs/aws-lambda-web-adapter)). The
package is built by `infra/scripts/build-package.sh`; see [aws-setup.md](aws-setup.md), section 5.

## Logging

The relay writes no request log, none at all: no access log, no error log of the server, no
log line that contains request data. It writes a line to standard output when it starts and
when it stops, and a configuration error to standard error before it exits. Diagnosis works
from typed results and from `GET /healthz`.
