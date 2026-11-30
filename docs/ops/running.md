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
| `RELAY_PUBLIC_HOST` | yes | | The host name servers sign (README of the contract, section 6.1): the public name of this instance, with a port if one is part of it. The relay verifies every envelope against this value and never against a request header. |
| `RELAY_PROFILE_PATH` | yes | | The app profile (`contract/relay.v1/example-profile.json` is an example). |
| `RELAY_KEY_SOURCE` | yes | | `env` or `file`. The value `ssm` is reserved for the cloud key source, which is not part of this build and is refused with a clear message. |
| `RELAY_KEY_FILE_ROOT` | with `file` | | The key directory, see below. |
| `RELAY_KEY_SSM_PATH` | with `ssm` | | Set by `infra/modules/aws-lambda-instance`; unused in this build. |
| `RELAY_KEY_REFRESH` | no | `10m` | How long a loaded key ring is used before the source is asked again, between `10s` and `24h`. A rotation is picked up at the next refresh, without a restart. |
| `RELAY_KEY_TYPES` | no | | Names of the key types the function may read (set by the infrastructure). When set, it must list every type the function needs; otherwise startup fails. |
| `RELAY_FUNCTION` | no | `all` | The route group served: `register` (challenge, register, apps, healthz), `push` (push, healthz) or `all`. Production runs two functions from one binary. |
| `PUSH_RELAY_ADDR` | no | `:8080` | The listen address. |

## Key types and key encodings

A key source returns the keys of one key type as a map from key id (`kid`) to bytes.
The type names are those of [aws-setup.md](aws-setup.md), section 4:

| Key type | Used by | Value |
| --- | --- | --- |
| `ticket` | `register`, `push` | 32 bytes |
| `challenge` | `register` | 32 bytes |
| `device-ref` | `register` | 32 bytes |
| `apns-production`, `apns-development` | the push gateway (a later change) | the provider's key file, verbatim |

A 32-byte key is written as standard base64 with padding, 44 characters, which is what
`openssl rand -base64 32` prints. A key file may end with one line feed; nothing else
is tolerated around the text. A different length, a different alphabet or a missing
padding is an error. A provider key is not decoded.

The **highest `kid` in byte order signs**; every `kid` present is accepted when
verifying. Pad a counter if it can exceed nine (`20261201-02`, not `20261201-2`),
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

## What this build does and does not do

It serves `POST /v1/challenge`, `GET /v1/apps/{app_id}` and `GET /healthz`. `POST /v1/register`
and `POST /v1/push` run the whole of their checks (wrapper, challenge, registration, ticket,
signature, envelope) and then answer `unavailable` with `handed_off: false`, because no
attestation verifier and no push gateway is compiled in. They never issue a ticket and never
claim a delivery.

## Logging

The relay writes no request log, none at all: no access log, no error log of the server, no
log line that contains request data. It writes a line to standard output when it starts and
when it stops, and a configuration error to standard error before it exits. Diagnosis works
from typed results and from `GET /healthz`.
