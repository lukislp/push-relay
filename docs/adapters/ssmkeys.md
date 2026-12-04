# Adapter: `ssmkeys` (keys from AWS Systems Manager Parameter Store)

Package: `internal/adapters/ssmkeys`. It is the cloud key source of the relay. The decisions
behind it are in [ADR 0001](../adr/0001-relay-architecture-and-contract.md), sections 4 and 10;
the naming scheme and the commands that place the keys are in
[the AWS runbook](../ops/aws-setup.md), section 4; the roles that may read them are in
[`infra/README.md`](../../infra/README.md) and `infra/modules/aws-lambda-instance`.

Status: tested against a local fake of the service. The deployed functions read their keys through it
from the real Parameter Store (README, "Status"), so it has run against AWS; that was a manual check, and
no test in this repository repeats it. The points marked "Not verified" below were not individually
confirmed or recorded, so they stay open until they are.

## What it is, and what it is not

- One exported method, the one the key port declares:
  `Keys(ctx context.Context, keyType string) (map[string][]byte, error)`, kid to key bytes.
  The package does not import `internal/ports`; the wiring connects the two.
- One read per call. It keeps no key material between calls and has no cache. Caching and
  refresh (a lazy first call, then every few minutes) are the application layer's job.
- Standard library only. No AWS SDK: the only call it needs is a signed HTTPS POST.
- **For the AWS Lambda function runtime only.** Its single credential source reads the
  environment variables the runtime sets. It does not read files, the instance metadata service,
  web identity tokens or profiles, and nothing here adds those. A container, a laptop or a
  Kubernetes pod uses the env or file key sources.
- It writes nothing to any log, file, stdout or stderr. A source-level test enforces this.

## Configuration

The infra module sets these on each function (`infra/modules/aws-lambda-instance/main.tf`); the
wiring reads them and passes them in `ssmkeys.Config`:

| Variable | Set by | Used as |
| --- | --- | --- |
| `RELAY_KEY_SSM_PATH` | infra module, for example `/push-relay/studyatrium` | `Config.PathPrefix` |
| `RELAY_KEY_TYPES` | infra module, for example `challenge,ticket,device-ref` | `ssmkeys.ParseKeyTypes` then `Config.KeyTypes` (the allow-list) |
| `AWS_REGION` | Lambda runtime | `ssmkeys.RegionFromEnv()` then `Config.Region` |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Lambda runtime | read by `ssmkeys.NewEnvCredentials()` on every request |

The wiring (`cmd/relay/wire.go`) builds the source only for `RELAY_KEY_SOURCE=ssm`, reading `AWS_REGION`,
`RELAY_KEY_SSM_PATH` and `RELAY_KEY_TYPES` (required, as the allow-list) through its configuration check, and
passes `ssmkeys.NewEnvCredentials()`:

```go
src, err := ssmkeys.New(ssmkeys.Config{
    Region:      cfg.AWSRegion,
    PathPrefix:  cfg.KeySSMPath,
    KeyTypes:    cfg.KeyTypes,
    Credentials: ssmkeys.NewEnvCredentials(),
})
```

A test in `cmd/relay` shows that `*ssmkeys.Source` satisfies `ports.KeySource`.

What `New` refuses (all as `ErrInvalidConfig`, before any request):

- a region that is not of the form `eu-central-1`;
- a path that is not absolute, has a trailing slash, an empty segment, a `.`/`..`-only segment, a
  wildcard, a `%` escape, whitespace, a control or non-ASCII character, or that is too long or too
  deep for `<path>/<key type>/<kid>` to be a valid parameter name (15 levels, 1011 characters;
  [name rules](https://docs.aws.amazon.com/systems-manager/latest/userguide/sysman-paramstore-su-create.html));
- an allow-list that is empty, has a duplicate, or names a type other than `ticket`, `challenge`,
  `device-ref`, `apns-production`, `apns-development`. A typo in `RELAY_KEY_TYPES` therefore fails
  at start, not at the first read. These are the *path* names (`device-ref` with a hyphen); the
  application layer asks for the same names (`ports.KeyTypeDeviceRef`), so nothing is mapped.

Bounds (options with the defaults shown): `WithTimeout` 10 s per request, `WithMaxPages` 10,
`WithMaxParameters` 50, `WithMaxResponseBytes` 512 KiB.

### The endpoint override cannot be set by accident

The endpoint is `https://ssm.<region>.amazonaws.com/`. The only way to change it is the Go option
`WithTestEndpoint(baseURL, rootCAs)`, which must be written into code; no environment variable,
file or flag is read for it (the only environment access in the package is `credentials.go`, which
reads the four variables above; a test parses the sources to prove it). It accepts `https` only
and keeps certificate checking on. Production wiring must not call it. A test sets
`AWS_ENDPOINT_URL_SSM`, `HTTPS_PROXY` and friends and shows that the request still goes to the
regional endpoint. There is no proxy support at all: the transport has no `Proxy` function.

## The request

`POST https://ssm.<region>.amazonaws.com/`, JSON protocol 1.1:

| Part | Value |
| --- | --- |
| `Content-Type` | `application/x-amz-json-1.1` |
| `X-Amz-Target` | `AmazonSSM.GetParametersByPath` |
| Body | `{"Path":"<RELAY_KEY_SSM_PATH>/<keyType>","Recursive":false,"WithDecryption":true,"MaxResults":10[,"NextToken":"..."]}` |
| Signature | AWS Signature Version 4, service `ssm`, signed headers `content-type;host;x-amz-date;x-amz-security-token;x-amz-target` |

`MaxResults` 10 is the largest value the API allows. The adapter follows `NextToken` for at most
`MaxPages` requests and `MaxParameters` parameters; a page may be empty and still carry a token
(the API reference says a page holds "between zero and `MaxResults`" items).

The signer is `internal/adapters/internal/sigv4` (importable only by the adapters; the rotation
tool's AWS adapter `awsrotate` shares it),
a pure function set; its tests use AWS's published vectors and the vectors of the TypeScript signer
in `edge/`.

## What `Keys` accepts

For the parameters directly under `<path>/<keyType>`:

1. **Name.** Must be exactly `<path>/<keyType>/<kid>`. A nested element, another prefix or key
   type, a different case, or the path itself is an error (`ErrInvalidKey`). The kid must have the
   syntax of `internal/core` (1..16 of letters, digits, `_`, `-`); a test pins the adapter's check
   to `core.NewKeyRing`.
2. **Type.** Must be `SecureString`. A `String` or `StringList` parameter would hold the key
   unencrypted: `ErrInsecureParameter`, naming the parameter name only.
3. **Value, by key type.** The value is ASCII text; anything else is refused.
   - `ticket`, `challenge`, `device-ref`: standard base64 of exactly 32 bytes (44 characters, one
     `=`), as `openssl rand -base64 32` prints it. **Tolerated:** one trailing `\n` or `\r\n`, because
     the tool prints one and an editor or a `file://` upload can keep it although the runbook strips it
     with `tr -d '\n'`. **Not tolerated:** URL-safe base64, missing padding, spaces, line breaks inside,
     a second newline, non-zero padding bits, 31 or 33 bytes.
   - `apns-production`, `apns-development`: one PEM block of type `PRIVATE KEY` (the PKCS#8 text of
     an Apple `.p8` file), 100 to 8192 bytes, no PEM headers, nothing before or after it except
     white space. **Tolerated:** white space around the block (the runbook uploads the downloaded file
     unchanged). The returned bytes are the block without that white space. The key itself is not
     parsed here; the push adapter does that.

The call fails as a whole when any parameter is bad: it returns no key rather than a partial ring.
That is deliberate (a rotation that leaves one malformed parameter should be noticed, not hidden),
and it is the application layer's decision whether to keep using its previous keys meanwhile.

No parameter under the path is `ErrNoKeys`, a kind of its own: it is not a transport problem and
retrying will not help until an operator creates a key.

The map and every slice in it are fresh on each call and belong to the caller.

## Errors

All errors are `*ssmkeys.Error` with a `Kind`; `errors.Is(err, ssmkeys.ErrThrottled)` and
`ssmkeys.Retryable(err)` are the two ways to branch. The text of an error names the kind, the HTTP
status, the service's error code, and at most a parameter name or key type. It never contains a
parameter value, a credential, the session token, the `Authorization` header, a signed request or
the service's free-text message (those messages can name account ids and resources, and are not
needed to act).

| Kind | When | Retryable |
| --- | --- | --- |
| `ErrInvalidConfig` | `New` refused the configuration | no |
| `ErrKeyTypeNotAllowed` | key type not in the allow-list; refused before any request | no |
| `ErrCredentials` | an `AWS_*` variable is missing or malformed (the error names the variable) | no |
| `ErrAccessDenied` | `AccessDeniedException`, `NotAuthorized`, `OptInRequired`, unknown 401/403 | no |
| `ErrRejectedCredentials` | `UnrecognizedClientException`, `InvalidSignatureException`, `IncompleteSignature` | no |
| `ErrExpiredToken` | `ExpiredTokenException` | **yes**: the next call reads the environment again |
| `ErrThrottled` | `ThrottlingException`, HTTP 429 | **yes**, with backoff |
| `ErrUnavailable` | HTTP 5xx, `InternalServerError`, `ServiceUnavailable`, HTTP 408 | **yes**, with backoff |
| `ErrKMSKey` | `InvalidKeyId` (key not found, disabled, pending deletion or import) | no, operator |
| `ErrInvalidRequest` | `ValidationException`, `InvalidNextToken`, other 4xx | no |
| `ErrTransport` | connection, TLS or own timeout | **yes** |
| `ErrCanceled` | the caller's context ended (`errors.Is(err, context.Canceled)` also works) | no |
| `ErrProtocol` | redirect, wrong content type, malformed JSON, repeated token, untrusted certificate | no |
| `ErrLimit` | more pages, parameters or bytes than the bounds | no |
| `ErrNoKeys` | nothing under the path | no |
| `ErrInsecureParameter` | a parameter is not a `SecureString` | no |
| `ErrInvalidKey` | bad name, kid or value, duplicate | no |

Codes and statuses come from the
[`GetParametersByPath` reference](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html)
and the [common errors](https://docs.aws.amazon.com/systems-manager/latest/APIReference/CommonErrors.html).
The code is read from the `X-Amzn-ErrorType` header, else from `__type`, else from `code` in the JSON
body, stripped of a namespace (`...#Code`) and of a `:...` suffix as the
[protocol description](https://smithy.io/2.0/aws/protocols/aws-json-1_1-protocol.html) asks, and
dropped unless it is 1 to 64 letters or digits. An unknown code is classified by HTTP status.

## IAM: what the adapter needs, and what the module grants

Needed by this adapter, per function and per key type it lists:

| Permission | On | Why |
| --- | --- | --- |
| `ssm:GetParametersByPath` | `arn:aws:ssm:<region>:<account>:parameter<path>/<keyType>` | The one API call. The request path has no trailing slash, so the resource is the path itself. |
| `kms:Decrypt` | the key that encrypts the parameters (the AWS managed key `alias/aws/ssm`), via Systems Manager | `WithDecryption: true`: Parameter Store calls KMS `Decrypt` on the caller's behalf, and the caller needs `kms:Decrypt` ([KMS encryption for SecureString parameters](https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html)). |

What `infra/modules/aws-lambda-instance/main.tf` grants (role of each function):

| Statement | Grant | Comparison |
| --- | --- | --- |
| `ReadOwnKeyTypesOnly` | `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath` on `<ssm_arn_prefix>/<type>` and `<ssm_arn_prefix>/<type>/*` for each of the function's key types | **Covers the need, and more.** Only `GetParametersByPath` on `.../<type>` is used. `GetParameter` and `GetParameters` and the `/*` resource are not used by this adapter. They are harmless to keep if another reader needs them, and could be trimmed to the one action and one resource per type. |
| `DecryptViaSsmForOwnPathOnly` | `kms:Decrypt` on `arn:aws:kms:<region>:<account>:key/*` with `kms:ViaService = ssm.<region>.amazonaws.com` and `kms:EncryptionContext:PARAMETER_ARN` like `<ssm_arn_prefix>/<type>/*` | **Matches how the service calls KMS.** The Parameter Store documentation states the encryption context is `PARAMETER_ARN` with the parameter's ARN, and a parameter `<prefix>/<type>/<kid>` has an ARN that matches `<prefix>/<type>/*`. `kms:ViaService` is the documented way to restrict use to a service. See the open point below. |
| `DenyLogWrites` | deny `logs:CreateLogGroup`, `CreateLogStream`, `PutLogEvents` | Compatible: the adapter logs nothing. |

Points that were checked against the documentation and ones that were not:

- The permission for `GetParametersByPath` is on the resource type `parameter` and is evaluated
  against the requested path ([Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awssystemsmanager.html):
  action `GetParametersByPath`, required resource `parameter*`). The API reference adds that "if a
  user has access to a path, then the user can access all levels of that path", which is why the
  adapter asks for `Recursive: false` and a path of exactly one key type.
- **Not verified:** that IAM evaluates `GetParametersByPath` for the request path `/a/b/ticket`
  (no trailing slash) against the resource `.../parameter/a/b/ticket` and not against
  `.../parameter/a/b/ticket/` or `.../ticket/*`. The module grants both `.../<type>` and
  `.../<type>/*`, so either reading is covered; a first real run will show which one is needed.
- **Not verified:** that the `kms:EncryptionContext:PARAMETER_ARN` condition is evaluated for a
  `GetParametersByPath` call exactly as for `GetParameter` (the documentation describes the context
  for "calls to encrypt and decrypt" a parameter in general). If a decrypt is refused with
  `AccessDeniedException`, this condition is the first thing to look at.
- The AWS managed key `aws/ssm` has no editable key policy, which is why the identity policy is the
  only place that narrows `kms:Decrypt` (as the module's comment says).

## Credentials and their rotation

The Lambda documentation lists `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and
`AWS_SESSION_TOKEN` as "the access keys obtained from the function's execution role"
([Defined runtime environment variables](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html#configuration-envvars-runtime)).
These are temporary credentials. The documentation I could read does not say whether the variables
of a running execution environment are updated in place, and says that Lambda terminates execution
environments "every few hours"
([execution environment lifecycle](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html)).
So the adapter does not assume either way: it reads the four variables again for **every request**
and holds none of them between requests, and a session token that has expired gives the retryable
`ErrExpiredToken`, after which the next call reads the environment again. A test changes the
variables between two calls and checks the second request is signed with the new ones.

A missing or malformed variable gives `ErrCredentials` naming the variable (never its value). The
shapes accepted are deliberately loose: an access key id of 16 to 128 letters and digits, a secret and
a session token of visible ASCII (16 to 128 and 16 to 4096 characters).

## Key rotation

The runbook adds a new parameter under a new kid and later deletes the old one. `Keys` returns every
kid present at the time of the call, so the overlap is visible on the next read; choosing the current
kid (the highest sortable one) is the application layer's job.

## Memory: what the code does and what Go cannot guarantee

The adapter reads the answer into one pre-sized buffer, keeps each parameter value as bytes (never as
a Go string), decodes into a fresh slice for the caller, and zeroes the response buffer, the copies of
the raw values and the decoding buffers when it is done, on success and on every failure path. The
signing key and its intermediate values are zeroed after use.

Go gives no guarantee beyond that. The TLS and HTTP libraries hold the data in their own buffers,
which cannot be zeroed from here; the runtime may copy memory (stack growth, garbage collector), and
the operating system may swap it; `json` and `pem` allocate internal copies. The credentials arrive
as Go strings, which are immutable. What is guaranteed is that the adapter itself keeps nothing after
`Keys` returns except what it hands to the caller. A Lambda environment that is frozen is not wiped
either.

## What is not verified

No automated test of this adapter runs against AWS. The deployed stack works, so the main path
(a path without a trailing slash with `Recursive: false`, the decrypt through Systems Manager, the
credential variables) has run for real. What was not recorded, and stays open: the points marked
"Not verified" above, the exact error codes and statuses the live service returns for each failure,
and whether a variable changes inside a running environment (the adapter reads them again on every
request, so it is correct either way).
