# App Attest verifier (`internal/adapters/appattest`)

The adapter that verifies Apple App Attest attestations and assertions for the relay's registration
(ADR 0001, section 5). It imports the standard library, one CBOR decoder
(`github.com/fxamacker/cbor/v2`), the core's environment type (`internal/core`) and the attestation port's
identity type and proof-invalid error (`internal/ports`). It performs no network call, keeps no
state, and writes nothing to logs or disk.

Status: written against Apple's documentation and its published sample attestation. The automated tests use
generated proofs, with one exception: a real attestation from a Mac Catalyst build (platform `macos`, see
[Platform availability](#platform-availability)) is committed as a golden test. The deployed stack (README, "Status") has registered a real device
end to end, so a real attestation and a real assertion passed this verifier; that was a manual check, and no
test in this repository holds an iOS proof from a device. Which of the points under [Not verified](#not-verified)
that check settled has not been written down, so treat each of them as open until it is.

## How the relay uses it

1. First registration on an install: the device attests a fresh key. The core computes
   `hash = SHA-256(challenge || 0x0A || exact request body)` (`core.AttestationHash`) and the relay calls
   `VerifyAttestation(ctx, attestation, hash, app)`. The result is the attested public key, which goes into
   the encrypted ticket (`Ticket.AttestedKey`, 16 to 256 bytes).
2. Every renewal: the device sends an assertion over a fresh hash. The relay calls
   `VerifyAssertion(ctx, assertion, hash, publicKey, app)` with the key from the old ticket.

```go
v := appattest.New(clock) // iOS: trusts only the embedded Apple root; a nil clock means time.Now
// appattest.NewMacOS(clock) is the verifier of platform macos (Mac Catalyst): same root, same steps, strict key policy.
key, err := v.VerifyAttestation(ctx, attestation, hash, appattest.AppIdentity{TeamID: ..., BundleID: ..., Environment: core.EnvProduction})
err = v.VerifyAssertion(ctx, assertion, hash, key, app)
```

`AppIdentity` is the identity type of the attestation port (`ports.AppIdentity`; the package declares it as an
alias). Environment values are `core.EnvProduction` and `core.EnvDevelopment`, the profile's
`attest_environment`.

Every failure is one of the exported `*appattest.Error` values (`ErrRPID`, `ErrCounter`, `ErrNonceMismatch`,
`ErrEnvironment`, `ErrKeyPolicy`, ...): one per step, matched with `errors.Is`. Their text is constant and never contains
input bytes, certificates or keys. A cancelled context returns the context's error, an unusable identity
`ErrIdentity` (a configuration error, not a verdict on the device).

## The public key encoding

`VerifyAttestation` returns the key as an **uncompressed SEC1 (X9.62) P-256 point, 65 bytes: `0x04 || X || Y`**
(`PublicKeyLen`). Reasons:

- It is the one encoding Apple itself uses for the key identifier: Apple's step 5 hashes "the public key in
  `credCert` with X9.62 uncompressed point format", so `SHA-256(key)` is the key identifier. The key
  identifier can be recomputed from the ticket's key whenever it is needed.
- It is canonical: one byte string per key, no choice of compression, no ASN.1 wrapper to parse or to get
  wrong, and it is fixed-length, so a key of the wrong length is rejected before any parsing.
- It fits the ticket bound (16 to 256 bytes) with a wide margin and costs 88 characters in the ticket's
  base64url form.
- `ecdsa.ParseUncompressedPublicKey` parses it back and rejects any point that is not on P-256; the
  adapter additionally rejects every key that is not P-256 (`ErrPublicKey`) before returning one.

`TestAttestedKeyIsAnUncompressedP256PointThatAssertionsParseBack` pins the round trip and the relation to the
key identifier; `TestAssertionPublicKeyInput` covers every malformed key input.

## Apple's attestation steps, in code and test

Source: <https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server>
("Verify the attestation"), read on 2026-11-29. Apple's guide with a complete sample attestation:
<https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide>. The steps, as
Apple lists them (quoted for reference):

> 1. Verify that the `x5c` array contains the intermediate and leaf certificates for App Attest, starting
>    from the credential certificate in the first data buffer in the array (`credcert`). Verify the validity
>    of the certificates using Apple's [App Attest root certificate].
> 2. Create `clientDataHash` as the SHA256 hash of the one-time challenge your server sends to your app
>    before performing the attestation, and append that hash to the end of the authenticator data
>    (`authData` from the decoded object).
> 3. Generate a new SHA256 hash of the composite item to create `nonce`.
> 4. Obtain the value of the `credCert` extension with OID `1.2.840.113635.100.8.2`, which is a DER-encoded
>    ASN.1 sequence. Decode the sequence and extract the single octet string that it contains. Verify that
>    the string equals `nonce`.
> 5. Create the SHA256 hash of the public key in `credCert` with X9.62 uncompressed point format, and verify
>    that it matches the key identifier from your app.
> 6. Compute the SHA256 hash of your app's App ID, and verify that it's the same as the authenticator
>    data's `RP ID` hash.
> 7. Verify that the authenticator data's `counter` field equals `0`.
> 8. Verify that the authenticator data's `aaguid` field is either `appattestdevelop` if operating in the
>    development environment, or `appattest` followed by seven `0x00` bytes if operating in the production
>    environment.
> 9. Verify that the authenticator data's `credentialId` field is the same as the key identifier.
> 10. Verify the `apple_validation_category_01` value within the `extensions` CBOR dictionary in the
>     authenticator data.
> 11. Verify the `apple_bundle_version_01` value within the `extensions` CBOR dictionary in the
>     authenticator data.

Before step 1 the page requires that the attestation object "has the RFC 7049 data format with the expected
syntax": `fmt` is `apple-appattest`, `attStmt` holds `x5c` (credential certificate, then the intermediate)
and `receipt`, and `authData` is present. Apple's macOS-only note after step 4 (the `aclBlob` extension) is the
key policy of platform `macos`; the iOS verifier ignores it because iPadOS attestations carry it too (see
[Platform availability](#platform-availability)).

| # | Apple's step | Code (`internal/adapters/appattest`) | Tests |
| --- | --- | --- | --- |
| - | CBOR object, `fmt`, `attStmt.x5c`, `attStmt.receipt`, `authData` | `decodeAttestation` (`cbor.go`) | `TestAttestationFormatAndMembers`, `TestStrictDecodingOfTheAttestationObject`, `TestAttestationInputSize` |
| 1 | Chain from the credential certificate to Apple's root; validity | `verifyChain` (`attestation.go`), `appleRoots` (`root.go`) | `TestAttestationStep1ChainToTheTrustAnchor` (wrong root, missing or foreign intermediate, broken certificates, flipped signature), `TestAttestationStep1CertificateValidity` (expired, not yet valid, skew edges, expired intermediate), `TestProductionVerifierTrustsOnlyTheAppleRoot`, `TestEmbeddedRootFingerprint` |
| 2, 3 | `nonce = SHA-256(authData \|\| clientDataHash)` | `nonceOf` | `TestAttestationStep4NonceInTheCertificate`, `TestAttestationBindsToTheClientDataHash` |
| 4 | Nonce extension (OID 1.2.840.113635.100.8.2, DER) equals the nonce | `certificateNonce` | `TestAttestationStep4NonceInTheCertificate`: wrong nonce, nonce over other data, missing extension, not DER, wrong length, trailing bytes, missing or other explicit tag |
| 5 | SHA-256 of the credential certificate's key (X9.62 uncompressed) is the key identifier | `certificatePublicKey` derives the key and `keyID` in `verifyAttestation`; compared in step 9 | `TestAttestationStep5CredentialCertificateKeyMustBeP256`, `TestAttestedKeyIsAnUncompressedP256PointThatAssertionsParseBack` |
| 6 | SHA-256 of `<team id>.<bundle id>` equals the RP ID hash | `verifyAttestation` | `TestAttestationStep6RPIDHash` (other team, other bundle, bundle that extends the real one, swapped, missing separator, all zero) |
| 7 | `counter == 0` | `verifyAttestation` | `TestAttestationStep7CounterIsZero` |
| 8 | `aaguid` matches the expected environment | `aaguidMatches` (`authdata.go`) | `TestAttestationStep8AAGUIDNamesTheExpectedEnvironment` (development for production and the reverse, sandbox value, unknown values, unknown identity) |
| 9 | `credentialId` equals the key identifier | `verifyAttestation` | `TestAttestationStep9CredentialIDIsTheKeyIdentifier` (other key, zero, wrong lengths) |
| 10, 11 | `apple_validation_category_01`, `apple_bundle_version_01` | `checkExtensions` (`cbor.go`) | `TestAttestationExtensions` |
| - | Authenticator data layout, every offset length-checked | `parseAttestedData` (`authdata.go`) | `TestAttestationTruncatedAuthDataIsRejectedAtEveryLength` (every length from 0 to the end), `TestAttestationTrailingBytesAfterTheExtensionsAreRejected` |
| - | Not an Apple step: the COSE key in `authData` is the credential certificate's key | `coseMatches` | `TestAttestationCredentialKeyInTheAuthenticatorData`, `TestStrictDecodingOfTheCredentialKey` |
| - | The platform's key policy (extension 1.2.840.113635.100.8.6), run last: ignored on `ios` (iPadOS carries it too), exactly Apple's constant on `macos` | `keyPolicy` (`keypolicy.go`), set by `New` and `NewMacOS` | `TestAnIOSAttestationWithTheKeyPolicyExtensionIsAccepted`, `TestARealMacAttestationPresentedAsIOSIsAccepted`, `TestAMacOSAttestationIsRefusedUnlessTheKeyPolicyIsExactlyApples`, `TestARealMacAttestationVerifiesAsMacOS` |

### How the key identifier steps work without a client-supplied key identifier

Apple's text assumes the app sends the key identifier next to the attestation ("Use the decoded object,
along with the key identifier that your app sends"). The relay protocol does not send one. The steps are
satisfied by derivation: the verifier computes the key identifier itself as SHA-256 of the credential
certificate's key (step 5's computation) and compares it with the `credentialId` inside `authData` (step 9).
Both values are Apple's own definition of the key identifier, so a mismatch is a malformed or forged
attestation, and a match means the credential id names exactly the attested key. What is lost is only the
comparison with a value the app claims, which would be redundant: the app can claim nothing the two
Apple-signed values do not already pin down.

### Where the steps could not be performed as written

- **Step 5's comparison with the key identifier "from your app"**: replaced by the derivation above.
- **Steps 10 and 11 (extensions)**: Apple documents the names and types only through the sample (category
  `1` = "OS distributed executable", bundle version a string) and gives no list of acceptable values, and a
  stateless verifier has nothing to compare a bundle version with. The adapter checks what is documented:
  if the `extensions` map is present, it must be a well-formed CBOR map without duplicate keys,
  `apple_validation_category_01` must be a 32-bit unsigned value (the sample carries it as a 4-byte string,
  an unsigned integer is accepted as well) and `apple_bundle_version_01` a text string of at most 256
  bytes. **No value is enforced, and absent extensions are accepted**, because attestations from before
  these steps existed carry none. This is the one place where a step is only partly performed.
- **The receipt** (Apple's "Store the public key and receipt", "assessing fraud risk") is parsed for
  presence only. See the next section.

## Apple's assertion steps, in code and test

Same source page ("Verify the assertion"). The steps, as Apple lists them:

> 1. Compute `clientDataHash` as the SHA256 hash of `clientData`.
> 2. Concatenate `authenticatorData` and `clientDataHash`, and apply a SHA256 hash over the result to form
>    `nonce`.
> 3. Use the public key that you store from the attestation object to verify that the assertion's
>    `signature` is valid for `nonce`.
> 4. Compute the SHA256 hash of the client's App ID, and verify that it matches the `RP ID` in the
>    authenticator data.
> 5. Verify that the authenticator data's `counter` value is greater than the value from the previous
>    assertion, or greater than `0` on the first assertion.
> 6. Verify that the embedded challenge in the client data matches the earlier challenge to the client.
> 7. Verify the `validationCategory` within the `extensions` CBOR dictionary in the authenticator data.
> 8. Verify the `bundleVersion` within the `extensions` CBOR dictionary in the authenticator data.

| # | Apple's step | Code | Tests |
| --- | --- | --- | --- |
| - | CBOR object with `signature` and `authenticatorData` | `decodeAssertion` (`cbor.go`) | `TestAssertionMembersAndSize`, `TestStrictDecodingOfTheAssertionObject` |
| 1 | `clientDataHash` | The caller's: the core computes `AttestationHash` (challenge, `0x0A`, exact body) and passes the 32 bytes in | `TestAssertionBindsToTheClientDataHash` (uses `core.AttestationHash`) |
| 2 | `nonce = SHA-256(authenticatorData \|\| clientDataHash)` | `nonceOf` | `TestAssertionStep3SignatureConstruction` |
| 3 | Signature valid for `nonce` under the stored key | `verifyAssertion` (`assertion.go`), `parsePublicKey` | `TestAssertionStep3SignatureConstruction` (right construction; five wrong ones; another key; malformed DER; trailing bytes; raw instead of DER; tampered data; both S forms), `TestAssertionRejectsAnotherKey`, `TestAssertionPublicKeyInput` |
| 4 | RP ID hash | `verifyAssertion` | `TestAssertionStep4RPIDHash` |
| 5 | Counter greater than the previous one, or than 0 on the first assertion | `verifyAssertion`: only `> 0` is possible | `TestAssertionStep5CounterIsGreaterThanZero`, `TestAssertionAcceptsAValidObject` (counters 1, 4711, 4294967295), `TestAssertionReplayWithTheSameHashIsAcceptedByAStatelessVerifier` |
| 6 | Embedded challenge matches the earlier challenge | Covered by the hash: `clientDataHash` includes the challenge, and the core verified its MAC and expiry before calling the adapter | `TestAssertionBindsToTheClientDataHash` |
| 7, 8 | `validationCategory`, `bundleVersion` in the extensions | `checkExtensions` | `TestAssertionExtensions`, `TestAssertionAcceptsAValidObject` (with and without extensions) |
| - | Authenticator data layout (37 bytes, optional extensions) | `parseAssertedData` | `TestAssertionTruncatedAuthenticatorDataIsRejectedAtEveryLength` |

### What is signed, and how

Apple's text says only "valid for `nonce`". The adapter follows the common implementation of the format
(the same as WebAuthn's ES256): the signature is ASN.1 DER ECDSA over **SHA-256 of the nonce**, so the digest
that ECDSA verifies is `SHA-256(SHA-256(authenticatorData || clientDataHash))`. Verifying the nonce itself
as the digest, the tempting reading, does not verify a genuine assertion; `TestAssertionStep3SignatureConstruction`
proves that the right construction passes and that this and four other constructions fail. **Apple publishes
no sample assertion, so this construction is not checked against a real one.** It is the first thing the
real-device test must settle.

The signature has no low-S requirement in the standard (ECDSA signatures `(r, s)` and `(r, n - s)` are both
valid), and the adapter does not invent one; the test shows both forms verify.

## What a stateless verifier cannot do

| Apple's expectation | Why it cannot be done | Consequence and accepted limit |
| --- | --- | --- |
| Remember the key identifier and public key per user, and check that a key is not already associated with another user | The relay stores nothing. | The attested key travels in the encrypted ticket, which is the relay's only record. A ticket for the same key can be issued again for the same token and server; ADR 0001 section 5 accepts that. |
| Compare the assertion counter with the stored one | There is no store. | The counter is required to be greater than 0, and is returned to nobody. A captured assertion replays only within the five-minute challenge, and yields a ticket for the same token and server (ADR 0001 section 5). `TestAssertionReplayWithTheSameHashIsAcceptedByAStatelessVerifier` pins this. |
| Verify and store the receipt, and ask Apple for the fraud-risk metric (the count of attested keys per device) | The call to Apple's `attestationData` endpoint needs a network call, an APNs-style JWT credential and a stored receipt to refresh. | The receipt is checked for presence and otherwise ignored. The relay therefore cannot detect one compromised device that attests many keys; it accepts any genuine device's key. Rate limits per server (ADR section 8) and the five-minute challenge are the remaining defences. Out of scope here; if ever needed it is a separate adapter behind its own port. |
| Check the bundle version and validation category against expectations | Apple publishes no acceptable values and a bundle version has nothing stateless to compare with. | Shape only (see above). |

## Time and certificate validity

Apple's credential certificates are short-lived: the sample in Apple's validation guide is valid from
2026-04-20 18:13:12 to 2026-04-23 18:13:12 UTC, three days. The intermediate in the same sample is valid until
2030-03-13, the root until 2045-03-15. The relay verifies an attestation right after the device made it, at
registration, so the chain is validated at the verifier's clock ("now"). Apple documents no validity period;
three days is what the sample shows, and the adapter does not depend on it: it accepts whatever window the
certificate has, if it contains "now".

Clock skew tolerated: `CertificateSkew = 5 minutes`, the length of the challenge. A leaf that is at most five
minutes from its window is verified at the nearest instant inside the window; further away is
`ErrCertValidity`. An expired intermediate is `ErrCertValidity` as well. The assertion step needs no certificate
and no clock.

## Input bounds and CBOR options

| Bound | Value | Why |
| --- | --- | --- |
| `MaxAttestationBytes` | 16 KiB | A real attestation is about 6 KB (the sample: 5,906 bytes, of which the receipt is 3,977). Checked before decoding (`ErrTooLarge`). |
| `MaxAssertionBytes` | 2 KiB | A real assertion is about 150 bytes. Checked before decoding. |
| `x5c` | 1 to 4 certificates, none empty | Apple documents a credential certificate and an intermediate. |
| `credentialId` | exactly 32 bytes | Apple's field list (a SHA-256). Checked before slicing. |
| Bundle version | at most 256 bytes | Bounds a text field nobody compares. |
| Authenticator data | every offset is checked against the length before slicing | `parseAttestedData`, `parseAssertedData`; tested at every truncation length. |

CBOR decoding (`strictOptions` in `cbor.go`): duplicate map keys are an error; indefinite lengths are
forbidden; tags are forbidden; nesting is at most 4 levels, arrays at most 16 elements and maps at most 16
pairs (the decoder's minimum settings, large enough for every Apple object); invalid UTF-8 is an error;
member names match case-sensitively; trailing bytes after the object are an error. The COSE key is decoded
with the same rules and additionally rejects unknown members. Unknown members of the attestation and
assertion objects themselves are ignored: nothing the verification trusts depends on them, so they cannot
change the verdict, and Apple adding a member must not break registration. Each defect has a test paired with a
control that has no defect (`TestStrictDecodingOf...`).

## The dependency

`github.com/fxamacker/cbor/v2` v2.10.0 (released 2026-10-28), licence MIT, plus its one dependency
`github.com/x448/float16` v0.8.4 (MIT). It is the repository's only third-party module. The reason is to
parse attacker-controlled CBOR with a maintained and fuzzed library with these hard limits built in
(nesting, element counts, duplicate keys, indefinite lengths, tags) rather than a hand-written decoder.
The licence is permissive and compatible with AGPL-3.0-only; the repository's REUSE annotation
(`**` = AGPL-3.0-only) covers the files of this repository, and the module's code is not copied into it.

## The embedded root

`apple_app_attestation_root_ca.crt` (PEM text; the extension is `.crt` because the repository ignores `*.pem`)
is the Apple App Attestation Root CA.

- Source: <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem> (listed on
  <https://www.apple.com/certificateauthority/private/>), downloaded 2026-11-29.
- Certificate: `CN=Apple App Attestation Root CA, O=Apple Inc., ST=California`, ECDSA P-384 with SHA-384,
  valid 2020-03-18 to 2045-03-15, `CA:TRUE`.
- SHA-256 fingerprint of the certificate (DER): `1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932`.
- SHA-256 of the file as downloaded: `c778d09ac341f7fd9f8f3b19e2b815af6aed4ad4490e1e92c05cb355212a5013`.

Apple's page does not publish a fingerprint; the values above were computed from the file and are asserted
in `TestEmbeddedRootFingerprint`, so a swapped file fails the build. The file comes straight from apple.com over HTTPS;
the fingerprint has not been compared with a second, independent source.

The production `Verifier` is created only by `New`, which uses the embedded pool. There is no option, field
or exported function to give it another root: tests inject their own root through an unexported constructor
that lives in a `_test.go` file. `TestProductionCodeHasNoPathToAnotherRoot` parses the package's non-test
files and fails if a `Verifier` is built anywhere but `New`, if a certificate pool is created anywhere but the
two known places, if `VerifyOptions.Roots` is set from anything but the verifier's field, or if an exported
function takes a certificate or a pool; `TestProductionVerifierTrustsOnlyTheAppleRoot` shows that a chain
valid for a test root is `ErrCertChain` for `New`.

## No network, no state, no logging

`TestProductionImportsAreAllowListed` fails if a non-test file imports anything beyond the crypto, encoding,
CBOR, embed, time and a few plain standard packages (`context`, `errors`, `math`, `sync`, `encoding/base64`), the core and the
ports: no `net`, `os`, `log`, `fmt`. `TestNothingIsWrittenWhileVerifying`
runs every kind of verification with standard output, standard error, the `log` package and the default
`slog` handler redirected and requires all of them to stay empty. `TestErrorsAreTheSentinelsAndNeverContainInput`
requires every error to be one of the step sentinels, and that no 8-byte prefix of any input appears, in hex,
base64 or raw, in any formatting of the error.

## Platform availability

From Apple's documentation (pages read 2026-11-29; all quoted or paraphrased from them):

- **Devices:** "Not all device types support the App Attest service"; check `DCAppAttestService.isSupported`
  first (<https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported>).
- **Mac Catalyst:** Apple's `isSupported` page says that the call is `false` on a Mac, "This includes Mac
  Catalyst apps, and iOS or iPadOS apps running on Apple silicon". A real Mac Catalyst build on macOS 27.2.1
  contradicts that page: `DCAppAttestService.isSupported` was `true`, and `attestKey` returned a genuine
  attestation (captured 2026-12-10, production environment, no App Attest entitlement and no provisioning
  profile in the build). The relay serves it as platform `macos` (ADR 0003); the next section lists what is
  verified. On a macOS version or a Mac that does not attest, the app does not register and the Mac keeps local
  reminders; the relay never sees it. Whether older macOS versions ever report `isSupported` for a Catalyst app
  is unverified.
- **App extensions:** the `isSupported` page says that "most extensions don't support App Attest", that
  `generateKey` fails in an extension regardless of `isSupported`, and that the only supported ones are watchOS
  extensions on watchOS 9 or later. The "Establishing your app's integrity" page says "Action, extensible SSO,
  and watchOS extensions are supported. All other extension types are not supported". The two pages differ; for
  the relay the attestation is made in the app, not in an extension, so this does not change the design.
- **Simulator:** the pages above do not mention the simulator. ADR 0001 states that the simulator does not
  register; this adapter cannot see the difference (a simulator cannot produce a chain to Apple's root).
- **Development versus distribution:** an app run from Xcode uses the App Attest sandbox
  (`com.apple.developer.devicecheck.appattest-environment` = `development`, the default when the
  entitlement is omitted); its `aaguid` is `appattestdevelop` per the validation page. The page "Preparing to
  use the App Attest service" says that "your app always operates in production mode after distribution, whether
  through TestFlight, the App Store, or the Apple Developer Enterprise Program", with `aaguid` `appattest`
  followed by seven zero bytes. The entitlement can force a development build into production. **That same
  page names the sandbox value `appattestsandbox`**, which differs from the validation page's
  `appattestdevelop`; both are 16 bytes and the adapter accepts both for the development environment.
  Keys and receipts of the two environments cannot be mixed.
- **App Review:** Apple's pages say nothing about App Attest during App Review. Whether a reviewer's device attests normally
  is unknown; it is on ADR section 12's list and stays there. If it fails, the relay's registration fails for the reviewer
  and the app falls back to local reminders, which is what the ADR expects for devices without App Attest.
- **Rate limits (Apple's side):** "fewer than 100 request per second across all installations" for
  `attestKey`, and a ramp of no more than 10 million users a day per app.

## Platform `macos` (Mac Catalyst)

Platform `macos` is a Mac Catalyst build of the app. It has the App ID of the iOS app, the same APNs topic and
the production provider environment, and its own verifier, `NewMacOS`. The attestation object has the format
of iOS (`fmt` is `apple-appattest`, `attStmt` has two certificates and a receipt, `authData` has the same
layout). The differences are all in the credential certificate and the relying party.

| # | What | Apple's text or the measured fact | Code | Tests |
| --- | --- | --- | --- | --- |
| 1 | Key policy extension | Apple's macOS note after step 4: the credential certificate carries OID `1.2.840.113635.100.8.6` (the key's access control list, `aclBlob`). "Decode the sequence and extract the single octet string that it contains", and compare it with the constant for a Mac with system integrity protection and Full Security (base64 `MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB`, 66 bytes). Apple: it should never change across macOS versions. A Mac with SIP off or a lower security level produces another value. | `requireMacOSKeyPolicy` (`keypolicy.go`) | `TestAMacOSAttestationIsRefusedUnlessTheKeyPolicyIsExactlyApples`, `TestTheMacOSConstantIsAppleOne`, `TestARealMacAttestationVerifiesAsMacOS` |
| 2 | Exact form of the extension | Measured on the real attestation: the extension is not critical, and its value is `SEQUENCE { [3] EXPLICIT { OCTET STRING } }` with the 66-byte constant as the octet string (`30 46 a3 44 04 42 ...`). The comparison is on the raw octets, not on a text form. Strict DER: present exactly once, nothing after the sequence, any other tag, length form or second element is refused. | `requireMacOSKeyPolicy`, `keyPolicyExtension` | the same table, with a mutation per defect |
| 3 | Everything else on the leaf | The leaf also carries `1.2.840.113635.100.8.5`, `.7` (and `.6`), all non-critical. They are not interpreted. A critical `.6` would fail in the chain check, which does not understand it (fail closed). | `verifyChain` | `TestAnIOSAttestationWithoutTheMacOSKeyPolicyStillVerifies` |
| 4 | Relying party | On macOS the RP ID hash is SHA-256 of `<team id>.<code-signing identifier>`. For the StudyAtrium Catalyst build that is `GAP8W46W8A.app.studylife.mobile`, the iOS app's App ID, so the profile entry of `macos` carries the same `bundle_id`. The team id is public (the App Store lists it). | step 6, `verifyAttestation` | `TestARealMacAttestationVerifiesAsMacOS`, `TestTheRealMacAttestationIsRefusedWhenAnyOtherInputChanges` |
| 5 | Environment | The AAGUID is `appattest` followed by seven zero bytes (production) although the build had no App Attest entitlement. | step 8 | the same two tests |
| 6 | iOS ignores it | iPadOS attestations carry `.6` as well: a real iPad was refused with `bad_attestation` on 2026-12-18 while the ios verifier rejected the extension (2026-12-17). The ios verifier therefore does not interpret it, as before 2026-12-17. Accepted remaining risk: a Mac with SIP off could register as `ios` and then only receives pushes for its own registration ([ADR 0003](../adr/0003-mac-catalyst-as-platform-macos.md), amendment 2026-12-18). | `ignoreKeyPolicy` | `TestAnIOSAttestationWithTheKeyPolicyExtensionIsAccepted`, `TestARealMacAttestationPresentedAsIOSIsAccepted`, `TestTheIOSVerifierAcceptsAttestationsThatTheMacOSVerifierAccepts` |

Every failure of this check is `ErrKeyPolicy`, a proof verdict like the others (`bad_attestation`).

The golden fixture is `internal/adapters/appattest/testdata/macos-attestation.json`: the key id, the client data
hash and the attestation object as base64, as returned by `DCAppAttestService` on that Mac. It chains to the real
Apple root, so the tests run the production verifier with a fixed clock (2026-12-10 20:20 UTC) inside the
three-day validity of its credential certificate. It holds no secret: an attestation names a public key and is
bound to one challenge.

### What the app and the relay do on a Mac

- **First registration without a ticket is always accepted.** The relay keeps no record of keys. A Mac that lost
  its key attests a new one with no ticket and registers again; `device_ref` is derived from the `server_id`
  and the push token, so it is the same one as before, and the server's row stays valid.
- **Key loss after a reboot (macOS 27.2.1).** Observed on that version: after a reboot `generateAssertion` with
  the old key fails with `com.apple.devicecheck.error` code 0, while a fresh key attests normally. The relay
  does nothing about it: the app attests a new key and registers without a ticket, as above. A fix is reported
  for macOS 27.3; that is not verified here. Apple limits attested keys per app, and the relay has no
  fraud metric, so one new key per reboot is accepted.
- **Live Activities** do not exist on a Mac: a `macos` token rule has no activity token, and a registration for
  the type `liveactivity` is `type_not_allowed`.
- **Rate limits** are the same as for iOS.

## Not verified

- **No test holds an attestation or an assertion from a real device.** A real device has registered against the
  deployed stack (manual check, see the status line), but the outcome was not recorded per point below. The
  attestation path was additionally exercised, outside the test suite and without committing it, against the
  sample in Apple's validation guide (see below); the assertion path has no sample at all.
- The assertion signature construction (SHA-256 of the nonce, DER) is taken from the format's common
  implementations, not from Apple's text.
- Which `apple_validation_category_01` and `apple_bundle_version_01` values real builds carry (development,
  TestFlight, App Store) is unknown; the adapter does not enforce them.
- Whether real attestations always carry a 32-byte credential id, a 77-byte key and flags `0x40` (the sample
  does; Apple's flags are not documented, and the adapter ignores the flags byte).
- Behaviour in App Review (above), and on any macOS version other than 27.2.1: the one Mac attestation in the tests
  comes from that version. Another version or a Mac with a different security configuration is refused unless it
  carries the exact constant, which is the intended failure mode.

The Apple sample (team `1234567890`, bundle `com.example.myapp`, challenge `example_server_challenge`) is
**not committed**: Apple's documentation carries no licence that allows redistributing it, so it is not
included as a fixture. Run against it with the clock set inside its validity window (2026-04-21), the chain
verified to the embedded Apple root, the nonce extension equalled `SHA-256(authData || challenge)`, the RP ID,
counter, `aaguid` (production), credential id, COSE key and extensions all passed. Two oddities in that guide:
it appends the raw challenge string, not its SHA-256, as the "client data hash", and its "expected public key
SHA256 hash" differs from its own `credentialId` (the credential id matches the SHA-256 of the key
computed from the certificate). The generator in the tests reproduces the sample's layout (77-byte COSE key,
flags `0x40`, extensions after the key, 32-byte credential id); `TestGeneratedAuthDataHasTheShapeOfApplesSample`
checks it.

### What the first real-device test must check

1. A development build on a device attests a fresh key with a known `clientDataHash` (32 bytes). The adapter
   returns the key, and `SHA-256(key)` equals the key identifier `generateKey` returned.
2. The `aaguid` the device produces in development (`appattestdevelop` or `appattestsandbox`) and, from a
   TestFlight build, in production.
3. The same key then asserts over a fresh hash and the verification succeeds; this settles the signature
   construction. The counter of the first assertion is 1.
4. The values of `apple_validation_category_01` and `apple_bundle_version_01` in attestations and in
   assertions (and whether assertions carry extensions at all), so that a policy can be decided.
5. A renewal with an expired-but-renewable ticket's key (the assertion needs no certificate).
6. The certificate validity of a real credential certificate and the real clock difference between a device
   and the relay.
7. An App Review binary (ADR section 12). The Mac Catalyst build is covered by the golden fixture.

## How the wiring uses it

- The port is `VerifyAttestation(ctx, attestation, hash, app)` and `VerifyAssertion(ctx, assertion, hash,
  publicKey, app)`. The exported `Verifier` has exactly these methods and a test asserts that it satisfies
  `ports.AttestationVerifier`.
- The step errors and the port: every failure of a step is a verdict on the proof and matches
  `ports.ErrProofInvalid` under `errors.Is` (the application layer then answers `rejected`,
  `bad_attestation` or `bad_assertion`). `ErrIdentity` is a configuration error of the relay and does not
  match, and neither does a context error: those end as `unavailable` with `handed_off` false. The table of
  every exported failure and its class is in `proof_error_test.go`, which fails when a failure is added
  without being classified. A certificate that is not valid at the relay's time (`ErrCertValidity`) is a
  proof failure too; it also appears when the relay's own clock is wrong, which a health check of the
  platform clock would reveal.
- `Ready` reports that the trust anchor and the clock are in place; it makes no call.
- Pass a clock that is the relay's `Clock` (the adapter's `Clock` interface has the same method).
