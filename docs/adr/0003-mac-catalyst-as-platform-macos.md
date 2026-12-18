# ADR 0003: Mac Catalyst as platform `macos`

- Status: accepted
- Date: 2026-12-10

## Context

ADR 0001 gave the Mac app local reminders only. Section 12 recorded Apple's statement that
`DCAppAttestService.isSupported` is `false` for Mac Catalyst apps, so a Mac could never attest and never
register at the relay. That was never tested on a real Catalyst build.

A Mac Catalyst build of StudyAtrium was tested on 2026-12-10 on macOS 27.2.1. It had no App Attest
entitlement and no provisioning profile:

- `isSupported` was `true`, and `attestKey` returned a genuine attestation (`fmt` `apple-appattest`, two
  certificates, a receipt, AAGUID `appattest` plus seven zero bytes, so the production environment).
- The credential certificate carries the macOS key policy extension `1.2.840.113635.100.8.6`, whose octet
  string is exactly the constant Apple documents for a Mac with system integrity protection and Full Security.
- The relying party hash is SHA-256 of `GAP8W46W8A.app.studylife.mobile`: team id and the code-signing
  identifier, which is the iOS app's App ID.
- On macOS 27.2.1 `generateAssertion` with an old key fails after a reboot (`com.apple.devicecheck.error`,
  code 0); a fresh key attests normally.

The same attestation, presented to the relay as `ios`, is accepted, because the iOS verifier ignores the
extension (see the amendment of 2026-12-18). A Mac with system integrity protection switched off can
register as an iPhone.

## Decision

1. **A Mac Catalyst build is the platform `macos`.** It is a platform of its own in the core, the tickets and
   the profile (`platforms.macos`), not a variant of `ios`. The platform is part of the sealed ticket and of
   the `device_ref` input, so nothing collides and no ticket or key has to migrate. Tokens are hexadecimal
   device tokens of 16 to 100 bytes. There are no Live Activities on a Mac: a registration for the type
   `liveactivity` is `type_not_allowed`.
2. **Capability decides, not a version number.** A Mac gets relay push if the app can attest and the relay
   accepts the attestation. The relay accepts it only when the key policy extension is present exactly once,
   strictly DER encoded, and equal to Apple's constant (system integrity protection and Full Security). Any
   other Mac, and any macOS version that does not produce that, is refused with `bad_attestation` and keeps
   local reminders. No macOS version is written into the relay or the app.
3. **Each platform has its own verifier, built from one place.** `appattest.New` is the iOS verifier and
   ignores the macOS key policy extension (amended 2026-12-18, see below); `appattest.NewMacOS` requires it.
   Both run the same Apple steps and the same root.
4. **One APNs gateway per configured platform.** The gateway takes its platform from its configuration and
   rejects a push for another one before anything is sent. Catalyst uses the app's App ID as topic and the
   production provider environment, so its request is byte-identical to the iOS request. A profile without a
   `macos` entry builds what it built before.
5. **No relay change for key loss.** The first registration without a ticket is always accepted and keeps the
   same `device_ref`, so a Mac that lost its key after a reboot attests a new key and registers again. The
   relay holds no state about keys and has no fraud metric, so there is nothing to clean up and no limit to
   adjust. The app caps the retry at one per run.
6. **Enabling it is a separate step.** The deployed profile gains `platforms.macos` only after the code of
   this decision is deployed: a build without it refuses to start with a profile that names an unknown
   platform. Registration of a Mac before that fails closed.

## Consequences

- A Mac is held to the same bar as a phone: genuine hardware attestation, plus a statement about its security
  configuration that the relay checks bytewise. A Mac with system integrity protection off cannot register.
- If Apple changes the constant, Macs stop registering until the relay's constant is updated, and they fall
  back to local reminders. Apple documents that it does not change across macOS versions.
- One real Mac attestation (macOS 27.2.1) is the golden test. Other macOS versions are untested; they are
  either accepted by the same rule or refused, which is the intended failure mode.
- On macOS 27.2.1 one new attested key per reboot is possible until Apple fixes the bug. Apple limits the
  number of attested keys per app. This is accepted.
- ADR 0001, sections 5 and 12 and `docs/adapters/appattest.md` are updated; the claim about what the provider
  receives (`docs/privacy-claims.md`, claim 13) now names the macOS tests.

## Not decided

- Whether macOS versions before 27 ever report `isSupported` for a Catalyst app, and what App Review sees.
  Neither changes the relay: it judges the attestation it receives.

## Amendment 2026-12-18: `ios` ignores the key policy extension again

On 2026-12-17 the `ios` verifier began to reject any attestation that carries extension
`1.2.840.113635.100.8.6` (PR #62). A real iPad (iPadOS, TestFlight build of StudyAtrium) then failed
registration with `rejected:bad_attestation` on 2026-12-18: iPadOS attestations carry the extension too, so
it does not tell a Mac from an iPhone or iPad. The only App Attest change since registration last worked was
#62.

- `appattest.New` (platform `ios`) ignores the extension again, as before 2026-12-17.
- `appattest.NewMacOS` (platform `macos`) is unchanged and strict: the extension must be present exactly once,
  strictly DER encoded, and equal to Apple's constant.
- Accepted remaining risk: a Mac with system integrity protection switched off could register as platform
  `ios`. It can only register itself and receive pushes for its own registration, exactly the situation
  before 2026-12-17. No other device or user is affected.
