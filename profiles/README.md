# App profiles

One file per app: `profiles/<app id>.json`. The file is the reviewed configuration of one relay
instance (contract README, section 8; shape in `contract/relay.v1/profile.schema.json`, a complete
fictional example in `contract/relay.v1/example-profile.json`). It holds no secret and no user data. The
deploy workflow packs it into the function package at the path of `TF_VAR_profile_path`, and the relay
reads it from there (`RELAY_PROFILE_PATH`); see `docs/ops/aws-setup.md`, section 6.

The relay refuses to start with a profile it does not accept, and a push function refuses to start when
the delivery settings of the profile lack something the gateway needs (the error names the setting).

## Status: `studyatrium.json` does not exist yet

It is not committed because two of its values cannot be established from public sources, and none is
guessed.

### Known, with the source

| Value | Source |
| --- | --- |
| bundle id `app.studylife.mobile` | `lukislp/studylife-app`, `README.md` ("app.studylife.mobile: iOS app, also the Mac Catalyst app") and `scripts/apple/entitlements/ios-app.plist` |
| push types `alert`, `background`, `liveactivity` | requested for the first app |
| push-to-start off, no free-text Live Activity fields | requested for the first app |
| Live Activity state fields | `native/ios-liveactivity/TimerActivityAttributes.swift` in the same repository (read at commit `7ce8ec2`) |
| environments: `production` only, `attest_environment` `production` | a proposal: the app's entitlement `aps-environment` is `production` for TestFlight and App Store builds, and App Attest uses production there. A development build would need `development` in `environments` and a second profile for a development instance, because a profile names one attestation environment. |

The content state of the Live Activity, as the Swift type declares it (and as its `Codable` code reads it;
`endsAt` travels as Unix seconds, a JSON number): `endsAt` Date, `isBreak` Bool, `isPaused` Bool,
`secondsLeft` Int, `phaseTotalSeconds` Int, `round` Int, `totalRounds` Int. The attributes type is
`TimerActivityAttributes` with one field, `title`, which is not needed while push-to-start is off.

### Needs the owner

- **The Apple team id** (10 upper-case letters or digits). The public repository holds only placeholders
  (`YOUR_TEAM_ID`, a test value in its scripts) and takes the real one from the secret `APPLE_TEAM_ID`.
- **The two fallback keys** (`fallback_body_key`, optionally `fallback_title_key`): keys of the app's string
  table for the neutral text of an alert the extension cannot decrypt. The public repository has no
  notification service extension and no such strings, so the keys do not exist yet.
- The **limits** per urgency and the numeric **bounds** of the state fields below (the numbers are a
  proposal, taken from nothing but common sense).
- Whether `alert_keys` are wanted (alerts of a Live Activity by key). Without them the profile needs no
  naming rule for them.

### Skeleton

Replace every `<...>`; the bounds are a proposal. Do not commit placeholders: the file must parse.

```json
{
  "app_id": "studyatrium",
  "platforms": {
    "ios": {
      "team_id": "<10 characters>",
      "bundle_id": "app.studylife.mobile",
      "environments": ["production"],
      "attest_environment": "production",
      "delivery_settings": {
        "fallback_body_key": "<key of the app's string table>"
      }
    }
  },
  "types": ["alert", "background", "liveactivity"],
  "urgency": ["normal", "time_sensitive"],
  "limits": {
    "normal": { "requests": 60, "window_seconds": 60 },
    "time_sensitive": { "requests": 30, "window_seconds": 60 }
  },
  "liveactivity": {
    "state": [
      { "name": "endsAt", "kind": "number", "required": true, "min": 0 },
      { "name": "isBreak", "kind": "boolean", "required": true },
      { "name": "isPaused", "kind": "boolean", "required": true },
      { "name": "secondsLeft", "kind": "integer", "required": true, "min": 0, "max": 86400 },
      { "name": "phaseTotalSeconds", "kind": "integer", "required": true, "min": 0, "max": 86400 },
      { "name": "round", "kind": "integer", "required": true, "min": 0, "max": 1000 },
      { "name": "totalRounds", "kind": "integer", "required": true, "min": 0, "max": 1000 }
    ],
    "free_text_fields": [],
    "push_to_start": false
  }
}
```

The delivery settings the iOS gateway knows are listed in `docs/adapters/apns.md`.
