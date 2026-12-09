# App profiles

One file per app: `profiles/<app id>.json`. The file is the reviewed configuration of one relay
instance (contract README, section 8; shape in `contract/relay.v1/profile.schema.json`, a complete
fictional example in `contract/relay.v1/example-profile.json`). It holds no secret and no user data. The
deploy workflow packs it into the function package at the path of `TF_VAR_profile_path`, and the relay
reads it from there (`RELAY_PROFILE_PATH`); see `docs/ops/aws-setup.md`, section 6.

The relay refuses to start with a profile it does not accept, and a push function refuses to start when
the delivery settings of the profile lack something the gateway needs (the error names the setting).

A test loads every profile of this directory the way the binary does and builds the gateway
configuration from it (`cmd/relay/profiles_test.go`), so a profile a function would refuse at start fails
in CI. The file name is the app id.

## `studyatrium.json`

| Value | Source |
| --- | --- |
| team id `GAP8W46W8A` | given by the owner, 2026-11-30 (a team id is part of every App ID and no secret) |
| fallback keys `push.fallback.title`, `push.fallback.body` | owner decision 2026-11-30. The keys are names only: the app's string table and its notification service extension do not have them yet, they come with the app change that adds relay push. Until then an alert that cannot be decrypted would show the raw key. |
| limits: 60 `normal` and 300 `time_sensitive` requests per server and minute | owner decision 2026-11-30. `time_sensitive` was raised from 30 the same day: every timer phase change of a Live Activity is a `time_sensitive` push, and one server identity sends for all of its users. The limit is enforced by the edge worker, so the `RL_SERVER_TIME_SENSITIVE` limit of the app's worker configuration must carry the same number (`docs/ops/cloudflare-setup.md`, section 1). |
| urgency without `critical` | owner decision 2026-11-30 |
| `alert_keys` `phase.focus` and `phase.break`, three numeric arguments each (round, total rounds, minutes of the phase) | owner decision 2026-11-30: a timer phase change is announced with fixed texts and numbers, without the name of the timer mode. The key names and the naming rule are a proposal of the author of the file. With the rule in `delivery_settings` the app's string table needs `liveactivity.phase.focus.title`, `liveactivity.phase.focus.body`, `liveactivity.phase.break.title` and `liveactivity.phase.break.body`; title and body receive the same three arguments as strings. |
| bounds of the numeric state fields | a proposal of the author of the file, not an owner decision: a phase of at most one day, at most 1000 rounds |
| bundle id `app.studylife.mobile` | `lukislp/studyatrium-app`, `README.md` ("app.studylife.mobile: iOS app, also the Mac Catalyst app") and `scripts/apple/entitlements/ios-app.plist` |
| push types `alert`, `background`, `liveactivity` | requested for the first app |
| push-to-start off, no free-text Live Activity fields | requested for the first app |
| Live Activity state fields | `native/ios-liveactivity/TimerActivityAttributes.swift` in the same repository (read at commit `7ce8ec2`) |
| environments: `production` only, `attest_environment` `production` | a proposal: the app's entitlement `aps-environment` is `production` for TestFlight and App Store builds, and App Attest uses production there. A development build would need `development` in `environments` and a second profile for a development instance, because a profile names one attestation environment. |

The content state of the Live Activity, as the Swift type declares it (and as its `Codable` code reads it;
`endsAt` travels as Unix seconds, a JSON number): `endsAt` Date, `isBreak` Bool, `isPaused` Bool,
`secondsLeft` Int, `phaseTotalSeconds` Int, `round` Int, `totalRounds` Int. The attributes type is
`TimerActivityAttributes` with one field, `title`, which is not needed while push-to-start is off.

## Adding a profile

A new app needs: the Apple team id (10 upper-case letters or digits), the bundle id, the fallback keys
(`fallback_body_key`, optionally `fallback_title_key`: keys of the app's string table for the neutral text
of an alert the extension cannot decrypt), the limits per urgency, and, for Live Activities, the state
fields with their bounds. `alert_keys` (alerts of a Live Activity by key) need a naming rule in the
delivery settings.

The skeleton below has the shape of `studyatrium.json`. Replace every `<...>`. Do not commit
placeholders: the file must parse.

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
