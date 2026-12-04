# PushRelay.Client (.NET)

The server-side client library for [`relay.v1`](../../contract/relay.v1/README.md): what a self-hosted
server needs to push through a relay. Licence: Apache-2.0.

- the server's **Ed25519 identity** and its `server_id`,
- **building and signing envelopes** (`alert`, `background`, `liveactivity`) with the exact-bytes rule,
- **end-to-end encryption** of alert content (AES-256-GCM, AAD, padding),
- **sending**, and turning the relay's typed result into a **recommended server action**,
- an **optional retry helper** that follows the contract's retry rules and nothing more.

It stores nothing, logs nothing, talks to nobody but the relay and knows no app beyond the app id you
give it. The rules every client library follows are in [`../BEHAVIOUR.md`](../BEHAVIOUR.md).

**Not published yet.** No NuGet package is built or pushed from this repository; publishing is a
later owner decision. Until then reference the project (`src/PushRelay.Client`).

Target: .NET 10, nullable enabled, warnings are errors. One dependency:
[`BouncyCastle.Cryptography`](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0, used
only for Ed25519 (the .NET base class library has no Ed25519 signing). It is managed code: no native
library, nothing to load in a Linux container on x64 or arm64.

## Layers

| Layer | Where | What |
| --- | --- | --- |
| Pure core | `Core/`, `ServerIdentity`, `AlertContentCipher`, `ServerActions`, `RetryPolicy`, the value types | No I/O, no clock, no randomness of its own: time and random bytes are injected. |
| Ports | `Ports.cs` | `IRelayTransport`, `IClock`, `IRandomSource`, `IDelay`. |
| Adapters | `Adapters/` | `HttpRelayTransport` (`HttpClient`), `SystemClock`, `SystemRandomSource`, `TaskDelay`. |

## Usage

```csharp
using PushRelay.Client;
using PushRelay.Client.Adapters;

// 1. The server's identity. Generate it once and keep the 32-byte private key in your secret store.
//    The library never writes it anywhere.
using ServerIdentity identity = ServerIdentity.Generate(new SystemRandomSource());
byte[] privateKey = identity.ExportPrivateKey();   // store it, then wipe this array
// Next start:   using ServerIdentity identity = ServerIdentity.FromPrivateKey(privateKey);
// The app registers its tickets for identity.ServerId.

// 2. The transport. The handler follows no redirects; TLS is the platform's.
using var http = new HttpClient(HttpRelayTransport.CreateHandler());
var transport = new HttpRelayTransport(http, new Uri("https://push.example.test"));
var client = new RelayClient(identity, "example-app", transport, new SystemClock(), new SystemRandomSource());

// 3. What you stored for one device (see the table below).
Ticket ticket = Ticket.Parse(storedTicket);
using ContentKey contentKey = ContentKey.Create(storedKeyId, storedKeyBytes);

// 4. An alert: the content is encrypted here, the relay never sees it.
PushRequest alert = client.CreateAlert(
    ticket,
    contentKey,
    new AlertContent("Mowing finished", "The front lawn is done."),
    new Delivery(Urgency.Normal, ttlSeconds: 3600));
PushOutcome outcome = await client.SendAsync(alert, cancellationToken);

// 5. What to do with the answer.
switch (ServerActions.For(outcome, alert.Type))
{
    case ServerAction.None:
        break;
    case ServerAction.DeleteTicketAndContentKey:       // token_invalid
    case ServerAction.DeleteTicketAwaitReRegistration: // ticket_invalid
        await store.DeleteAsync(deviceId);
        break;
    case ServerAction.KeepRowAwaitRenewal:             // ticket_expired: the app renews at its next start
        break;
    case ServerAction.FixClockAndRetryOnce clock:      // tell your operator: the relay says it is clock.RelayTime
        logger.Warn($"server clock is off, relay time {clock.RelayTime}");
        break;
    case ServerAction.DoNotRetry:                      // rejected: fix the cause (the case carries the fixed reason)
    case ServerAction.DoNotRetryMayBeDelivered:        // an alert whose hand-off is uncertain: never send it again
        break;
    case ServerAction.RetryAfter:                      // rate_limited: not before the given seconds
    case ServerAction.RetryWithBackoff:
        // queue it again with backoff
        break;
}

// Optional: let the helper do the retrying the contract allows.
var sender = new RetryingSender(client, new SystemClock(), new TaskDelay(), new SystemRandomSource());
SendReport report = await sender.SendAsync(client.CreateBackground(ticket, new Delivery(Urgency.TimeSensitive, 60)));
// report.Outcome, report.Action, report.Attempts
```

Two details of the contract that the library follows for you:

- **The answer is read by status and body** (contract 7.3). A `429` with a valid `rate_limited` body and a
  `503` with a valid `unavailable` body are those results, so an alert the edge worker provably did not hand
  on can be retried; every other status, and a `429` or `503` with another body, is `NoAnswer`. The
  `Retry-After` header is never read: the body's `retry_after` is the only one. An answer is at most 4096 bytes.
- **`clock_skew`** is never retried by the default send. `client.SendWithClockCorrectionAsync(request)` sends
  once more, with `ts` corrected from the answer's `relay_time` plus the time waited (same id, same ciphertext,
  a new signature), for this one retry only: nothing is stored. A `relay_time` more than 24 hours from the local
  clock is ignored (`ServerAction.DoNotRetryRelayTimeIgnored`), and a second `clock_skew` is final.
  `RetryingSender` does the same inside its retries.

The signed host is the transport's authority in lower case and without port 443 (`push.example.org`,
`push.example.org:8443`); `RelayClient.Sign` refuses a custom transport whose `Host` is written differently.

The same flow is compiled and run in `tests/PushRelay.Client.Tests/UsageExampleTests.cs`.

Live Activities: `client.CreateLiveActivity(ticket, LiveActivityPush.Update(token, stateJson, staleAt, dismissAt, alert), delivery)`,
with `LiveActivityPush.End(...)` and `LiveActivityPush.Start(token, stateJson, attributesJson, ...)`. The state
and attributes are JSON text the library validates and embeds as written.

## What the server must persist, and when to delete it

| Value | Type | Persist | Delete when |
| --- | --- | --- | --- |
| Server private key | `ServerIdentity.ExportPrivateKey()` (32 bytes) | Once, in a secret store, for the life of the server identity. | Never, unless the identity is rotated (a new identity: every device registers again). Back it up: losing it is a rotation. |
| Ticket | `Ticket.Value` | Per device, from registration; **replace** it at every renewal. | `token_invalid`, `ticket_invalid` (and when the user removes the device). Keep it on `ticket_expired`. |
| Content key and its key id | `ContentKey.ExportKey()`, `ContentKey.KeyId` | Per device, as the app delivered them. | With the ticket on `token_invalid`; replace both when the app sends a new key (new install, server switch, sign-in). |
| `device_ref` | `DeviceRef.Value` | Optional hint; the relay returns it with every ticket and it **can change at any renewal**. | Never key your rows by it; use your own session or device id and refresh the hint. |

Everything is yours to store: the library has no storage and its types only hold values in memory.
Value types show a redaction marker in `ToString()` and are hidden from the debugger. One exception:
`LiveActivityPush.AttributesJson` (the attributes of a Live Activity start) is not hidden from the
debugger; it is app data, not a credential, but it can hold text a user wrote.

## Limits that can be guaranteed, and those that cannot

- Private-key and content-key buffers of the library are wiped on `Dispose`. Copies you took
  (`ExportPrivateKey`, `ExportKey`, the array you imported from) are yours to wipe.
- .NET strings are immutable: alert text, tickets and tokens held in strings cannot be wiped.
- The Ed25519 implementation keeps temporary state in managed memory while it signs; that is not wiped.
- Nothing prevents the runtime from copying or paging memory.

## Build and test

```
dotnet restore          # locked mode on CI (CI=true); locally this refreshes packages.lock.json
dotnet build -warnaserror
dotnet format --verify-no-changes
dotnet test             # reads ../../contract/relay.v1/vectors in place
```
