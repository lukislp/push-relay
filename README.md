# push-relay

A stateless push relay for self-hosted servers of App Store apps.

Only the publisher of an App Store app can send push notifications to it,
because the provider keys (APNs, later FCM) belong to the publisher. A
self-hosted server of that app therefore cannot reach its own users' phones.
This relay closes the gap: a server sends a signed envelope to the relay, and
the relay delivers it with the publisher's key.

## Design goals

- **Stateless.** No database of users, devices or servers. Permission to push
  is proven on every request by a ticket the relay issued earlier and by the
  signature of the sending server.
- **End-to-end encrypted.** Alert content is encrypted between the user's
  server and the device. The relay and the push provider see ciphertext.
- **One codebase, one instance per app.** Each app runs its own deployed
  instance with its own keys; everything app-specific is configuration.
- **Vendor neutral.** The core is forwarding logic behind ports. The runtime
  (AWS Lambda, a container), the key source and the push gateways are
  adapters.

## Status

Phase 0 (foundations). Nothing is deployed yet and the contract `relay.v1` is
not frozen. The architecture decisions are recorded under `docs/adr/`.

## Licence

The relay service is licensed under [AGPL-3.0-or-later](LICENSE). The contract,
the test vectors and the client libraries will be licensed under Apache-2.0 so
that any server can embed them; each file states its licence.
