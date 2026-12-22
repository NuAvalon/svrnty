# Local Radio Operational Status

Branch: `exp/android-ble-lw2-mesh`  
Status date: 2026-12-22

This document is the claim-honesty map for the Android local-radio experiment. It separates what is operational in the main app, what is operational only in the `/local` experimental harness, and what is only a stored preference not yet wired to production messaging.

## Summary

- Nearby Bluetooth scanning and the `Nearby · BLE` badge are operational in the main Contacts UI on native Android.
- Local-radio hosting, LW2 messaging, signed-card BLE exchange, transport routing, epoch profiles, and alias rotation are operational only in the `/local` experimental harness.
- Main-app messaging does not consume local-radio transport preferences yet.
- The pairwise contact alias derivation is an explicit proof-of-concept stand-in. It is not production key agreement and has not been fleet-reviewed as an anonymity design.
- Relay acceptance is not recipient delivery and is not a read confirmation.

## Surface-by-surface classification

| Surface / setting | Classification | Operational truth |
|---|---|---|
| Settings → Local radio master enable | **Operational in main app, partially** | Stored device-locally. Turning radio Off immediately invokes best-effort native BLE scan and host shutdown. Turning radio On does not by itself start advertising or scanning. |
| Settings → Presence posture `off` | **Operational in main app, partially** | Contributes to effective radio-off cleanup. Does not start or stop a production presence service because none exists yet. |
| Settings → Presence posture `contacts` | **Operational in main app for manual nearby scanning; `/local` harness only for hosting** | The Contacts UI uses it to show and gate the manual `Scan nearby` bar. It does not automatically advertise the owner. Hosting is initiated manually in `/local`. |
| Settings → Presence posture `event` | **Operational in `/local` experimental harness only** | Event PSK identity and root derivation are demo-harness material, not production contact-ring or event cryptography. |
| Settings → Transport mode `auto` / `mesh-only` | **Operational in `/local` experimental harness only** | `/local` syncs the checkbox and `routeMessageSend` enforces fail-closed mesh-only routing. Main-app messaging does not consume this preference. |
| Settings → LoRa epoch profile `ble` / `lora` / `loraSparse` | **Operational in `/local` experimental harness only** | The preference maps to the experimental LW2 transport profile used when the harness creates `Lw2Session`: 1 h, 24 h, or 168 h. Main-app messaging does not consume it. |
| Contacts → `Scan nearby` bar | **Operational in main app** | Visible on native Android when local radio is enabled and posture is `contacts`, including when the visible book is empty. Scanning is manual, not continuous. |
| Contacts → `Nearby · BLE` badge | **Operational in main app** | A recognized non-blocked contact receives the badge. The badge expires after 60 seconds without a fresh recognition. |
| Contacts → Block | **Operational in main app** | Blocked contacts are excluded from mesh recognition and badge projection. Blocking purges nearby-presence state and closes stale contact-card state. |
| Contacts → Unblock | **Operational in main app** | Unblock no longer leaves a stale pre-block card open; nearby presence is not resurrected until a fresh scan recognizes the contact. |
| Contacts → Remove | **Operational in main app** | Removal purges nearby-presence state and closes the contact card. |
| Contacts → Re-add | **Operational in main app** | A re-added contact starts with no residual nearby-presence timestamp; only a fresh scan can badge it. |
| `/local` raw blob host/pull/push/drain | **Operational in `/local` experimental harness only** | Moves caller-supplied bytes over the experimental BLE pipe. It is not production messaging. |
| `/local` contacts-posture scan recognition | **Operational in `/local` experimental harness only** | Uses the owner-local contact-book projection and pairwise proof-of-concept aliases. |
| `/local` contacts/event rotating-alias hosting | **Operational in `/local` experimental harness only** | The Android native plugin receives up to twelve 5-minute alias entries and rotates the advertised scan-response alias while preserving hosted payload bytes. |
| `/local` LW2 sessions and epoch drip | **Operational in `/local` experimental harness only** | Uses the explicitly experimental LW2 `pocCrypto` stand-in. Not production TripleRatchet or production messaging. |
| `/local` Auto BLE → Relay routing | **Operational in `/local` experimental harness only** | BLE is attempted first when a nearby peer is recognized. Relay fallback is allowed only in auto mode. Mesh-only refuses relay fallback. |
| Relay deposit response validation | **Operational validation seam** | Native relay URLs must be explicit HTTPS origins (or a deliberate loopback development port). Envelope acceptance requires HTTP 2xx, JSON content type, and exact `status: "queued"`. Static HTML 200 responses are rejected. |
| `/local` relay delivery wording | **Operational honesty labeling** | Relay `queued` means accepted by the relay mailbox API only. It is not recipient delivery and not a read confirmation. BLE GATT write acceptance is not a read confirmation. |
| Contacts → Invite phonebook picker | **Operational native bridge, partial flow** | The native Android contact-picker activity launches and returns name/phones/emails for invite targeting only. It does not mint or bind a SVRNTY contact. |
| Contacts → Invite URL creation | **Operational relay-client flow, with lifecycle guards** | The dialog prepares once per open transition, close cancels stale results, reopen starts fresh, and failure exposes explicit Retry. On Android the client uses the configured explicit deployment origin rather than the static `https://localhost` shell. |
| Invite acceptance → bind joiner to existing contact row | **Preference/product scaffolding — not wired** | The bind is fleet-owned pending joiner/invite-correlation wire work. The UI honestly says it is not on the glass yet. |
| `/local` signed-card SC01 BLE exchange | **Operational in `/local` experimental harness only** | Real signed identity cards can be chunked, pulled, verified, and saved in the harness. This is not yet integrated into the main Contacts add/invite UI. |
| Continuous main-app presence advertising | **Not implemented** | Main-app settings do not launch a background host or foreground service. Force-stopping the app stops advertising; relaunch does not automatically resume it. |
| Continuous main-app nearby scanning | **Not implemented** | Main Contacts scanning is manual. No background scanner exists. |

## Relay acceptance semantics

The relay APIs are blind store-and-forward infrastructure. A successful envelope deposit means only:

1. the sender reached a real relay API;
2. the response was JSON;
3. the response matched the uniform acknowledgement schema `{ "status": "queued" }`.

It does **not** mean the recipient received the bytes, decrypted them, or read them. Likewise, a BLE inbox write means only that the peer's GATT inbox accepted bytes locally. It is not a read confirmation.

This distinction is security-relevant because the Android Capacitor WebView serves the exported application at `https://localhost`. Before validation, a relative `/api/relay` request could receive HTTP 200 with `text/html` — the static app shell — and be misreported as delivery.

## Cryptographic and experimental-isolation caveats

- No production crypto, identity, trust, or vault logic is changed by the local-radio experiment.
- LW2 in `/local` uses `pocCrypto`, explicitly a proof-of-concept stand-in.
- The contacts pairwise root in `contacts-mesh-directory.ts` is deterministic proof-of-concept presence derivation, not production key agreement.
- The 8-byte rotating alias is an experimental stand-in. It must not be described as anonymous or fleet-reviewed.
- Event PSK is a demonstration posture, not a production group/event security model.
- SC01 signed-card exchange is an experimental carrier around fleet-owned signed identity cards; it does not yet constitute the production contact-add or invite flow.

## Native alias rotation behavior

The Android `SvrntyBle` plugin accepts an optional bounded schedule of `{ startAtMs, aliasB64 }` entries. Each alias must decode to exactly 8 bytes. On hosting start the plugin:

- invalidates prior scheduled work with a generation counter;
- chooses the latest schedule entry whose window has already started, otherwise the supplied current alias;
- schedules future entries on a single daemon-thread `ScheduledExecutorService`;
- restarts advertising with the new scan-response alias while preserving the same GATT-hosted payload/chunks;
- cancels every pending rotation and invalidates callbacks on `stopHosting()` and plugin destruction.

The schedule is currently twelve 5-minute windows (60 minutes). If hosting needs to continue beyond that, the harness must restart hosting with a fresh schedule. Android deep-doze timing remains unverified until the pending hardware rotation test; no production background-service guarantee is claimed.

## Remaining work before any production merge

1. Fleet cryptographic review and replacement of the pairwise presence-root stand-in with the production contact-ring/pseudonym seam.
2. Production messaging transport wiring: main-app messages must explicitly consume a reviewed transport abstraction rather than only the `/local` router harness.
3. Decision and implementation for background hosting/scanning lifecycle, including Android power management, foreground-service requirements, user-visible consent, and restart behavior.
4. Integration of SC01 signed-card BLE exchange into the main Contacts UI after fleet review.
5. Fleet-owned invite acceptance correlation so joining from an invite can bind to the inviter's existing classical contact row.
6. Deployment-environment decision for the relay base URL on Android, including self-hosted deployments.
7. Hardware verification across real alias-window boundaries, screen-off/doze intervals, app backgrounding, force-stop/restart, and both transport modes.
