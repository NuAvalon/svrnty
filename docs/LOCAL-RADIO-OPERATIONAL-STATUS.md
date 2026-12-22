# Local Radio Operational Status

Branch: `exp/android-ble-lw2-mesh`  
Status date: 2026-12-22

This document is the claim-honesty map for the Android local-radio experiment. It separates what is operational in the main app, what is operational only in the `/local` experimental harness, and what is only a stored preference not yet wired to production messaging.

## Summary

- Nearby Bluetooth scanning, Bluetooth adapter auto-detection, the `Nearby · BLE` badge, and experimental SC01 signed-card exchange are operational in the main Contacts UI on native Android.
- Local-radio hosting, LW2 messaging, transport routing, epoch profiles, and alias rotation are operational only in the `/local` experimental harness.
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
| Bluetooth adapter auto-detection | **Operational in main app** | The native adapter state query reports supported/enabled/advertising capability plus active hosting/service state. Settings and Contacts render one honest compact pill: `Hosting Active`, `BLE Ready`, `Bluetooth Off`, or `BLE Unavailable`. |
| Contacts → `Nearby · BLE` badge | **Operational in main app** | A recognized non-blocked contact receives the badge. The badge expires after 60 seconds without a fresh recognition. |
| Contacts → Block | **Operational in main app** | Blocked contacts are excluded from mesh recognition and badge projection. Blocking purges nearby-presence state and closes stale contact-card state. |
| Contacts → Unblock | **Operational in main app** | Unblock no longer leaves a stale pre-block card open; nearby presence is not resurrected until a fresh scan recognizes the contact. |
| Contacts → Remove | **Operational in main app** | Removal purges nearby-presence state and closes the contact card. |
| Contacts → Re-add | **Operational in main app** | A re-added contact starts with no residual nearby-presence timestamp; only a fresh scan can badge it. |
| `/local` raw blob host/pull/push/drain | **Operational in `/local` experimental harness only** | Moves caller-supplied bytes over the experimental BLE pipe. It is not production messaging. |
| `/local` contacts-posture scan recognition | **Operational in `/local` experimental harness only** | Uses the owner-local contact-book projection and pairwise proof-of-concept aliases. |
| `/local` contacts/event rotating-alias hosting | **Operational in `/local` experimental harness only** | Explicit hosting starts a user-visible Android foreground service with a Stop notification. The native plugin receives up to twelve 5-minute alias entries, rotates the advertised scan-response alias while preserving hosted payload bytes, gives each advertisement a hardware `AdvertisingSet` timeout at the window end, and stops hosting when the supplied schedule is exhausted. |
| `/local` LW2 sessions and epoch drip | **Operational in `/local` experimental harness only** | Uses the explicitly experimental LW2 `pocCrypto` stand-in. Not production TripleRatchet or production messaging. |
| `/local` Auto BLE → Relay routing | **Operational in `/local` experimental harness only** | BLE is attempted first when a nearby peer is recognized. Relay fallback is allowed only in auto mode. Mesh-only refuses relay fallback. |
| Relay deposit response validation | **Operational validation seam** | Native relay URLs must be explicit non-loopback HTTPS origins. Native Android relay POSTs use the narrowly scoped `SvrntyRelayHttp` plugin rather than WebView `fetch`, preserving the WebView `connect-src 'self'` CSP. The native bridge permits only exact `/api/relay` invite and `/api/relay/envelope` envelope paths on the configured non-localhost HTTPS relay origin, refuses redirects, caps responses, and uses platform TLS validation. Envelope acceptance still requires HTTP 2xx, JSON content type, and exact `status: "queued"`. Static HTML 200 responses are rejected. |
| `/local` relay delivery wording | **Operational honesty labeling** | Relay `queued` means accepted by the relay mailbox API only. It is not recipient delivery and not a read confirmation. BLE GATT write acceptance is not a read confirmation. |
| Contacts → Invite phonebook picker | **Operational native bridge, partial flow** | The native Android contact-picker activity launches and returns name/phones/emails for invite targeting only. It does not mint or bind a SVRNTY contact. |
| Contacts → Invite URL creation | **Operational relay-client flow, with lifecycle guards** | The dialog prepares once per open transition, close cancels stale results, reopen starts fresh, and failure exposes explicit Retry. On Android the client uses the configured explicit deployment origin rather than the static `https://localhost` shell, crossing through the narrowly scoped native relay POST bridge rather than weakening WebView CSP. |
| Invite acceptance → bind joiner to existing contact row | **Preference/product scaffolding — not wired** | The bind is fleet-owned pending joiner/invite-correlation wire work. The UI honestly says it is not on the glass yet. |
| Contacts → signed-card SC01 BLE exchange | **Operational in main Contacts UI (experimental BLE carrier)** | Real signed identity cards can be chunked, hosted, pulled, verified fail-closed, previewed, and saved from the experimental BLE exchange dialog. Tamper alarms never render a save action. This is still an experimental BLE carrier around fleet-owned cards, not a production contact-add or invite flow. |
| Continuous main-app presence advertising | **Not implemented** | Main-app settings do not launch a background host or foreground service. Force-stopping the app stops advertising; relaunch does not automatically resume it. |
| Continuous main-app nearby scanning | **Not implemented** | Main Contacts scanning is manual. No background scanner exists. |

## Relay acceptance semantics

The relay APIs are blind store-and-forward infrastructure. A successful envelope deposit means only:

1. the sender reached a real relay API;
2. the response was JSON;
3. the response matched the uniform acknowledgement schema `{ "status": "queued" }`.

It does **not** mean the recipient received the bytes, decrypted them, or read them. Likewise, a BLE inbox write means only that the peer's GATT inbox accepted bytes locally. It is not a read confirmation.

This distinction is security-relevant because the Android Capacitor WebView serves the exported application at `https://localhost`. Before validation, a relative `/api/relay` request could receive HTTP 200 with `text/html` — the static app shell — and be misreported as delivery.

Local queueing is also distinct from relay acceptance. Bytes present in a local outbox or other device-local state have not been sent merely because they are locally stored. Relay acceptance means the remote relay API returned the validated `queued` acknowledgement. Neither local queueing, relay acceptance, nor a BLE GATT write is recipient-confirmed delivery or a read confirmation.

## Cryptographic and experimental-isolation caveats

- No production crypto, identity, trust, or vault logic is changed by the local-radio experiment.
- LW2 in `/local` uses `pocCrypto`, explicitly a proof-of-concept stand-in.
- The contacts pairwise root in `contacts-mesh-directory.ts` is deterministic proof-of-concept presence derivation, not production key agreement.
- The 8-byte rotating alias is an experimental stand-in. It must not be described as anonymous or fleet-reviewed.
- Event PSK is a demonstration posture, not a production group/event security model.
- SC01 signed-card exchange is an experimental carrier around fleet-owned signed identity cards; it does not yet constitute the production contact-add or invite flow.

## Native alias rotation and relay-bridge behavior

The Android `SvrntyBle` plugin accepts an optional bounded schedule of `{ startAtMs, aliasB64 }` entries plus `windowDurationMs` (300,000 ms for the current presence windows). Each alias must decode to exactly 8 bytes. On explicit user-initiated hosting start the plugin:

- starts `SvrntyBleForegroundService`, a `connectedDevice` foreground service with a persistent low-importance notification and an explicit Stop action (the first explicit hosting request also asks for Android 13+ notification permission when needed and fails closed if that Stop-control visibility permission remains denied);
- invalidates prior scheduled work with a generation counter;
- chooses the latest schedule entry whose window has already started, otherwise the supplied current alias;
- advertises through `BluetoothLeAdvertiser.startAdvertisingSet(...)` in legacy connectable/scannable mode;
- computes a hardware advertising duration in 10 ms units ending at the current alias-window end (clamped to the platform maximum), so a frozen process cannot leave a stale alias broadcasting indefinitely;
- schedules future entries on a single daemon-thread `ScheduledExecutorService` and restarts each advertising set with the new scan-response alias while preserving the same GATT-hosted payload/chunks;
- does not gate catch-up rotation on the transient asynchronous `advertising` flag, so overdue rotations cannot skip one another merely because the prior start callback has not landed;
- schedules exhaustion at the end of the final supplied window, then stops advertising, clears hosted buffers/alias state, marks `exhausted`, stops the foreground service, and requires a fresh explicit hosting action for more presence;
- decodes `windowDurationMs` from the raw JSON numeric value rather than Capacitor `PluginCall.getLong`, so ordinary JSON integers such as `10000` are honored instead of falling back silently to the 300,000 ms default;
- cancels every pending rotation/exhaustion callback, stops the active advertising set, clears buffers, and stops the foreground service on `stopHosting()` and plugin destruction.

`getHostingStatus()` reports `hosting`, `advertising`, `serviceRunning`, `exhausted`, `currentAliasHex`, `currentWindowEndMs`, `rotationCount`, and `scheduledRemaining`. The notification Stop action also emits `stopFromNotification` and is reflected in status as `lastNotificationStopAtMs`; the BLE client module observes that event process-wide and cancels any in-flight central scan, while `/local` also surfaces the stop in its harness log.

The schedule is currently twelve 5-minute windows (60 minutes). Exhaustion is intentional fail-closed behavior: the harness must explicitly restart hosting with a fresh schedule if continued presence is desired.

### Hardware verification status — 2026-12-22

Dual-Pixel hardware verification of the installed `0d1bc048` APK established the following:

- The `/local` WebView document still carried `connect-src 'self'`; a direct WebView fetch to the deployment origin was blocked. In Auto mode the narrow native `SvrntyRelayHttp` bridge nevertheless reached `https://svrnty.is/api/relay/envelope` and received HTTP 200 with `application/json` and exact `{"status":"queued"}` at `2026-12-22T04:11:16.812Z`. Mesh-Only failed closed with zero native relay calls and zero WebView relay requests.
- The invite dialog made exactly one native `SvrntyRelayHttp` POST to `https://svrnty.is/api/relay` per dialog open, received HTTP 200 JSON containing valid `code`/`expiresAt`, rendered a live invite URL and QR control, and created a fresh invite after close/reopen. Fragment keys are not recorded here.
- Explicit Contacts-posture hosting produced `hosting`, `advertising`, and `serviceRunning` true with eleven scheduled rotations; `dumpsys` showed `SvrntyBleForegroundService` and an ongoing foreground-service notification titled `SVRNTY Local Radio active` with an explicit `Stop` service PendingIntent. The Stop callback path stopped hosting, scanning, rotations, advertising, and the service. Because the test phone had a secure PIN keyguard and the service is intentionally non-exported, that callback was invoked internally during verification; a physical lockscreen tap remains unverified.
- Settings Radio Off stopped hosting, advertising, the foreground service, and all scheduled rotations; subsequent scans saw zero svrnty advertisements.
- Across three consecutive 5-minute boundaries while Phone 1 remained screen-off in `Dozing`, the advertised aliases rotated at `2026-12-22T05:15:00Z`, `05:20:00Z`, and `05:25:00Z` from `ea3481c18c2fa376` to `f71ec5f0a3206f9f`, then `221b5b734378574e`, then `088688d4363fa49a`. Later scans contained only the current alias. Post-test status had `rotationCount: 3`, `serviceRunning: true`, and current alias `088688d4363fa49a`; logcat contained zero freezes of the main app process. Bluetooth controller advertise history showed the first partial window ending at the boundary and subsequent advertising sets stopping at each 5-minute boundary with 10-ms-unit durations matching the configured window ends.
- Phone 2 was behind a secure keyguard and its svrnty WebView scan events did not complete in that state, so OTA scan evidence used a temporary foreground-service scanner on the same Phone 2 Bluetooth radio. Exact aliases were independently checked with the repo's `ContactsMeshMatcher`; this verifies the over-the-air rotation and recognition mathematics but is not a full verification of the locked-WebView scan-event pipeline.

The same `0d1bc048` run exposed one defect: a requested custom `windowDurationMs: 10000` was silently replaced by the 300,000 ms default because Capacitor represented small JSON integers as Java `Integer` while `PluginCall.getLong` accepted only `Long`. The initial 10-second exhaustion probe therefore did **not** exhaust. The numeric decoding fix is covered by JVM regression tests for `Integer`, `Long`, integral `Double`, defaults, and invalid values.

The fixed debug APK with SHA-256 `c78d89232e369d7dd084deacf132ecd938c5f6790cce909966be5f40bff109a2` was installed on Phone 1 and passed the live two-window 10-second exhaustion test at `2026-12-22T16:33:13.238Z`:

- at `16:33:14.888Z`, `currentWindowEndMs - startAtMs` was exactly `10000`, with `hosting`, `advertising`, and `serviceRunning` true, `exhausted` false, and alias `0102030405060708`;
- at `16:33:25.889Z`, `rotationCount` was `1`, alias was `1112131415161718`, `scheduledRemaining` was `0`, and hosting/advertising/service were still active;
- at `16:33:36.888Z`, hosting/advertising/service were all false, `exhausted` was true, and `scheduledRemaining` was `0`;
- Bluetooth controller history showed the first advertising set stop after 997 ten-ms units and the second after exactly 1000 ten-ms units; `dumpsys activity services` then showed no running `SvrntyBleForegroundService`.

### Deep Doze unplugged verification — 2026-12-22

A separate 60-minute hardware run on Phone 1 covered `2026-12-22T17:42:25Z` through `2026-12-22T18:41:20Z` while the device was truly unplugged. Battery remained `98% → 98%` (0% battery drain over the measured hour), Device Idle reported `mState=IDLE` with `mLightState=OVERRIDE`, and logcat contained zero freezes of the main app process.

All twelve scheduled rotations fired during the run, followed by schedule-exhaustion cleanup at `2026-12-22T18:41:20.228Z`. The run exposed approximately seven seconds per window of `ScheduledExecutorService` `nanoTime` suspend drift while the phone was asleep; because every advertisement also carried a hardware `AdvertisingSet` timeout, the Bluetooth controller still cut each alias off at the exact wall-clock window boundary. This confirms both the expected Android deep-Doze scheduler behavior and the hardware cutoff mitigation: stale aliases did not remain on air even when process-time wakeups drifted.

The Android relay POST path is intentionally separate from the WebView network surface. `SvrntyRelayHttp` accepts only JSON POSTs for exact `/api/relay` (`invite`) or `/api/relay/envelope` (`envelope`) on the default `https://svrnty.is` origin or an explicitly configured valid non-localhost HTTPS relay origin. It rejects loopback, userinfo, query strings, fragments, all other paths, redirects, non-JSON responses, and responses over 16,384 bytes. It uses platform `HttpsURLConnection` TLS validation and runs network I/O off the UI thread. This is not global `CapacitorHttp` patching and does not loosen `connect-src 'self'` inside the WebView.

## Remaining work before any production merge

1. Fleet cryptographic review and replacement of the pairwise presence-root stand-in with the production contact-ring/pseudonym seam.
2. Production messaging transport wiring: main-app messages must explicitly consume a reviewed transport abstraction rather than only the `/local` router harness.
3. Additional power/lifecycle verification beyond the completed 60-minute unplugged Deep Doze run: longer multi-hour battery measurement, force-stop/restart, and any future background-scanning lifecycle review.
4. Physical lockscreen verification of the notification Stop action on a secure-keyguard device. The callback path is verified; the physical/system-delivered tap is not.
5. Fleet review of the now-wired main Contacts SC01 signed-card BLE exchange before any production merge or broader rollout.
6. Fleet-owned invite acceptance correlation so joining from an invite can bind to the inviter's existing classical contact row.
7. Deployment-environment decision for the relay base URL on Android, including self-hosted deployments.
