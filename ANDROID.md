# svrnty on Android — Capacitor shell + local transports

Status: **working debug APK** (`app-debug.apk`, ~5 MB). Static-export build of the
unmodified web app, wrapped in a Capacitor WebView, plus native bridges for the
contact picker and BLE. Debug-signed; sideload to test.

## Build

```bash
# needs: JDK 21, ANDROID_HOME with platform-36 + build-tools 35
./scripts/android-build.sh            # static export → out/, CSP-stamped
npx cap sync android                  # copy out/ → android assets
cd android && ./gradlew assembleDebug # → android/app/build/outputs/apk/debug/app-debug.apk
```

`SVRNTY_ANDROID=1` gates `output:'export'` + `images.unoptimized` in
`next.config.ts`. Web builds (`next build` without the flag) are byte-identical
to before — verify with `git diff next.config.ts` scope only.

`android-build.sh` parks `app/api/` + `app/beacon-dev/` under `.android-park/`
for the duration of the export (route handlers can't exist in a static export)
and trap-restores them on exit. It also swaps `page.export.tsx` in for the
three dynamic routes' `page.tsx` (see below). Nothing server-side ships inside
the APK.

## ⚠️ FLEET-REVIEW ITEMS (things I did NOT do — flagged per render-glass rules)

1. **`createRelay` fuses seal + send.** `src/lib/messaging/transport.ts`
   encrypts a note and POSTs it in one call. The relay itself is already a dumb
   sealed-blob mailbox (`NoteWireV0` in, `NoteWireV0` out) — so a BLE transport
   could move *identical* bytes peer-to-peer with zero crypto changes, IF the
   seal step and the POST step were separable. Splitting that touches fleet-owned
   plumbing, so I did not do it. **Request to fleet:** a seam that returns the
   sealed blob (or accepts one) so a second transport can carry it.

2. **CSP is hash-based, not nonce-based, inside the shell.** There is no server
   to mint per-request nonces in a WebView. `scripts/android-csp.cjs` walks `out/`
   and stamps `script-src 'self' 'sha256-…'` meta tags into every HTML page —
   the same no-injected-script guarantee as the nonce-CSP, weakened only in that
   hashes are static (any script that ships in `out/` stays allowlisted — which
   is exactly the same set of scripts that run on the web). Meta-tag CSP can't
   express `frame-ancestors`; irrelevant inside a WebView, but noted for
   completeness.

3. **`RouteProcessor` mirrors `middleware.ts`'s reserved-slug set.** Static
   export can't rewrite URLs, so `MainActivity.java` installs a Capacitor
   `RouteProcessor` mapping `/u/x`→`/u/_.html`, `/c/x`→`/c/_.html`,
   `/x`→`/_.html` (with the same RESERVED list as middleware). If the reserved
   set in `middleware.ts` ever changes, `MainActivity.RESERVED` must change with
   it — currently a manual sync.

4. **Contact picker = invite targeting, not import.** svrnty contacts are crypto
   identities; the phonebook has none. `SvrntyContactsPlugin` picks a phone
   contact and returns name/phone/email so the UI can *address an invite* (e.g.
   hand the user an sms: link). It does not import svrnty identity material and
   never touches the contacts store.

5. **BLE peripheral leg is a custom plugin.** `@capacitor-community/bluetooth-le`
   is central-only; `SvrntyBlePlugin.java` adds the GATT-server + advertise side
   so a phone can *be* the mailbox. Until fleet-review item 1 lands, `/local`
   exercises the byte-pipe with raw payloads to prove the transport — it does
   not move sealed svrnty notes yet.

## What's where

| piece | file |
|---|---|
| export + CSP stamp + park/restore | `scripts/android-build.sh`, `scripts/android-csp.cjs` |
| Capacitor config | `capacitor.config.ts` (`appId is.svrnty.app`, `webDir out`) |
| route mapping + plugin registration | `android/.../MainActivity.java` |
| phonebook picker | `android/.../SvrntyContactsPlugin.java`, `src/lib/android/contacts.ts` |
| BLE peripheral (GATT server + advertise) | `android/.../SvrntyBlePlugin.java`, `src/lib/android/ble.ts` |
| proving page | `app/local/page.tsx` |

## Dynamic routes under static export

`[name]`, `u/[name]`, `c/[code]` each carry a `page.export.tsx` variant holding
`generateStaticParams → [{…:'_'}]` + `dynamicParams=false`. Next requires those
exports to be static literals, so they can't be env-gated in the real
`page.tsx` — instead `android-build.sh` parks the real `page.tsx` and copies
the variant into place for the export only. Shared client logic lives in
`client.tsx` (the in-tree `page.tsx` is a thin wrapper over it, so web behavior
is unchanged — including `[name]`'s original server-side `redirect()`). The
clients read the real slug from `window.location` at runtime; the `[name]`
export placeholder redirects to `/u/<slug>` client-side.

## iOS (not done — Android first)

`capacitor.config.ts` + `out/` are platform-neutral. On a Mac: `npx cap add ios`,
`npx cap sync ios`, and the web glass is running. Native work needed there:
- contacts picker → `CNContactPickerViewController` bridge (same JS interface)
- BLE central → the community plugin supports iOS already; **peripheral needs a
  CoreBluetooth port of `SvrntyBlePlugin`** (GATT server = `CBPeripheralManager`)
- CSP stamping is identical (`android-csp.cjs` is platform-blind)
