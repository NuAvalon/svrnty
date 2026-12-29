# Chat inbox (over-wire SEND / INBOX)

Render-glass for CURSOR_QUEUE item 1 (Over-wire SEND / INBOX). Compose calls fleet `sendNoteToPeer`. The inbox **reads** `listThreads()` / `listNotesForThread()`. Receive persist is already in the app-shell live-book poll (`acceptInboundNote`) — this tab does not reimplement consume.

The glass is the **Thread Field**: a Signal/WhatsApp-style conversation list (one row per person you wrote to, last-note preview, search, no unread counts) and an ember thread (outbound glow / inbound dim). Galaxy stars hop here via **Chat** on the star sheet (`onOpenNote` → `focusFingerprint`). The app chrome around it is header, menu, and footer only — no essay copy above the window.

## Files
- `NotesInbox.tsx` — Thread Field + honest send status
- `notes-field.ts` — people-rail merge + clocks (no presence)
- `notes-copy.ts` — queue copy (2xx status floor **Sent to the relay**)
- `notes-contacts.ts` — sendable = SVRN card with a public key, not blocked
- `notes-keys.ts` — load unlocked identity args; thread PQ pubs for canonical senders
- `notes-send.ts` — thin `sendNoteToPeer` call
- `notes-status.ts` — deposited 2xx → Sent to the relay; refused for good (400, 413) → Not sent; refused for now (429 and the other 4xx but 408) → Waiting, and the phone tries again; ended while a try may have arrived → the line says the phone couldn't tell; verified receipt → Delivered; a row from before the mark → Saved on this device; taken, over the relay's 30 days old and unconfirmed (not for agent contacts) → No confirmation. Read from the stored row and the clock
- `note-events.ts` — same-page / cross-tab inbox-repaint bus

## Wiring (must stay true)
- Crypto is **call-only**: `sendNoteToPeer` / `listThreads` / `listNotesForThread` / `initNotesStore`.
- Senders must be **canonical** (64-hex fp + PQ pubs). Classical 40-hex cannot send; the relay rejects them.
- Outbound 2xx status is **Sent to the relay**. **Delivered** only on a verified receipt. Never Read / Expired. Never poll `/api/relay/msg/status`.
- A deposit refused for good is **Not sent. Saved on this device.** — not a fake Sent. One refused for now is **Waiting**. A note that ended while a try had no answer is never **Not sent**.
- Dropped inbound (non-contact / unsigned / forged) stays silent. No admit-status oracle.
- Did not flip `isPQEncapLive()` / `isPQSignLive()`. Did not build the beta redeem screen (queue item 2).

## Live-repaint seam (ask)
`consume-mailbox.ts` already has `emitNote`. `buildConsumeDeps` in `src/lib/sync/live-book-poll.ts` does **not** pass it (CODEOWNERS — not touched). This tab re-reads the notes store while open and subscribes to `subscribeNoteArrivals`. Please wire:

```ts
emitNote: (e) => emitNoteArrival(e),
```

in `buildConsumeDeps` (import `emitNoteArrival` from this folder). Until then, arrivals persist (PR #212) and appear on the next store re-read / when the inbox is opened.

## Copy
The Chat tab is the window — no essay masthead ("Encrypted messages…", "How notes travel"). Tab label is **Chat**. Outbound status starts at **Sent to the relay** (deposit returned 2xx). It becomes **Delivered** only when the recipient's app returns a verified receipt (TG-1); contacts whose app sends no receipts, including agents, stay at **Sent to the relay.** **Read** and **Expired** are never shown. Unlock/redeem stays **off** this surface (gate-ON only).
