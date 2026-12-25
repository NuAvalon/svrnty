// src/lib/relay/relay-hold.ts
// How long the relay holds an unacknowledged envelope: ONE number, read by the relay (its default envelope TTL, mailbox-config.ts) and by the client (how long it keeps the record that lets it recognise a redelivery,
// client-store.ts). Both read it BY NAME, so raising the hold (S57 plans a longer one) changes this constant and nothing can drift. Pure: no env, no import.
//
// THE CLIENT ASSUMES THE DEFAULT. A relay operator can set RELAY_ENVELOPE_TTL_MS (mailbox-config.ts reads it per call) and the client cannot see that. Raising it on a relay REQUIRES raising this constant too: otherwise
// the client's record of an accepted joiner ends before the relay stops redelivering, and the false "couldn't be opened" notice comes back (a wrong message, never a leak). Nothing in this repo sets the variable.
// 30 days (the owner's rule). Also read BY NAME by the first-frame replay window (session-adopt-policy.ts RELAY_WINDOW_MS) and the lens hello retry
// (lens-grants.ts LENS_HELLO_RETRY_S), which both mean "as long as an envelope can still be on the relay". The relay's derived deposit budget
// (deposit-budget.ts) divides room-to-watermark by the windows in one hold, so a longer hold also means a smaller derived per-window budget.
export const RELAY_ENVELOPE_HOLD_MS = 30 * 24 * 60 * 60 * 1000;
