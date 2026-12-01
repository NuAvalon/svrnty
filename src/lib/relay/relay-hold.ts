// src/lib/relay/relay-hold.ts
// How long the relay holds an unacknowledged envelope: ONE number, read by the relay (its default envelope TTL, mailbox-config.ts) and by the client (how long it keeps the record that lets it recognise a redelivery,
// client-store.ts). Both read it BY NAME, so raising the hold (S57 plans a longer one) changes this constant and nothing can drift. Pure: no env, no import.
//
// THE CLIENT ASSUMES THE DEFAULT. A relay operator can set RELAY_ENVELOPE_TTL_MS (mailbox-config.ts reads it per call) and the client cannot see that. Raising it on a relay REQUIRES raising this constant too: otherwise
// the client's record of an accepted joiner ends before the relay stops redelivering, and the false "couldn't be opened" notice comes back (a wrong message, never a leak). Nothing in this repo sets the variable.
export const RELAY_ENVELOPE_HOLD_MS = 7 * 24 * 60 * 60 * 1000;
