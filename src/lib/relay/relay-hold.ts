// src/lib/relay/relay-hold.ts
// How long the relay holds an unacknowledged envelope: ONE number, read by the relay (its default envelope TTL, mailbox-config.ts) and by the client (how long it keeps the record that lets it recognise a redelivery,
// client-store.ts). Both read it BY NAME, so raising the hold (S57 plans a longer one) changes this constant and nothing can drift. Pure: no env, no import.
export const RELAY_ENVELOPE_HOLD_MS = 7 * 24 * 60 * 60 * 1000;
