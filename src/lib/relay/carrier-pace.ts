// src/lib/relay/carrier-pace.ts
// How fast one phone's update carrier may write to the relay. Beside the relay's own limits (mailbox-config.ts) on purpose: this must stay under them, or the
// relay refuses what the phone sends. The limits there are per address, so two phones behind one address share them; carrier-pace.test.ts holds the 80 %.
import { RELAY_ENVELOPE_HOLD_MS } from './relay-hold';

export const CARRIER_PACE = Object.freeze({
  /** Requests and request-body bytes in one window: 80 % of what the relay takes from one address. */
  maxPerWindow: 96,
  maxBytesPerWindow: 512 * 1024,
  windowMs: 60_000,
  /** Small letters every window keeps room for, so that a Block never waits behind a full table. */
  smallReserveCells: 10,
  /** One request, and one whole call of the carrier. */
  postTimeoutMs: 10_000,
  callBudgetMs: 20_000,
  /** The longest a mailbox rests after refusals. */
  restMs: 15 * 60_000,
  /** A letter the relay took is held there this long: the relay's own number. */
  holdMs: RELAY_ENVELOPE_HOLD_MS,
});
