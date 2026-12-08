// src/lib/messaging/outbox.ts
// The durable encrypted sender outbox (pq-groups-ring-channels-spec §6.3): seal + ratchet + persist
// ONCE, retry identical bytes. A row is never re-sealed — re-sealing would change bytes and defeat
// client-envelope-ID idempotency. Rows live in the notes store class (encrypted at rest under the
// notes/vault key — store.ts 'note_outbox'); this module is the state machine + drain discipline.
//
// State machine maps 1:1 onto NoteSendError.kind:
//   prepared → delivering → delivered (transport said delivered) · refused (terminal — the relay
//   looked and stored nothing) · unconfirmed (timeout/5xx/network — retry identical bytes; the
//   relay MAY hold it).
//   'not-sent' / 'blocked' never enter the outbox (they fail before prepareDeposit returns).
//   'sent-not-saved' = delivered-but-local-record-failed — the outbox row IS the record; the send
//   reconciles on next open.

import type { PreparedDeposit, DeliveryReceipt, NoteTransport } from './deliver';
import { putEncryptedSetting, getEncryptedSetting, listEncryptedSettings, deleteEncryptedSetting } from './store';

export type OutboxState = 'prepared' | 'delivering' | 'delivered' | 'refused' | 'unconfirmed';

export interface OutboxRecord {
  client_envelope_id: string; // row key — also the wire idempotency id
  mailbox_id: string;
  bytes: string; // the exact sealed deposit — retried verbatim, never re-sealed
  note_id: string;
  thread_id: string;
  peer_fingerprint: string;
  prepared_at: number;
  state: OutboxState;
  attempt_count: number;
  last_attempt_at: number;
  /** The local-record plan — what the note row needs once the deposit lands (send-time fields the
   *  record path rebuilds anyway; kept so a 'sent-not-saved' reconcile has the ids). */
}

// ── Production binding: 'note_outbox:<cid>' rows in the notes-DB 'settings' store ──────────────
// Encrypted under the SAME notes/vault key as putNote (putEncryptedSetting) — never a new plaintext
// file, unreadable while locked exactly like a note. NO schema bump: a rollback to a pre-outbox
// build cannot hit an IndexedDB VersionError and lock the user out of their own notes (the #720 rule).
const OUTBOX_PREFIX = 'note_outbox:';
const keyFor = (cid: string): string => `${OUTBOX_PREFIX}${cid}`; // cid is 32 lowercase hex — inside the row-key charset/limit

/** Persistence seam — production binds the encrypted store.ts helpers; tests bind memory. */
export const realOutboxIO: OutboxIO = {
  put: (row) => putEncryptedSetting(keyFor(row.client_envelope_id), row),
  get: (cid) => getEncryptedSetting<OutboxRecord>(keyFor(cid)),
  list: async () => (await listEncryptedSettings<OutboxRecord>(OUTBOX_PREFIX)).map((r) => r.value),
  remove: (cid) => deleteEncryptedSetting(keyFor(cid)),
};

export interface OutboxIO {
  put(row: OutboxRecord): Promise<void>;
  get(clientEnvelopeId: string): Promise<OutboxRecord | null>;
  list(): Promise<OutboxRecord[]>;
  remove(clientEnvelopeId: string): Promise<void>;
}

/** Per-transport attempt cap: the row parks 'unconfirmed' past it (surfaced, never silently dropped). */
export const OUTBOX_MAX_ATTEMPTS = 8;
/** Backoff: attempt n waits min(base * 2^n, cap) with ±25% jitter. */
export const OUTBOX_BACKOFF_BASE_MS = 30_000;
export const OUTBOX_BACKOFF_CAP_MS = 30 * 60_000;

export function outboxBackoffMs(attemptCount: number, jitter: () => number = Math.random): number {
  const base = Math.min(OUTBOX_BACKOFF_BASE_MS * 2 ** Math.max(0, attemptCount), OUTBOX_BACKOFF_CAP_MS);
  return Math.floor(base * (0.75 + 0.5 * jitter()));
}

/** Record a freshly prepared deposit. Idempotent on the CID — a re-prepare of the same note row updates nothing. */
export async function recordPrepared(io: OutboxIO, prepared: PreparedDeposit): Promise<OutboxRecord> {
  const existing = await io.get(prepared.client_envelope_id);
  if (existing) return existing;
  const row: OutboxRecord = {
    client_envelope_id: prepared.client_envelope_id,
    mailbox_id: prepared.mailbox_id,
    bytes: prepared.bytes,
    note_id: prepared.note_id,
    thread_id: prepared.thread_id,
    peer_fingerprint: prepared.peer_fingerprint,
    prepared_at: prepared.prepared_at,
    state: 'prepared',
    attempt_count: 0,
    last_attempt_at: 0,
  };
  await io.put(row);
  return row;
}

/** Fold one transport receipt into the row. Returns the updated row. */
export async function recordReceipt(
  io: OutboxIO,
  row: OutboxRecord,
  receipt: DeliveryReceipt,
  nowMs: number,
): Promise<OutboxRecord> {
  const state: OutboxState =
    receipt.status === 'delivered' ? 'delivered' : receipt.status === 'refused' ? 'refused' : 'unconfirmed';
  const next: OutboxRecord = {
    ...row,
    state,
    attempt_count: row.attempt_count + 1,
    last_attempt_at: nowMs,
  };
  await io.put(next);
  return next;
}

/**
 * Drain `unconfirmed` (and never-attempted `prepared`) rows, oldest-first, through the best
 * available transport. Identical bytes every time — CID makes relay-side redelivery safe.
 * `caps.mtu` holds back a deposit the pipe cannot carry rather than failing it.
 * Returns per-row outcomes for surfacing; a row past OUTBOX_MAX_ATTEMPTS parks.
 */
export async function drainOutbox(
  io: OutboxIO,
  transport: NoteTransport,
  opts: { nowMs?: () => number } = {},
): Promise<Array<{ client_envelope_id: string; outcome: 'delivered' | 'refused' | 'unconfirmed' | 'held-back' | 'parked' }>> {
  const now = opts.nowMs ?? Date.now;
  const rows = (await io.list())
    .filter((r) => r.state === 'unconfirmed' || r.state === 'prepared')
    .sort((a, b) => a.prepared_at - b.prepared_at);
  const out: Array<{ client_envelope_id: string; outcome: 'delivered' | 'refused' | 'unconfirmed' | 'held-back' | 'parked' }> = [];
  for (const row of rows) {
    if (row.attempt_count >= OUTBOX_MAX_ATTEMPTS) {
      out.push({ client_envelope_id: row.client_envelope_id, outcome: 'parked' });
      continue;
    }
    if (transport.caps?.mtu && row.bytes.length > transport.caps.mtu) {
      out.push({ client_envelope_id: row.client_envelope_id, outcome: 'held-back' });
      continue;
    }
    const due = row.last_attempt_at + outboxBackoffMs(row.attempt_count, () => 0.5);
    if (now() < due) continue; // backoff window not open — leave for a later drain
    await io.put({ ...row, state: 'delivering' });
    const receipt = await transport.deliver({
      mailbox_id: row.mailbox_id,
      bytes: row.bytes,
      client_envelope_id: row.client_envelope_id,
      note_id: row.note_id,
      thread_id: row.thread_id,
      peer_fingerprint: row.peer_fingerprint,
      prepared_at: row.prepared_at,
    });
    const next = await recordReceipt(io, row, receipt, now());
    out.push({ client_envelope_id: row.client_envelope_id, outcome: next.state === 'delivered' ? 'delivered' : next.state === 'refused' ? 'refused' : 'unconfirmed' });
  }
  return out;
}

/** In-memory OutboxIO for tests — same semantics, no IndexedDB. */
export function memOutboxIO(): OutboxIO & { rows: Map<string, OutboxRecord> } {
  const rows = new Map<string, OutboxRecord>();
  return {
    rows,
    put: async (r) => { rows.set(r.client_envelope_id, r); },
    get: async (id) => rows.get(id) ?? null,
    list: async () => [...rows.values()],
    remove: async (id) => { rows.delete(id); },
  };
}
