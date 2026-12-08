// src/lib/messaging/deliver.ts
// The transport.deliver() seam (pq-groups-ring-channels-spec §6.1): a send prepares a deposit ONCE
// (seal + ratchet + sign — transport.ts), and a pluggable transport carries identical opaque bytes
// to a mailbox-shaped address. Nothing transport-specific may leak above the seam: adapters report
// only {delivered | refused | unconfirmed}.
//
//   http-relay   — today's POST /envelope semantics, byte-for-byte (POST_TIMEOUT_MS + abort race
//                  + status-class mapping preserved exactly)
//   ble-gatt / wifi-aware / meshtastic-bridge — future adapters; each is a new NoteTransport impl,
//                  zero send-path edits (sage's track).

export const POST_TIMEOUT_MS = 30_000;

/**
 * What a send prepared, exactly once — the durable unit the outbox persists and the transport
 * retries verbatim. `bytes` is the sealed armored blob as it appears in the POST body's `blob`
 * field today; it is NEVER re-sealed between attempts (re-sealing would change the bytes and
 * defeat client-envelope-ID idempotency).
 */
export interface PreparedDeposit {
  mailbox_id: string;
  bytes: string;
  /** 16B hex — deterministic per (sender, note, epoch): minted once at prepare time, carried in
   *  the deposit's outer header (v1: alongside mailbox_id in the POST JSON). The relay keeps
   *  (mailbox_id, CID) in a bounded TTL set; a re-POST of the same CID returns the original 2xx
   *  without re-inserting. Relay-side dedupe lands separately — this field is wire-additive and
   *  ignored by relays that don't know it. */
  client_envelope_id: string;
  note_id: string;
  thread_id: string;
  peer_fingerprint: string;
  prepared_at: number; // ms — fixes the CID epoch AND outbox ordering
}

/** What a transport may report — the ONLY vocabulary above the seam (no HTTP codes, no GATT handles). */
export type DeliveryStatus = 'delivered' | 'refused' | 'unconfirmed';
export interface DeliveryReceipt {
  status: DeliveryStatus;
  transport: string;
  /** Optional relay-side id (e.g. the stored envelope's id) when the transport learns one. */
  envelope_id?: string;
  /** Optional human-readable cause (e.g. the relay's status line) surfaced in the send's error text. */
  detail?: string;
}

export interface TransportCaps {
  mtu?: number; // bytes — a pipe that cannot carry the deposit holds it for a better one
  rate?: number;
  duplex?: 'half' | 'full';
}

export interface NoteTransport {
  name: string;
  caps?: TransportCaps;
  deliver(prepared: PreparedDeposit): Promise<DeliveryReceipt>;
}

/** The CID epoch bucket — 24h. A same-day retry of the same note carries the same CID. */
export const CID_EPOCH_MS = 86_400_000;

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * client-envelope-ID = H(sender_fp ‖ note_id ‖ epoch_of(prepared_at))[0:16] — 16 bytes, hex.
 * Deterministic, so every retry of one prepared deposit carries the SAME id; bounded — it is
 * minted once and carried, never an oracle query.
 */
export async function clientEnvelopeId(
  senderFingerprint: string,
  noteId: string,
  preparedAtMs: number,
): Promise<string> {
  const epoch = Math.floor(preparedAtMs / CID_EPOCH_MS);
  const input = new TextEncoder().encode(`${senderFingerprint}\n${noteId}\n${epoch}`);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
  return toHex(digest.subarray(0, 16));
}

/**
 * The one production adapter: today's POST /envelope, byte-for-byte. 2xx ⇒ delivered; 4xx ⇒ refused
 * (the relay looked and stored nothing — terminal); ANYTHING else (throw, timeout, 5xx) ⇒ unconfirmed
 * (the relay MAY hold it — the outbox retries identical bytes, safe under CID dedupe).
 * The hard race is preserved verbatim: a fetchImpl that ignores the abort signal still cannot hang.
 */
export function httpRelayTransport(args: {
  relayBase?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): NoteTransport {
  const relayBase = args.relayBase ?? '/api/relay';
  const fetchImpl = args.fetchImpl ?? fetch;
  return {
    name: 'http-relay',
    deliver: async (prepared) => {
      const abort = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timedOut = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          abort.abort();
          reject(new Error('the relay did not answer in time'));
        }, args.timeoutMs ?? POST_TIMEOUT_MS);
      });
      const posted = fetchImpl(`${relayBase}/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mailbox_id: prepared.mailbox_id,
          blob: prepared.bytes,
          client_envelope_id: prepared.client_envelope_id,
        }),
        signal: abort.signal,
      });
      posted.catch(() => {}); // if the timeout wins, a later rejection must not surface unhandled
      let res: Response;
      try {
        res = await Promise.race([posted, timedOut]);
      } catch (e) {
        return { status: 'unconfirmed', transport: 'http-relay', detail: e instanceof Error ? e.message : 'the relay did not confirm' };
      } finally {
        clearTimeout(timer);
      }
      if (res.ok) return { status: 'delivered', transport: 'http-relay' };
      if (res.status >= 400 && res.status < 500) return { status: 'refused', transport: 'http-relay' };
      // 5xx / gateway 502/504: the answer can come back AFTER the relay stored it — unconfirmed.
      return { status: 'unconfirmed', transport: 'http-relay', detail: `the relay answered ${res.status}; it may have stored the message` };
    },
  };
}
