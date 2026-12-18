// src/lib/messaging/transport-deliver.ts
// `transport.deliver()` — the delivery half of the seal-vs-POST split (spec §6.1, migration
// step 2). Every send path converges on ONE shape: opaque bytes to an opaque address, through
// a pluggable pipe. Adapters translate whatever their transport gives them (HTTP status codes
// today, GATT handles / mesh ACKs later) into exactly three outcomes — nothing transport-specific
// may leak above the seam. The pipe never sees plaintext: `bytes` is the sealed blob, `mailbox_id`
// the blind address it already was.

/** How a delivery ended, transport-agnostic. Maps 1:1 onto the relay-answer semantics the send
 *  path already implements (Flint #823 T1): delivered = accepted; refused = the pipe ANSWERED and
 *  turned it down — terminal, it holds nothing; unconfirmed = no definite answer — the bytes MAY
 *  be held, so this must never read as "not sent" and retries go through the outbox with identical
 *  bytes + client-envelope-ID (§6.3/§6.4, next stage). */
export type DeliveryStatus = 'delivered' | 'refused' | 'unconfirmed';

export interface DeliveryReceipt {
  status: DeliveryStatus;
  /** which pipe carried it — 'http-relay' today; 'ble-gatt' / 'wifi-aware' / 'meshtastic-bridge'
   *  plug in later with zero send-path edits (§6.5 step 4). */
  transport: string;
  /** transport-assigned id when one exists (the relay has none today — reserved). */
  envelope_id?: string;
  /** diagnostic only, never load-bearing above the seam: the relay's HTTP status when an answer
   *  arrived; the failure shape when none did; the transport's own error text where one exists.
   *  Carried so the legacy send path can reconstruct its pinned user-facing error messages
   *  byte-identically while the seam contract stays three clean outcomes. */
  detail?: { httpStatus?: number; reason?: 'timeout' | 'network' | 'http'; errorMessage?: string };
}

/** What every pipe carries: an identical address shape and identical opaque bytes. */
export interface PreparedDelivery {
  mailbox_id: string;
  /** the sealed blob exactly as prepared — a pipe must carry it byte-identically; re-sealing
   *  belongs to a NEW deposit, never to a retry (idempotency, §6.3). */
  bytes: string;
}

export interface DeliverTransport {
  readonly name: string;
  /** CONTRACT NOTE (review #836 fix 6): detail.errorMessage becomes user-facing text above the
   *  seam — the legacy send path reconstructs its pinned error strings from it byte-identically.
   *  An adapter must therefore NEVER copy peer-, bridge-, or relay-supplied text into it: only
   *  the transport's own local error text (a fetch exception message today, a GATT/mesh stack's
   *  local diagnostic tomorrow). Text that crossed a trust boundary is not a diagnostic — it is
   *  content, and it does not belong in a user-facing error surface. */
  deliver(prepared: PreparedDelivery): Promise<DeliveryReceipt>;
}

export const POST_TIMEOUT_MS_DEFAULT = 30_000;

/** The http-relay adapter — exactly today's POST /envelope semantics, byte-for-byte: the same
 *  bounded race (a fetch implementation that ignores the abort signal must not hang the send),
 *  the same status-class mapping: 2xx delivered; 4xx refused (the relay looked and stored nothing);
 *  anything else — 5xx, timeout, network throw — unconfirmed, because the answer can be lost AFTER
 *  the relay stored the envelope. */
export function httpRelayTransport(opts: {
  relayBase?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): DeliverTransport {
  const relayBase = opts.relayBase ?? '/api/relay';
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? POST_TIMEOUT_MS_DEFAULT;
  return {
    name: 'http-relay',
    async deliver(prepared) {
      const abort = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      let timedOutFired = false;
      const timedOut = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOutFired = true;
          abort.abort();
          reject(new Error('timeout'));
        }, timeoutMs);
      });
      const posted = fetchImpl(`${relayBase}/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mailbox_id: prepared.mailbox_id, blob: prepared.bytes }),
        signal: abort.signal,
      });
      posted.catch(() => {}); // if the timeout wins, a later rejection must not surface unhandled
      let res: Response;
      try {
        res = await Promise.race([posted, timedOut]);
      } catch (e) {
        return {
          status: 'unconfirmed',
          transport: 'http-relay',
          detail: {
            reason: timedOutFired ? 'timeout' : 'network',
            errorMessage: e instanceof Error ? e.message : String(e),
          },
        };
      } finally {
        clearTimeout(timer);
      }
      if (res.ok) return { status: 'delivered', transport: 'http-relay', detail: { httpStatus: res.status } };
      if (res.status >= 400 && res.status < 500) {
        return { status: 'refused', transport: 'http-relay', detail: { httpStatus: res.status } };
      }
      return { status: 'unconfirmed', transport: 'http-relay', detail: { httpStatus: res.status, reason: 'http' } };
    },
  };
}
