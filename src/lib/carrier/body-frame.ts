// src/lib/carrier/body-frame.ts
/**
 * Update carrier — BODY FRAMING inside the seal.
 *
 * Every carrier body (Know, line, ack, restore) is framed the same way and padded to its size class:
 *   [u16 payload length, big-endian][payload][zero padding up to the class size]
 * so two bodies of one class always have the same length, whatever they carry. Updates and acks share
 * the small class. Letters use the middle class, and bulk batches use the largest. The class sizes are
 * placeholders until the relay format is frozen.
 */
export type SizeClass = 'update' | 'letter' | 'bulk';

export const CLASS_BODY_SIZE: Record<SizeClass, number> = {
  update: 192,
  letter: 1024,
  bulk: 8192,
};

const LEN_BYTES = 2;

/** The largest payload that fits a class. */
export function maxPayload(cls: SizeClass): number {
  return CLASS_BODY_SIZE[cls] - LEN_BYTES;
}

export function frameBody(payload: Uint8Array, cls: SizeClass): Uint8Array {
  if (payload.length > maxPayload(cls)) throw new Error('payload too large for its size class');
  const out = new Uint8Array(CLASS_BODY_SIZE[cls]);
  out[0] = payload.length >> 8;
  out[1] = payload.length & 0xff;
  out.set(payload, LEN_BYTES);
  return out;
}

/** Null unless the body is exactly one class size, its length fits, and every padding byte is zero. */
export function unframeBody(body: Uint8Array): Uint8Array | null {
  if (!Object.values(CLASS_BODY_SIZE).includes(body.length)) return null;
  const len = (body[0] << 8) | body[1];
  if (len > body.length - LEN_BYTES) return null;
  for (let i = LEN_BYTES + len; i < body.length; i++) if (body[i] !== 0) return null;
  return body.slice(LEN_BYTES, LEN_BYTES + len);
}
