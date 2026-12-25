// src/lib/trust/trust-fill.ts
/**
 * The two things both Trust phases share on the wire, kept in ONE module so the phases cannot drift apart:
 *
 *   fillBody()  the body of a Trust cell that has nothing to say to its contact: one 0x00 byte, then 80 bytes from the platform CSPRNG.
 *               Every Trust cell body has this one length, so a cell that carries a message and a cell that carries none look the same.
 *   LP          the length prefix for hashed and derived fields: lpBin / lpStr of crypto/lp-tlv.ts (u32 big-endian length, then the bytes),
 *               re-exported here unchanged. There is no second copy.
 *
 * PURE: no store, no I/O. Nothing but the CSPRNG is read.
 *
 * Run: npx tsx --test src/lib/trust/trust-fill.test.ts
 */
export { lpBin, lpStr } from '../crypto/lp-tlv';

/** The length of every Trust cell body. */
export const FILL_BODY_LEN = 81;
/** The first byte of a body that carries no message. */
export const FILL_TYPE = 0;

/** A fresh body that carries no message: 0x00, then 80 random bytes. Never reused: every call draws again. */
export function fillBody(): Uint8Array {
  const out = crypto.getRandomValues(new Uint8Array(FILL_BODY_LEN));
  out[0] = FILL_TYPE;
  return out;
}
