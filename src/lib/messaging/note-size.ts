const encoder = new TextEncoder();

export const NOTE_BODY_MAX_BYTES = 13_500;

const DEPOSIT_FIXED_OVERHEAD_BYTES = 13_000;
const DEPOSIT_EXPANSION_NUMERATOR = 16;
const DEPOSIT_EXPANSION_DENOMINATOR = 5;

export function noteBodyBytes(body: string): number {
  return encoder.encode(body).length;
}

// 13,000 + 3.2 * body (16 / 5) is a conservative rounded-up upper bound on the measured fit for a note with an attached signature
// (12,691 + 3.17 * body); a digest-signed note would be about 12,179 + 1.333 * body.
export function noteDepositEstimate(bodyBytes: number): number {
  return DEPOSIT_FIXED_OVERHEAD_BYTES
    + Math.ceil((bodyBytes * DEPOSIT_EXPANSION_NUMERATOR) / DEPOSIT_EXPANSION_DENOMINATOR);
}

export function noteBodyCap(): number {
  return NOTE_BODY_MAX_BYTES;
}

export function noteFits(body: string): boolean {
  return noteBodyBytes(body) <= noteBodyCap();
}
