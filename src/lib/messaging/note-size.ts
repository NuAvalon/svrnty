const encoder = new TextEncoder();

export const NOTE_BODY_MAX_BYTES = 13_500;

const DEPOSIT_FIXED_OVERHEAD_BYTES = 13_000;
const DEPOSIT_EXPANSION_NUMERATOR = 16;
const DEPOSIT_EXPANSION_DENOMINATOR = 5;

export function noteBodyBytes(body: string): number {
  return encoder.encode(body).length;
}

export function noteDepositEstimate(bodyBytes: number): number {
  return DEPOSIT_FIXED_OVERHEAD_BYTES
    + Math.ceil((bodyBytes * DEPOSIT_EXPANSION_NUMERATOR) / DEPOSIT_EXPANSION_DENOMINATOR);
}

export function noteFits(body: string): boolean {
  return noteBodyBytes(body) <= NOTE_BODY_MAX_BYTES;
}
