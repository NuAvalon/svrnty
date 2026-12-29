// The owner-visible retry schedule for a note the relay turns away. The step is the PERSON's queue step,
// not one note's own count; jitter is drawn fresh for every wait from the secure random source.
export const RETRY_BASE_MS = 60_000;
export const RETRY_FLOOR_MS = 24 * 60 * 60_000;
export const RETRY_JITTER_MIN = 0.5;
export const RETRY_ASK_AGAIN_DAYS = 7;
export const RETRY_REMIND_DAYS = 1;

// The line and the three choices a sender gets once a waiting note has slowed to the floor. They never name a reason for the refusal.
export const RETRY_STILL_PENDING_LINE = "Still pending. The app keeps trying while it's open.";
export const RETRY_KEEP = 'Keep trying';
export const RETRY_REMIND = 'Remind me';
export const RETRY_DROP = 'Stop trying';

/** The only relay answers that may end a note as Not sent: the letter itself is bad or too large. Other 4xx answers keep waiting. */
export function terminalRelayRefusal(status: number): boolean {
  return status === 400 || status === 413;
}

/** A definite relay answer that did not accept the letter but may later succeed, so the waiting queue keeps it on schedule. */
export function waitingRelayRefusal(status: number): boolean {
  return status >= 400 && status < 500 && status !== 408 && !terminalRelayRefusal(status);
}

/** A uniform secure random draw in [0, 1). The schedule does not use Math.random: every supported app/runtime has crypto.getRandomValues. */
export function secureRandomUnit(): number {
  const c = globalThis.crypto;
  if (!c?.getRandomValues) throw new Error('secure random source unavailable');
  const buf = new Uint32Array(1);
  c.getRandomValues(buf);
  return buf[0] / 0x100000000;
}

/** The unjittered exponential step: base, doubling, capped at the floor. */
export function retryStepMs(step: number): number {
  const whole = Math.max(0, Math.floor(Number.isFinite(step) ? step : 0));
  if (whole >= 31) return RETRY_FLOOR_MS;
  return Math.min(RETRY_BASE_MS * (2 ** whole), RETRY_FLOOR_MS);
}

/** One fresh jittered wait for this step. A new random factor is drawn on every call; one factor must never serve a whole note. */
export function retryWaitMs(step: number, random: () => number = secureRandomUnit): number {
  const draw = random();
  const unit = Number.isFinite(draw) ? Math.min(Math.max(draw, 0), 0.999999999999) : 0;
  return Math.ceil(retryStepMs(step) * (RETRY_JITTER_MIN + (1 - RETRY_JITTER_MIN) * unit));
}
