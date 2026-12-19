// src/components/joiner-piece-refusal.ts: which line the recovery-piece prompt shows after the store REFUSED a piece the person typed a passphrase for (copy ledger row 391).
// The decision is a function, not inline in the screen, so its order and its branches are tested (the repo has no component renderer). States, in this order:
//   1. legacy-only (the owner's key is still stored unsealed): its own road, today's lines; never the cannot-check sentence (that person has a way forward: the set-a-passphrase step);
//   2. a READ error while asking why: the screen's own "couldn't be saved" line (an unreadable store does not prove the device is empty, and it is not the passphrase's fault);
//   3. nothing the unlock check could try exists for the owner: the one cannot-check sentence, the same for the real passphrase, a wrong one and another identity's;
//   4. a sealed record OPENS now (the unlock's own check had failed once): "couldn't be saved" (a new try verifies them);
//   5. sealed records exist and none opens: today's lines (another identity's passphrase opened: that line; else the wrong-passphrase line).
// The question needs the open session, so the order is: ask, pick the line, lock the session on EVERY branch, return. It adds nobody to the verified set and writes nothing.
import { JOINER_FAILURE_MESSAGES, SHARD_KEEP_COPY } from './joiner-ceremony-copy';

const WRONG_PASSPHRASE = 'That passphrase didn’t unlock your identity. Please try again.';

export interface PieceRefusalDeps {
  deviceKeyState(owner: string): Promise<string>;
  pieceRefusalCause(owner: string): Promise<'nothing-to-check' | 'a-record-opens' | 'none-opens'>;
  lockSession(): void;
}

export async function pieceRefusalFor(a: { owner: string; anyOpen: boolean; deps: PieceRefusalDeps }): Promise<{ line: string; cannotCheck: boolean }> {
  const { owner, anyOpen, deps } = a;
  const today = anyOpen ? SHARD_KEEP_COPY.otherIdentity : WRONG_PASSPHRASE;
  try {
    if ((await deps.deviceKeyState(owner)) === 'legacy-only') return { line: today, cannotCheck: false };
    const cause = await deps.pieceRefusalCause(owner);
    if (cause === 'nothing-to-check') return { line: SHARD_KEEP_COPY.cannotCheck, cannotCheck: true };
    if (cause === 'a-record-opens') return { line: JOINER_FAILURE_MESSAGES.keepPiece, cannotCheck: false };
    return { line: today, cannotCheck: false };
  } catch {
    return { line: JOINER_FAILURE_MESSAGES.keepPiece, cannotCheck: false };
  } finally {
    try { deps.lockSession(); } catch { /* a lock that cannot run leaves nothing more to undo here */ }
  }
}
