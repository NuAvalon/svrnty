// src/components/joiner-key-gate.ts
// Whether the joiner's screen may go on, by what THIS device holds for the open identity (copy ledger row 405). No Gate entry and no reply to the giver without this identity's private key.
// The decision is a function, not inline in the screen (the repo has no component renderer), so its order and its branches are tested; the reads are handed in. Two reads, because they are
// asked at two different moments:
//   - BEFORE THE PASSPHRASE PROMPT (nothing is unlocked): is there a key row at all, and could the store be read. On a device with no key row any typed text "unlocks", so no prompt is shown.
//   - AT THE WRITE, in the open session, before the first write on either road (a new person, a giver already known): can the key be loaded. A row can be there and still not open (damaged,
//     refused by the binding check, sealed under another passphrase), and then nothing is written and nothing is sent.
// FAIL-CLOSED: a read that fails never takes the old path. A refused key row keeps the frozen sentence of its kind (the 'join' site of KEY_REFUSAL_LINES: the identity is open here, so never "unlock").
import { KEY_REFUSAL_LINES, keyRefusalKind } from '@/lib/identity/key-epoch-copy';

export const JOIN_NO_KEY = "This device doesn't hold the private key for this identity, so it can't join. To join, use a device that holds your key.";
export const JOIN_KEY_READ_FAILED = "This device couldn't read its stored keys, so it can't join right now. Try again.";

export type JoinStop = 'no-key' | 'read-failed' | 'refused-proven' | 'refused-unchecked';

export interface KeyGateDeps {
  readKeyRecordForm(owner: string): Promise<'encrypted' | 'legacy' | 'malformed' | 'missing'>;
  loadKey(owner: string): Promise<{ privateKey: string; passphrase: string } | null>;
}

/** Asked with no session: no key row stops the join, a failed read stops it too, any row that is there goes on to the prompt (the write read decides whether it opens). */
export async function keyGateBeforePrompt(owner: string, deps: Pick<KeyGateDeps, 'readKeyRecordForm'>): Promise<'no-key' | 'read-failed' | null> {
  try {
    return (await deps.readKeyRecordForm(owner)) === 'missing' ? 'no-key' : null;
  } catch {
    return 'read-failed';
  }
}

/** Asked in the open session, right before the first write: a key goes on; no row, a refused row, or any other failure stops. */
export async function keyGateAtWrite(owner: string, deps: Pick<KeyGateDeps, 'loadKey'>): Promise<JoinStop | null> {
  try {
    const key = await deps.loadKey(owner);
    if (key === null || key === undefined) return 'no-key';
    return typeof key.privateKey === 'string' && key.privateKey !== '' ? null : 'read-failed';
  } catch (e) {
    const kind = keyRefusalKind(e);
    return kind === 'proven' ? 'refused-proven' : kind === 'unchecked' ? 'refused-unchecked' : 'read-failed';
  }
}

/** The sentence for a stop. */
export function joinStopLine(stop: JoinStop): string {
  if (stop === 'no-key') return JOIN_NO_KEY;
  if (stop === 'refused-proven') return KEY_REFUSAL_LINES.join.proven;
  if (stop === 'refused-unchecked') return KEY_REFUSAL_LINES.join.unchecked;
  return JOIN_KEY_READ_FAILED;
}
