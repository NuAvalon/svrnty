// src/lib/identity/identity-hold-reader.ts
// ONE READ over the identity hold: is this person's key unsettled? No write, no pin. A caller that must not act on a key nobody compared
// (a table sealed to a contact, a letter taken from one) asks here, by the person's DID, and treats true as "no key yet".
//
//   the session is locked, or the store fails        THROWS: nothing was decided, never an answer
//   the index or this person's row can't be read     true    (a record that can't be read is never "nobody has a record")
//   read, and holdWaits says unsettled               true    (holdWaits, never the view's own wait: the view can't see what was left out)
//   read, and settled                                false
//   absent (the index reads and names no such row)   false
//
// The answer is a moment's truth: a line that arrives after the read is seen at the next one. Nothing in the app writes the hold yet, so
// over the app's own store every answer is false until the arrival side exists. Nothing calls this yet.
import { createIdentityHoldPorts } from './client-store';
import { HoldStoreError, holdWaits, readHold, readHoldIndex, type HoldDeps } from './identity-hold-store';

/** The same DID asked twice in one call: the caller's map from contacts to people is wrong, and no answer is picked. */
export class HoldReaderError extends Error {
  constructor() { super('identity hold reader: the same person was asked for twice'); this.name = 'HoldReaderError'; }
}

/** One answer per DID, in order. The index is read ONCE; the session is looked at before the first read and after the last. */
export async function keysUnsettledWith(d: HoldDeps, dids: readonly string[]): Promise<boolean[]> {
  if (new Set(dids).size !== dids.length) throw new HoldReaderError();
  if (!d.unlocked()) throw new HoldStoreError('storage');
  const index = await readHoldIndex(d);
  const out: boolean[] = [];
  for (const did of dids) {
    const read = await readHold(d, did, index);
    out.push(read.state === 'unreadable' || (read.state === 'read' && holdWaits(read.record).wait));
  }
  // An absent row read while the session locked on the way says nothing: only an unlocked read counts.
  if (!d.unlocked()) throw new HoldStoreError('storage');
  return out;
}

/** Over the app's own store, for one owner. */
export const keysUnsettled = (owner: string, dids: readonly string[]): Promise<boolean[]> => keysUnsettledWith(createIdentityHoldPorts(owner).deps, dids);

export const keyUnsettled = async (owner: string, did: string): Promise<boolean> => (await keysUnsettled(owner, [did]))[0];
