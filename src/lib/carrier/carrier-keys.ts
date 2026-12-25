// src/lib/carrier/carrier-keys.ts
// The carrier's KEY PROVIDER (#1340 A1): a contact's current and second key sets, read from the sets this phone already holds. Nothing here
// makes, changes or sends a key. The current set = the person's K (pair_keys) with the id of their pass in the book that is not the second
// set's; the second set = second_sets ('waiting' or 'leaving') while its pass is still in the book. Every reader throws when locked or
// unreadable, and so does this: an unreadable record is never "no key". When the book can't say which pass is current, this throws rather
// than guess. K never appears in an error.
import { hexToBytes } from '@noble/hashes/utils.js';
import type { CarrierKeySets } from './update-carrier';

export interface CarrierKeyDeps {
  /** The person's K (64 lower-case hex), or null when none is held. Throws when locked or unreadable. */
  pairKey(peer: string): Promise<string | null>;
  /** The person's second set, or null. Throws when locked or unreadable. */
  second(peer: string): Promise<{ passId: string; key: string; state: 'waiting' | 'leaving' } | null>;
  /** The ids of the passes this owner issued to the person (the pass book). Throws when locked or unreadable. */
  issuedPassIds(peer: string): Promise<string[]>;
}

export class CarrierKeysAmbiguousError extends Error {
  constructor() {
    super('the pass book holds more than one current pass for this contact; no key set was chosen');
    this.name = 'CarrierKeysAmbiguousError';
  }
}

export function createCarrierKeys(deps: CarrierKeyDeps): (peer: string) => Promise<CarrierKeySets | null> {
  return async (peer) => {
    const [k, sec, issued] = await Promise.all([deps.pairKey(peer), deps.second(peer), deps.issuedPassIds(peer)]);
    // A second set whose pass is gone from the book is dead (a Block took the passes): never used.
    const second = sec && issued.includes(sec.passId) ? { key: hexToBytes(sec.key), state: sec.state, passId: sec.passId } : null;
    let current: CarrierKeySets['current'] = null;
    if (k !== null) {
      const others = issued.filter((id) => id !== sec?.passId);
      if (others.length > 1) throw new CarrierKeysAmbiguousError();
      if (others.length === 1) current = { key: hexToBytes(k), passId: others[0] };
    }
    return current || second ? { current, second } : null;
  };
}
