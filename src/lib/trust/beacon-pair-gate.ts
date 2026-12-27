// src/lib/trust/beacon-pair-gate.ts: the pair gate. ONE function answers "may the beacon wire send for this pair?", and hands back the key it checked.
//
// It replaces the confirmed set as the thing the wire asks (the set is empty by construction today: nothing live writes it). The answer is read at gate time from ONE contact row:
//  - exactly ONE row maps to the pair id (zero, or more than one, is no),
//  - the keys on that row DERIVE the row's fingerprint: the injected deriveId returns the FULL 64-hex id computed from the keys, and the row's stored fingerprint must equal it byte for byte
//    (no prefix, no case or spacing variants: a stored spelling is never a key, and a normalising compare would re-open the spelling twins),
//  - the owner's stamp names the current key (a Verify made on an older key does not count),
//  - the key's signer is that same derived id, byte for byte (the identity whose signed card the beacon key came from),
//  - the contact is trusted, by the injected reader (the binding decides WHICH reading of trust; the gate never looks at a trust field, and a non-boolean answer is no),
//  - the held beacon key is well-formed.
// Any throw (a locked session, an unreadable store, a failing derive) is no. The key returned IS the key checked: the wire's counterpart key is this return value, never a second read
// that could see another row or a replaced key.
//
// NOT gated here: withdraws. A row deposited before a key change must still be withdrawn, so removeAtTap and the pending-withdraw drain never ask this gate.
//
// Pure: the store, the pair-id blinding, the key derivation, the owner-stamp check and the trust reading are all INJECTED, so it is tested without a store, and so this file reads no trust
// field and names no owner stamp or key field itself (the repo's trust-reader ratchet and its two who-may-name-it lists fence exactly that). The real readers are bound where the gate is wired.
import { currentFingerprintOf } from './trust-recipe';
import { knownBeaconOf, type HeldBeaconKey } from './beacon-contact-key';

/** The only fields of a stored contact this gate reads itself; the rest go through the injected readers. The held key's own fields come from HeldBeaconKey. */
export interface GateContact extends HeldBeaconKey {
  fingerprint?: string;
  did?: string;
  current_fp?: string;
  /** the durable id of the identity key whose signed card the held beacon key came from */
  beacon_key_signer?: unknown;
}

export type PairGateAnswer = { ok: false } | { ok: true; key: string; generation: number };

export interface PairGateDeps<C extends GateContact = GateContact> {
  /** every contact of the owner; throws when the session is locked or the store cannot be read */
  contacts(): Promise<ReadonlyArray<C>>;
  /** the local blinded pair id for a durable fingerprint; throws for a fingerprint that is not a durable id (that contact has no pair) */
  pairIdOf(fingerprint: string): Promise<string>;
  /** the FULL 64-hex durable id the keys stored on this row hash to, or null when they bind to none (the real one is rowDerivedId in beacon-row-id.ts: it computes the id from the stored keys and takes no claim, so it never goes through fingerprintMatchesKey, which accepts a prefix); never a stored spelling */
  deriveId(contact: C): Promise<string | null>;
  /** true iff the owner's stamp on this row names the current key and says it was verified */
  stampMatches(contact: C, currentFingerprint: string): boolean | Promise<boolean>;
  /** true iff this contact is trusted, asked about the DERIVED id (the latch and the passes are keyed by the durable id, so a twin row cannot answer for the person). Which reading of trust this is = the caller's binding; the gate never looks at a trust field itself */
  trustAnswer(contact: C, derivedId: string): boolean | Promise<boolean>;
}

export interface PairGate {
  check(pairId: string): Promise<PairGateAnswer>;
}

const NO: PairGateAnswer = { ok: false };

/** A durable id: exactly 64 lowercase hex. Anything else is not an id. */
const DURABLE_ID = /^[0-9a-f]{64}$/;

export function createPairGate<C extends GateContact>(deps: PairGateDeps<C>): PairGate {
  return {
    async check(pairId: string): Promise<PairGateAnswer> {
      try {
        const matches: C[] = [];
        for (const c of await deps.contacts()) {
          if (typeof c.fingerprint !== 'string' || c.fingerprint === '') continue;
          let id: string;
          try { id = await deps.pairIdOf(c.fingerprint); } catch { continue; } // not a durable id: this contact has no pair
          if (id === pairId) matches.push(c);
        }
        if (matches.length !== 1) return NO;
        const c = matches[0];
        const derived = await deps.deriveId(c);
        if (typeof derived !== 'string' || !DURABLE_ID.test(derived)) return NO;
        if (c.fingerprint !== derived) return NO; // byte-equal: a prefix, an upper-case or a spaced spelling of the right key is a different string
        if ((await deps.trustAnswer(c, derived)) !== true) return NO;
        const current = currentFingerprintOf(c);
        if ('did' in c && (typeof c.did !== 'string' || !DURABLE_ID.test(c.did) || current !== derived)) return NO;
        if (!current || (await deps.stampMatches(c, current)) !== true) return NO;
        if (c.beacon_key_signer !== derived) return NO;
        const held = knownBeaconOf(c);
        if (!held) return NO;
        return { ok: true, key: held.publicKey, generation: held.keyGeneration };
      } catch {
        return NO;
      }
    },
  };
}
