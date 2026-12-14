// src/lib/trust/beacon-pair-gate-real.ts: the pair gate bound to its REAL readers, and the ONE place a confirmed port is built from it.
//
// The pure gate (beacon-pair-gate.ts) answers "may the beacon wire send for this pair?" from injected readers. This file injects the real ones, each the ruled one:
//  - the id a row's own keys hash to: rowDerivedId (beacon-row-id.ts), never a stored spelling and never a claim;
//  - the owner's Verify stamp, compared against that DERIVED id (ownerStampNames, in trust-recipe.ts: this file names no stamp field);
//  - trust: effectiveTrusted(owner, derived), the in-memory mirror (an unloaded, locked or latched mirror reads NO);
//  - the contact list and the blinded pair id from the store.
// createGatedBeaconConfirmedPort(owner) builds the gate AND the base port from the SAME owner variable and is the only non-test place that does either: a pair cannot be confirmed here for
// one identity's records through another identity's contacts and trust. The port itself cannot be built without a gate (createConfirmedPort refuses), so the gate is never built without being wired.
import { createPairGate, type GateContact } from './beacon-pair-gate';
import type { ConfirmedPortWithFaults, GateReporter, PairGateFn } from './beacon-confirmed';
import { effectiveTrusted } from './effective-trust';
import { ownerStampNames } from './trust-recipe';
import { rowDerivedId } from './beacon-row-id';
import { beaconPairIdFor, createBeaconConfirmedPort, getAllContacts } from '../identity/client-store';

/** a contact as the gate's readers see it: the gate's own fields, the three keys the id derives from, and whatever the stamp reader takes (this file names no stamp field) */
type RealContact = GateContact & { public_key?: string; pq_kem_public_key?: string; pq_sig_public_key?: string } & Parameters<typeof ownerStampNames>[0];

export interface RealGateDeps {
  contacts(owner: string): Promise<ReadonlyArray<RealContact>>;
  /** Optional: the store's own, bound to the gate's owner, is the default. An injected one takes the contact alone. */
  pairIdOf?(fingerprint: string): Promise<string>;
  basePort(owner: string, gate: PairGateFn, report?: GateReporter): ConfirmedPortWithFaults;
}
const REAL: RealGateDeps = { contacts: (owner) => getAllContacts(owner) as Promise<ReadonlyArray<RealContact>>, basePort: createBeaconConfirmedPort };

/** The store's pair id takes the OWNER first (the owner's own index key blinds it) and the contact second; the gate's reader takes the contact alone. This binds the owner, once, in one place. */
export function ownerBoundPairIdOf(owner: string, pairIdFor: (owner: string, contactFingerprint: string) => Promise<string>): (fingerprint: string) => Promise<string> {
  return (fingerprint) => pairIdFor(owner, fingerprint);
}

/** The gate as the port asks it: true only when the pure gate says ok. Any throw (a locked session, an unreadable store) is handled by the pure gate as NO. */
export function createRealPairGate(owner: string, deps: Pick<RealGateDeps, 'contacts' | 'pairIdOf'> = REAL): PairGateFn {
  const pairIdOf = deps.pairIdOf ?? ownerBoundPairIdOf(owner, beaconPairIdFor);
  const gate = createPairGate<RealContact>({
    contacts: () => deps.contacts(owner),
    pairIdOf: (fingerprint) => pairIdOf(fingerprint),
    deriveId: (c) => rowDerivedId(c),
    stampMatches: (c, derivedId) => ownerStampNames(c, derivedId),
    trustAnswer: (_c, derivedId) => effectiveTrusted(owner, derivedId),
  });
  return async (pairId) => (await gate.check(pairId)).ok === true;
}

/** The confirmed port the beacon client asks: the confirmed record AND the held generation AND the pair gate, all for THIS owner. */
export function createGatedBeaconConfirmedPort(owner: string, report?: GateReporter, deps: Partial<RealGateDeps> = {}): ConfirmedPortWithFaults {
  const d: RealGateDeps = { ...REAL, ...deps };
  const gate = createRealPairGate(owner, d);
  return d.basePort(owner, gate, report);
}
