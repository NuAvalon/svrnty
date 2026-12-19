// src/lib/trust/beacon-key-intake-real.ts — #956 S1b: the REAL ports for beacon-key-intake.ts, wired to the sealed stores.
//
// This is the only place that connects the key replacement to storage. It is small on purpose: every decision is in beacon-key-intake.ts and
// beacon-key-replace.ts, which are tested with fakes; this file is exercised by the browser spec against the real stores.
import {
  createBeaconPorts, destroyBeaconSeedsAndStartOver, readBeaconKeyRecord, readBeaconSeeds, updateBeaconSeeds, updateContactIf,
} from '../identity/client-store';
import { secretOf } from '../identity/beacon-key-record';
import { createGatedBeaconConfirmedPort } from './beacon-pair-gate-real';
import { checkBeaconPublicKey } from '../crypto/beacon-key';
import { replaceContactBeaconKeyWith, type KeyIntakePorts, type ReplaceTarget } from './beacon-key-intake';
import type { KeyReplaceOutcome } from './beacon-key-replace';
import { keyBackfillPatch, keyReplacePatch, signerBackfillPatch, type BeaconIntake } from './beacon-contact-key';
import type { RowKeys } from './beacon-row-id';

/** What a 'backfill-signer' verdict carries: the key the row holds, and the signer to add to it. */
export type SignerBackfill = NonNullable<BeaconIntake['signerBackfill']>;
/** ...with the row keys its id was derived from: the write refuses a row whose keys are not these. */
export type SignerBackfillTarget = SignerBackfill & { rowKeys: RowKeys };
/** What a 'backfill' verdict carries: the key to put on an existing row that holds none, with its generation and signer, and the row keys its id came from. */
export type KeyBackfillTarget = NonNullable<BeaconIntake['keyBackfill']> & { rowKeys: RowKeys };

export function realKeyIntakePorts(ownerFingerprint: string): KeyIntakePorts {
  const beacon = createBeaconPorts(ownerFingerprint); // ONE index view for the pair id and the store rows of this intake
  return {
    pairIdFor: beacon.pairIdFor,
    decodeKey: async (publicKey) => {
      const c = await checkBeaconPublicKey(publicKey);
      return c.ok ? ([c.point[0], c.point[1]] as const) : null;
    },
    ownSecret: async () => {
      const r = await readBeaconKeyRecord(ownerFingerprint);
      if (r.state === 'none') return undefined;                            // no beacon key was ever held: nothing could have been deposited from here
      if (r.state === 'unreadable') throw new Error('the beacon key is held but cannot be read');   // never "none": a key we cannot read proves nothing about the rows
      return secretOf(r.record);
    },
    seeds: {
      read: () => readBeaconSeeds(ownerFingerprint),
      update: (mutate) => updateBeaconSeeds(ownerFingerprint, mutate),
      reset: () => destroyBeaconSeedsAndStartOver(ownerFingerprint),
    },
    store: beacon.store,
    confirmed: createGatedBeaconConfirmedPort(ownerFingerprint, (where, err) => console.error('beacon pair gate:', where, err)),   // record AND held generation AND the pair gate, all for THIS owner
    writeKeyIf: async (contactId, expected, next) => {
      const r = await updateContactIf(contactId, (cur) => keyReplacePatch(cur, expected, next));
      return r.applied;
    },
    now: () => Date.now(),
    onUnexpected: (where, err) => console.error('beacon key replacement:', where, err),
  };
}

/** What a screen calls on a 'replace' verdict. Never throws: every failure is a refusal that leaves the saved key unchanged. */
export async function replaceContactBeaconKey(ownerFingerprint: string, target: ReplaceTarget): Promise<KeyReplaceOutcome> {
  try {
    return await replaceContactBeaconKeyWith(realKeyIntakePorts(ownerFingerprint), target);   // building the ports can throw too (a locked session)
  } catch {
    return { kind: 'refused' };
  }
}

/** What a screen calls on a 'backfill-signer' verdict: add the signer to a held key. A compare-and-set on the fresh row: it applies only while the row STILL holds that key at that
 *  generation and STILL has no signer; it writes the signer alone. Never throws: any failure answers false and changes nothing. */
export async function backfillContactBeaconSigner(contactId: string, target: SignerBackfillTarget): Promise<boolean> {
  try {
    const r = await updateContactIf(contactId, (cur) => signerBackfillPatch(cur, target));
    return r.applied;
  } catch {
    return false;
  }
}

/** What a screen calls on a 'backfill' verdict: put a key on an existing row that holds none. A compare-and-set on the fresh row: it applies only while the row STILL holds no key, generation or
 *  signer and STILL has the keys its id was derived from; it writes key, generation and signer together. Never throws: any failure answers false and changes nothing. */
export async function backfillContactBeaconKey(contactId: string, target: KeyBackfillTarget): Promise<boolean> {
  try {
    const r = await updateContactIf(contactId, (cur) => keyBackfillPatch(cur, target));
    return r.applied;
  } catch {
    return false;
  }
}
