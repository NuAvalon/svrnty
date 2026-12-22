// The three calls behind the visibility switch on the Gate screens. The screens call these and nothing below them. What they promise:
//   - admitWithVisibility: the new contact (with the Admit sheet's fields AND the switch already in its row), the arrival's removal and the saved choice's removal are ONE
//     transaction: all of it lands or none of it does.
//   - A choice is kept under an id that was checked against the card's own keys, never under one the card merely claims. It lives in ONE sealed record per owner, so the
//     record itself doesn't show whose choices it holds.
//   - Absent and unreadable are different answers. No record, no entry or an expired one is 'none'. A locked session, a card whose id doesn't match its keys, or a record that
//     won't open REJECTS.
//   - "Show" is written only over what the owner was looking at when they tapped (`expected`), compared inside the write. "Private" is never refused for that reason.
import {
  addContactWithin,
  admitCleanupRows,
  commitExtra,
  ContactRefused,
  getActiveFingerprint,
  getContactByFingerprint,
  pendingChoicesLost,
  pendingVisibilityDamagedKey,
  pendingVisibilityPutOp,
  pendingVisibilitySettingKey,
  prunePendingVisibility,
  readPendingVisibilityRecord,
  updateContactIfWithin,
  type ContactRecord,
  type ContactWriteExtra,
  type GateArrival,
  type PendingVisibilityRecordRead,
} from '@/lib/identity/client-store';
import { casRetry } from '@/lib/identity/contact-cas';
import { fingerprintMatchesKey } from '@/lib/identity/fingerprint';
import { buildAdmitRecord } from '@/lib/trust/grow-gate';
import { emitContactChange } from './contact-events';
import { applyVisibility, readVisibility } from './contact-visibility';
import { realDeps, setContactVisibility } from './set-contact-visibility';

/**
 * 'off-default': earlier choices were lost and one of them may have been "private" for this person, so the switch starts at private. It is NOT a stored choice: the owner's tap
 * saves a real one, which then lives its own 30 days.
 */
export type PendingVisibility = 'on' | 'off' | 'none' | 'off-default';
/** What was on the screen when the owner tapped. 'damaged' = the saved choices couldn't be opened, and the screen said so. */
export type ExpectedVisibility = PendingVisibility | 'damaged';

/** Exactly these three keys, the values typed in the Admit sheet. */
export interface AdmitVisibilityFields {
  name: string;
  tags: string[];
  notes: string;
}

/**
 * The stored choices won't open (corrupt, or sealed under another key) although the session is open. Typed, because it is the ONE failed read with a way out: the screen offers
 * the switch at private and says why. A card whose id doesn't match its keys is the store's own refusal (ContactRefused, 'binding'); a locked session and a failed database read reject with a plain Error.
 */
export class PendingVisibilityUnreadable extends Error {
  readonly code = 'pending-unreadable' as const;
  constructor() { super('pending-visibility: the stored choices will not open'); this.name = 'PendingVisibilityUnreadable'; }
}
/** "Show" was tapped against something that isn't what is stored any more. Nothing was written. The screen reads again. */
export class VisibilityChoiceChanged extends Error {
  readonly code = 'choice-changed' as const;
  constructor() { super('pending-visibility: the stored choice changed; nothing was written'); this.name = 'VisibilityChoiceChanged'; }
}

const CANONICAL_FP = /^[0-9a-f]{64}$/;
const str = (x: unknown): string => (typeof x === 'string' ? x : '');

/**
 * The id of the person the screen holds, ONLY if it matches that object's own keys. Takes the two shapes the screens pass: a GateArrival (publicKeyArmored, pqKemPublicKey,
 * pqSigPublicKey) and the scanned card (publicKey, pq.{pq_kem_public_key, pq_sig_public_key}). Null for anything else.
 */
export async function verifiedFingerprintOf(x: unknown): Promise<string | null> {
  if (typeof x !== 'object' || x === null) return null;
  const o = x as Record<string, unknown>;
  const fp = str(o.fingerprint);
  if (!CANONICAL_FP.test(fp)) return null;
  const pq = (typeof o.pq === 'object' && o.pq !== null ? o.pq : {}) as Record<string, unknown>;
  const pk = str(o.publicKeyArmored) || str(o.publicKey);
  const kem = str(o.pqKemPublicKey) || str(pq.pq_kem_public_key);
  const sig = str(o.pqSigPublicKey) || str(pq.pq_sig_public_key);
  if (!pk || !kem || !sig) return null;
  return (await fingerprintMatchesKey(fp, pk, { kem_public_key: kem, sig_public_key: sig })) ? fp : null;
}

async function whoAndWhose(person: unknown): Promise<{ owner: string; fp: string }> {
  const owner = await getActiveFingerprint();
  if (!owner) throw new Error('pending-visibility: no active identity');
  const fp = await verifiedFingerprintOf(person);
  // The store's own refusal for the same thing, so a screen shows the sentence it already has for a changed card, and never "try again".
  if (!fp) throw new ContactRefused('binding', "pending-visibility: the card's id does not match its keys");
  return { owner, fp };
}

/** What the record says about one person. After a loss, "no entry" is 'off-default' for as long as a lost choice could have lived. */
function choiceIn(rec: PendingVisibilityRecordRead, fp: string, now: number): ExpectedVisibility {
  if (rec.state === 'absent') return 'none';
  if (rec.state === 'unreadable') return 'damaged';
  return prunePendingVisibility(rec.map, now)[fp]?.v ?? (pendingChoicesLost(rec.lostAt, now) ? 'off-default' : 'none');
}

/** Compared inside every write of "show". "Private" passes whatever is stored. */
function assertStillExpected(visible: boolean, stored: ExpectedVisibility, expected: ExpectedVisibility): void {
  if (visible && stored !== expected) throw new VisibilityChoiceChanged();
}

/** The record with this person's choice in it. One that won't open is moved aside unchanged, never destroyed, and the new one remembers that choices were lost. */
async function choiceRows(owner: string, fp: string, visible: boolean, expected: ExpectedVisibility): Promise<ContactWriteExtra> {
  const now = Date.now();
  const rec = await readPendingVisibilityRecord(owner);
  assertStillExpected(visible, choiceIn(rec, fp, now), expected);
  const map = prunePendingVisibility(rec.state === 'ok' ? rec.map : {}, now);
  map[fp] = { v: visible ? 'on' : 'off', at: now };
  const lostAt = rec.state === 'unreadable' ? now : rec.state === 'ok' && pendingChoicesLost(rec.lostAt, now) ? rec.lostAt : null;
  const aside = rec.state === 'unreadable' ? [{ store: 'settings', value: { ...rec.row, key: pendingVisibilityDamagedKey(owner) } }] : [];
  return { expects: [{ store: 'settings', key: pendingVisibilitySettingKey(owner), expected: rec.row }], ops: [...aside, await pendingVisibilityPutOp(owner, map, lostAt)] };
}

/**
 * Somebody who already is a contact. It goes through the ONE function that also keeps the server's list in line, with one difference: `extra` is committed in the same
 * transaction as the contact. These screens only ever make a contact MORE private: "show" over a private one is refused with nothing written. Reopening is done on the
 * contact's own card, the one place for it.
 */
async function setExisting(owner: string, existing: ContactRecord, visible: boolean, extra: () => Promise<ContactWriteExtra>): Promise<void> {
  const decide = (now: ContactRecord): Partial<ContactRecord> | null => {
    const stored = readVisibility(now.metadata);
    if (stored === (visible ? 'visible' : 'hidden')) return null;
    if (visible) throw new VisibilityChoiceChanged();
    return { metadata: applyVisibility(now.metadata, false) };
  };
  const after = await setContactVisibility(owner, existing.fingerprint, visible, {
    ...realDeps,
    setVisible: async () => {
      const r = await updateContactIfWithin(existing.id, decide, extra);
      if (!r.applied) await casRetry('pending-visibility', () => commitExtra(extra)); // the contact needed no change: the other rows still go
    },
  });
  if (!visible && after === 'visible') throw new Error('pending-visibility: the contact is still shown');
}

/**
 * The joiner's screen: keep the choice, on or off, before anything else is done. Pass the card the screen holds. For somebody who already is a contact it is applied to the
 * contact at once and nothing is kept.
 */
export async function recordPendingVisibility(ceremony: unknown, visible: boolean, expected: ExpectedVisibility): Promise<void> {
  const { owner, fp } = await whoAndWhose(ceremony);
  await readPendingVisibilityRecord(owner); // rejects when locked, BEFORE the next read: a locked book would answer "not a contact"
  const existing = await getContactByFingerprint(owner, fp);
  if (existing) return setExisting(owner, existing, visible, () => forgetChoice(owner, fp));
  await casRetry('pending-visibility', () => commitExtra(() => choiceRows(owner, fp, visible, expected)));
  if (visible) return;
  // Another tab may have admitted this person since the look above, and nothing reads a saved choice for somebody who is a contact: "private" goes onto the contact itself. An
  // admit that commits after this save meets the choice in its own comparison. The record is read last because a locked book answers "not a contact": locked rejects here.
  const late = await getContactByFingerprint(owner, fp);
  await readPendingVisibilityRecord(owner);
  if (late) await setExisting(owner, late, false, () => forgetChoice(owner, fp));
}

/** The record without this person (and without expired entries); no write when nothing would change. One that won't open is left as it is. */
async function forgetChoice(owner: string, fp: string): Promise<ContactWriteExtra> {
  const rec = await readPendingVisibilityRecord(owner);
  const expects = [{ store: 'settings', key: pendingVisibilitySettingKey(owner), expected: rec.row }];
  if (rec.state !== 'ok') return { expects, ops: [] };
  const kept = prunePendingVisibility(rec.map, Date.now());
  const changed = fp in kept || Object.keys(kept).length !== Object.keys(rec.map).length;
  delete kept[fp];
  return { expects, ops: changed ? [await pendingVisibilityPutOp(owner, kept, rec.lostAt)] : [] };
}

/** Where the switch starts for somebody who isn't a contact yet. Never writes. */
export async function pendingVisibilityFor(arrival: unknown): Promise<PendingVisibility> {
  const { owner, fp } = await whoAndWhose(arrival);
  const stored = choiceIn(await readPendingVisibilityRecord(owner), fp, Date.now());
  if (stored === 'damaged') throw new PendingVisibilityUnreadable();
  return stored;
}

/** The Admit sheet: ONE call instead of Admit followed by the switch. A failed or refused write leaves everything as it was. */
export async function admitWithVisibility(arrival: GateArrival, visible: boolean, fields: AdmitVisibilityFields, expected: ExpectedVisibility): Promise<void> {
  const { owner, fp } = await whoAndWhose(arrival);
  await readPendingVisibilityRecord(owner); // rejects when locked, before the book is asked
  let existing = await getContactByFingerprint(owner, fp);
  if (!existing) {
    const base = buildAdmitRecord(arrival, fields);
    // One read of the saved choices is compared AND pinned: a "private" saved by another tab after it makes the commit fail, and the next attempt compares again.
    const res = await addContactWithin(owner, { ...base, metadata: applyVisibility(base.metadata, visible) }, (rec) =>
      admitCleanupRows(owner, rec.fingerprint, Date.now(), (pending) => assertStillExpected(visible, choiceIn(pending, fp, Date.now()), expected)));
    if (res.created) return emitContactChange({ ids: [res.record.id], reason: 'ui-edit' });
    existing = res.record; // somebody else's add of the same person won: the rule for a contact applies to that row
  }
  await setExisting(owner, existing, visible, () => admitCleanupRows(owner, fp));
  emitContactChange({ ids: [existing.id], reason: 'ui-edit' });
}
