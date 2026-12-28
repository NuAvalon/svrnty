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
  admitStanding,
  fireTrustEvidenceChange,
  type BlockStanding,
  type ContactWriteExtra,
  type GateArrival,
  type PendingVisibilityRecordRead,
  type SessionSnapshot,
  makeAdmitDocumentSource,
  recordFirstIdentity,
  type AdmitIdentityOutcome,
  type FirstDocument,
} from '@/lib/identity/client-store';
import { casRetry, sameStoredRow, type StoredRow } from '@/lib/identity/contact-cas';
import { fingerprintMatchesKey } from '@/lib/identity/fingerprint';
import { buildAdmitRecord } from '@/lib/trust/grow-gate';
import { emitContactChange } from './contact-events';
import { applyVisibility, holdsAnswer, readHeldKind, readKnowChoice, readVisibility, type HeldKind } from './contact-visibility';
import { knowChoiceFor, type VisibilityDefaultLabel } from './visibility-default';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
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
async function choiceRows(owner: string, fp: string, visible: boolean, expected: ExpectedVisibility, snap?: SessionSnapshot): Promise<ContactWriteExtra> {
  const now = Date.now();
  const rec = await readPendingVisibilityRecord(owner);
  assertStillExpected(visible, choiceIn(rec, fp, now), expected);
  const map = prunePendingVisibility(rec.state === 'ok' ? rec.map : {}, now);
  map[fp] = { v: visible ? 'on' : 'off', at: now };
  const lostAt = rec.state === 'unreadable' ? now : rec.state === 'ok' && pendingChoicesLost(rec.lostAt, now) ? rec.lostAt : null;
  const aside = rec.state === 'unreadable' ? [{ store: 'settings', value: { ...rec.row, key: pendingVisibilityDamagedKey(owner) } }] : [];
  return { expects: [{ store: 'settings', key: pendingVisibilitySettingKey(owner), expected: rec.row }], ops: [...aside, await pendingVisibilityPutOp(owner, map, lostAt, snap)] };
}

/**
 * Somebody who already is a contact. It goes through the ONE function that also keeps the server's list in line, with one difference: `extra` is committed in the same
 * transaction as the contact. These screens only ever make a contact MORE private: "show" over a private one is refused with nothing written. Reopening is done on the
 * contact's own card, the one place for it.
 */
async function setExisting(owner: string, existing: ContactRecord, visible: boolean, extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>, kind?: HeldKind, see?: (now: ContactRecord) => void): Promise<void> {
  const decide = (now: ContactRecord): Partial<ContactRecord> | null => {
    see?.(now);
    if (kind !== undefined && !sameKind(now, kind)) throw new VisibilityChoiceChanged();
    if (holdsAnswer(now.metadata, visible)) return null; // "private" over pending or unasked is NOT this: it reads hidden, but the owner's No still has to be written
    if (visible) {
      if (readVisibility(now.metadata) === 'visible') return null;
      throw new VisibilityChoiceChanged();
    }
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
  if (existing) return setExisting(owner, existing, visible, (snap) => forgetChoice(owner, fp, snap));
  await casRetry('pending-visibility', () => commitExtra((snap) => choiceRows(owner, fp, visible, expected, snap)));
  if (visible) return;
  // Another tab may have admitted this person since the look above, and nothing reads a saved choice for somebody who is a contact: "private" goes onto the contact itself. An
  // admit that commits after this save meets the choice in its own comparison. The record is read last because a locked book answers "not a contact": locked rejects here.
  const late = await getContactByFingerprint(owner, fp);
  await readPendingVisibilityRecord(owner);
  if (late) await setExisting(owner, late, false, (snap) => forgetChoice(owner, fp, snap));
}

/** The record without this person (and without expired entries); no write when nothing would change. One that won't open is left as it is. */
async function forgetChoice(owner: string, fp: string, snap?: SessionSnapshot): Promise<ContactWriteExtra> {
  const rec = await readPendingVisibilityRecord(owner);
  const expects = [{ store: 'settings', key: pendingVisibilitySettingKey(owner), expected: rec.row }];
  if (rec.state !== 'ok') return { expects, ops: [] };
  const kept = prunePendingVisibility(rec.map, Date.now());
  const changed = fp in kept || Object.keys(kept).length !== Object.keys(rec.map).length;
  delete kept[fp];
  return { expects, ops: changed ? [await pendingVisibilityPutOp(owner, kept, rec.lostAt, snap)] : [] };
}

/** The saved-choices record as stored now, for the joiner's sheet to carry as AdmitAnswer.discardSaved. Never writes; rejects when locked. */
export async function savedChoicesRow(owner: string): Promise<StoredRow> {
  return (await readPendingVisibilityRecord(owner)).row;
}

/** Where the switch starts for somebody who isn't a contact yet. Never writes. */
export async function pendingVisibilityFor(arrival: unknown): Promise<PendingVisibility> {
  const { owner, fp } = await whoAndWhose(arrival);
  const stored = choiceIn(await readPendingVisibilityRecord(owner), fp, Date.now());
  if (stored === 'damaged') throw new PendingVisibilityUnreadable();
  return stored;
}

/**
 * Whether the owner answered for this person on the screen. `answered: true` = a tap, a choice saved earlier, damaged or lost choices that were on the screen: the value passed is theirs
 * and is written as it is. `answered: false` = nothing stored and never tapped: NO answer is written from the screen, and the add takes the owner's default in the same commit.
 * Then `defaultState` is the state of the default the screen was filled from: the commit compares what it is about to write with it, in every attempt.
 */
export interface AdmitAnswer {
  answered: boolean;
  defaultState?: VisibilityDefaultLabel;
  /** The screen was filled from somebody who already is a contact and is not shown: which kind. Compared again at the write: gone, shown or the other kind = choice-changed, nothing written. */
  kind?: HeldKind;
  /** The screen said a "private" was saved for this contact (who has no answer on it). Compared again inside the commit that removes the saved row: a different saved choice = choice-changed. */
  savedNo?: true;
  /**
   * The joiner's sheet only. A saved switch entry for this person is a leftover from an older build (nothing writes them now): the commit deletes it as always, but never
   * compares it with the screen and never applies it. The screen passes `expected` from the contact or the default (joinerVisibilityStart), never from the entry.
   * `savedRow` = the saved-choices record exactly as the sheet read it at the tap (savedChoicesRow): if it is not the same write by the commit (another tab, perhaps an older
   * build, wrote meanwhile), nothing is written and the screen reads again. So an entry is only ever dropped as it was when the owner tapped.
   * The bound: a leftover "off" was an owner's "keep private" from that older build, and dropping it can make the person MORE visible than once chosen when the default
   * is "on". That is acceptable only because no real address book predates this screen and the sheet shows the default before Accept. If books from before it ever
   * exist, this must apply the stricter of the entry and the default instead.
   */
  discardSaved?: { savedRow: StoredRow };
}

/** Still the same contact the screen was about: hidden, and of the same kind. */
const sameKind = (now: ContactRecord, kind: HeldKind): boolean => {
  const held = now.metadata;
  const hiddenNow = readVisibility(held) === 'hidden';
  return hiddenNow && readHeldKind(held) === kind;
};

/** What an Admit nobody answered may leave behind, compared in EVERY attempt: nothing saved for this person since the screen, and the value the add will write is the one the default the screen showed gives. */
function assertUnansweredStillSame(stored: ExpectedVisibility, expected: ExpectedVisibility, rec: ContactRecord, shownDefault: VisibilityDefaultLabel): void {
  if (stored !== expected) throw new VisibilityChoiceChanged();
  if (readKnowChoice(rec.metadata) !== knowChoiceFor(shownDefault)) throw new VisibilityChoiceChanged();
}

/**
 * Somebody who already is a contact meets an Admit nobody answered (another tab's add won): nothing is written on the contact. If they are not what the screen showed, nobody tapped
 * the change, so it is refused (choice-changed) and the screen is drawn again. The arrival and the saved choice still go in the same commit.
 */
async function keepAsTheyAre(owner: string, existing: ContactRecord, visible: boolean, extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>, kind?: HeldKind, see?: (now: ContactRecord) => void): Promise<void> {
  const decide = (now: ContactRecord): Partial<ContactRecord> | null => {
    see?.(now);
    if (kind !== undefined && !sameKind(now, kind)) throw new VisibilityChoiceChanged();
    if (readVisibility(now.metadata) !== (visible ? 'visible' : 'hidden')) throw new VisibilityChoiceChanged();
    return null;
  };
  const r = await updateContactIfWithin(existing.id, decide, extra);
  if (!r.applied) await casRetry('pending-visibility', () => commitExtra(extra)); // no change needed: the other rows still go
}

/** Rows that a caller adds to the Admit's commit (the joiner's set). It is handed the answer about a Block that the whole Admit is judged by. */
type AdmitMore = (snap: SessionSnapshot, standing: BlockStanding) => Promise<ContactWriteExtra>;
/** The rows of one Admit attempt. The block list is asked FIRST, for every person and with or without a set: refused = nothing is read further or written, and what the answer rests on is in the commit. Then `extra`, then `more`: one set of rows, judged and committed together. */
type AdmitStandingAnswer = Awaited<ReturnType<typeof admitStanding>>;
async function admitRows(owner: string, person: string, extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>, more: AdmitMore | undefined, lifted: (yes: boolean) => void, snap: SessionSnapshot, given?: AdmitStandingAnswer): Promise<ContactWriteExtra> {
  const standing = given ?? await admitStanding(owner, person);
  lifted(standing.lift.length > 0);
  const a = await extra(snap);
  const b = more ? await more(snap, standing) : { expects: [], ops: [] };
  return { expects: [...standing.pins, ...a.expects, ...b.expects], ops: [...a.ops, ...b.ops, ...standing.lift] };
}

/** The first-identity material available to one Admit. It rides as its own parameter/path: never in `more`, never on `GateArrival`. */
export interface AdmitDocumentInput {
  /** A document parsed from the joiner's card. A cryptographically good card document counts before one waiting at the Gate. */
  card?: FirstDocument | null;
  /** The card's authority pin, already canonicalized by its intake when it is valid. */
  cardAuthorityPin?: string | null;
  /** A pure recheck of the contact row as it is now, for somebody who is already here (for example a beacon recheck). Returning false means no document is recorded. */
  allowExistingRecord?: (row: ContactRecord) => Promise<boolean>;
}

/**
 * The Admit sheet: ONE call instead of Admit followed by the switch. Except for the existing-contact road's first-identity record — made before the
 * Admit's own checks — a failed or refused write leaves everything as it was.
 * `more` (the joiner's set): rows committed in the SAME transaction as whatever this call commits, on every road (a new contact, a contact who is
 * already here, or no change to the contact at all). It runs once per attempt; if no attempt commits, none of its rows is written.
 */
export async function admitWithVisibility(arrival: GateArrival, visible: boolean, fields: AdmitVisibilityFields, expected: ExpectedVisibility, answer: AdmitAnswer, more?: AdmitMore, document?: AdmitDocumentInput): Promise<AdmitIdentityOutcome | undefined> {
  let lifted = false as boolean;
  const identity = await admitCommit(arrival, visible, fields, expected, answer, (yes) => { lifted = yes; }, more, document);
  if (lifted) fireTrustEvidenceChange((await whoAndWhose(arrival)).owner); // the latch went in that commit: whoever draws trust hears of it, as after any other latch change
  return identity;
}

async function admitCommit(arrival: GateArrival, visible: boolean, fields: AdmitVisibilityFields, expected: ExpectedVisibility, answer: AdmitAnswer, lifted: (yes: boolean) => void, more?: AdmitMore, document?: AdmitDocumentInput): Promise<AdmitIdentityOutcome | undefined> {
  const shownDefault = answer.defaultState;
  // Discarding the saved entry and carrying a saved No from it contradict each other: refused before anything is read.
  if (answer.discardSaved && answer.savedNo) throw new Error('pending-visibility: discardSaved cannot carry a saved No');
  // Only with discardSaved: the saved-choices record each attempt reads must be the very write the sheet read at the tap.
  const sameAsTapped = (pending: { row: StoredRow }): void => {
    if (answer.discardSaved && !sameStoredRow(pending.row, answer.discardSaved.savedRow)) throw new VisibilityChoiceChanged();
  };
  // Nobody answered: for a new person the screen must say which default it showed (and that nothing was stored). For somebody who already is a contact (expected is not 'none') nothing is
  // written on them, so there is no default to say.
  if (!answer.answered && expected === 'none' && shownDefault === undefined) throw new Error('pending-visibility: an admit nobody answered must say which default the screen showed (defaultState) and that nothing was stored');
  const { owner, fp } = await whoAndWhose(arrival);

  // The document is read and decided per attempt. The Gate row bytes read by that same attempt are remembered by the attempt's snapshot and handed to cleanup, which pins/deletes exactly those bytes.
  const baseSource = document ? makeAdmitDocumentSource(owner, document.card ?? null) : undefined;
  // SessionSnapshot is one object for the whole unlock, so it cannot key an attempt. `currentRead` is replaced by EVERY read below;
  // the add road reads inside its own attempt before `extra`, and the existing road reads at the start of every cleanup attempt.
  let currentRead: { document?: FirstDocument; gateRow: { key: string; row: StoredRow | null } } | undefined;
  const source = baseSource ? {
    async read(person: string, snap: SessionSnapshot) {
      identityOutcome = undefined; // a new attempt must never inherit the outcome of one whose pin lost
      const read = await baseSource.read(person, snap);
      currentRead = read;
      return read;
    },
    decided(outcome: AdmitIdentityOutcome) {
      identityOutcome = outcome;
    },
  } : undefined;
  let identityOutcome: AdmitIdentityOutcome | undefined;
  const readDocument = async (snap: SessionSnapshot) => {
    if (!source) return undefined;
    return await source.read(fp, snap); // exactly once per cleanup attempt: never a row read for an attempt whose pin already lost
  };
  const doneOutcome = () => (source ? identityOutcome ?? { kind: 'none' as const } : undefined);

  // The same block-list answer is never asked twice: somebody new is added by the answer this Admit itself already made, and that answer is handed to admitRows below.
  let sharedStanding: AdmitStandingAnswer | undefined;
  const askBlockList = source ? async (person: string) => {
    sharedStanding = await admitStanding(owner, person);
    return sharedStanding;
  } : undefined;
  const plus = (extra: (snap: SessionSnapshot) => Promise<ContactWriteExtra>, m?: AdmitMore, standing?: () => AdmitStandingAnswer | undefined) =>
    (snap: SessionSnapshot) => admitRows(owner, fp, extra, m, lifted, snap, standing?.());

  await readPendingVisibilityRecord(owner); // rejects when locked, before the book is asked
  let existing = await getContactByFingerprint(owner, fp);
  let currentRow: ContactRecord | undefined = existing ?? undefined;
  const seeRow = (now: ContactRecord): void => { currentRow = now; };

  const recordExistingDocument = async (read: { document?: FirstDocument; fromCard?: boolean }): Promise<void> => {
    if (!read.document) return;
    // Pin conflict: compare the card/arrival pin with what is written on the contact row as it is NOW, never with only what was read before the sheet stayed open.
    const pin = read.fromCard ? canonicalAuthorityPin(document?.cardAuthorityPin) : canonicalAuthorityPin(arrival.nextAuthorityCommitment);
    if (pin && currentRow?.next_authority_commitment && currentRow.next_authority_commitment !== pin) return;
    if (document?.allowExistingRecord && !(await document.allowExistingRecord(currentRow as ContactRecord))) return;
    const result = await recordFirstIdentity(owner, read.document.first, read.document.firstKeys);
    if (result === 'recorded' || result === 'same') identityOutcome = { kind: 'recorded' };
    else if (typeof result === 'object' && (result.refused === 'held-did' || result.refused === 'held-number' || result.refused === 'own-did')) {
      identityOutcome = { kind: 'collision', collision: result.refused, ...((result as { heldId?: string }).heldId !== undefined ? { heldId: (result as { heldId?: string }).heldId } : {}) };
    } else identityOutcome = { kind: 'none' };
  };

  // Cleanup on the existing road. The recordFirstIdentity write runs BEFORE the Gate-clear commit is attempted; its answer is the one belonging to this attempt.
  const existingCleanup = (judge?: (pending: PendingVisibilityRecordRead) => void) => async (snap: SessionSnapshot) => {
    let gateRow: { key: string; row: StoredRow | null } | undefined;
    if (source) {
      const read = await readDocument(snap);
      gateRow = read?.gateRow;
      if (read) await recordExistingDocument(read);
    }
    return admitCleanupRows(owner, fp, Date.now(), judge, snap, gateRow);
  };

  if (!existing) {
    // The decision was about a contact (a kind, or an unanswered admit with something stored): they are gone, so it is drawn again and nobody is added. Whatever was saved for them since stays.
    if (answer.kind !== undefined || (!answer.answered && expected !== 'none')) throw new VisibilityChoiceChanged();
    const base = buildAdmitRecord(arrival, fields);
    // One read of the saved choices is compared AND pinned: a "private" saved by another tab after it makes the commit fail, and the next attempt compares again.
    // An answered admit carries the owner's answer; one nobody answered carries none, and the add stamps the default it reads inside the same commit.
    const metadata = answer.answered ? applyVisibility(base.metadata, visible) : base.metadata;
    const res = await addContactWithin(owner, { ...base, metadata }, (rec, attemptSnap) =>
      plus((snap) => admitCleanupRows(owner, rec.fingerprint, Date.now(), (pending) => {
        // discardSaved: the entry goes in this commit unread, so the comparison is made against what the screen carried (the record itself must be as read at the tap).
        sameAsTapped(pending);
        const stored = answer.discardSaved ? expected : choiceIn(pending, fp, Date.now());
        if (answer.answered) assertStillExpected(visible, stored, expected);
        else assertUnansweredStillSame(stored, expected, rec, shownDefault as VisibilityDefaultLabel);
      }, snap, currentRead?.gateRow), more, () => sharedStanding)(attemptSnap),
    source || askBlockList ? { ...(source ? { document: source } : {}), ...(askBlockList ? { askBlockList } : {}) } : undefined);
    if (res.created) {
      identityOutcome = res.identity ?? identityOutcome;
      emitContactChange({ ids: [res.record.id], reason: 'ui-edit' });
      return doneOutcome();
    }
    existing = res.record; // somebody else's add of the same person won: the rule for a contact applies to that row
    currentRow = existing;
  }
  if (answer.answered) await setExisting(owner, existing, visible, plus(existingCleanup(sameAsTapped), more), answer.kind, seeRow);
  else {
    // Nobody tapped, and the same commit removes the saved choice for this person. For a contact the screen shows what is stored on the contact, so the saved choice rides along as `savedNo`.
    // A saved "private" is the owner's answer: it goes onto a contact who has none, in the same commit that removes it. A saved "on" never does (nobody is shown without a tap), and a
    // contact who already has an answer keeps it. The commit reads the saved choice again in every attempt and compares it with what the screen carried: any difference is
    // choice-changed with nothing deleted (the screen reads again and says what is true now).
    const carried = answer.savedNo === true;
    // Compared unless the screen was filled from a contact who HAS a private answer (kept whatever an old row says, and a row left behind must not stop the Admit). Somebody who was new on the
    // screen (no kind) is compared too: a No saved and the person added from a file since then is a No that would otherwise be deleted unseen.
    const noAnswer = answer.kind !== 'private';
    const sameSaved = plus(existingCleanup((pending) => { sameAsTapped(pending); if (!answer.discardSaved && noAnswer && (choiceIn(pending, fp, Date.now()) === 'off') !== carried) throw new VisibilityChoiceChanged(); }), more);
    if (carried) await setExisting(owner, existing, false, sameSaved, answer.kind, seeRow);
    else await keepAsTheyAre(owner, existing, visible, sameSaved, answer.kind, seeRow);
  }
  emitContactChange({ ids: [existing.id], reason: 'ui-edit' });
  return doneOutcome();
}
