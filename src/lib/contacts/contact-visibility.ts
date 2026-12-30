// The per-person visibility switch and the one-bit "do they show me" read. The ONLY thing the screens and the introduce / send / export code see.
//
// THE SWITCH ("Show {name} as someone I know") is the owner's ANSWER, stored on the contact as metadata.share_settings.know_choice ('shown' | 'private' | 'pending'), beside the legacy
// flag metadata.share_settings.per_contact_private. The ONE reader (readVisibility) says VISIBLE only for an answered 'shown'. Nobody asked, or 'private', reads HIDDEN: a person
// is never shown by default. per_contact_private === true ALWAYS wins; a stored per_contact_private:false means NOTHING (applyShareSettingsChange writes it as a side effect).
// know_choice is written ONLY by the switch, the ask-once answer and the Gate start rule: nothing from a file or from the other person's update sets it. (The owner's restore may
// TIGHTEN somebody shown here to private when the backup holds them private, through applyVisibility; it never copies the file's value and never loosens.)
//
// "DO THEY SHOW ME" (the "tell me" rule) is the one bit the other person's Know region carried to me, stored by the apply slice as
// metadata.know_shows_me = { shown, roll, seq } ({roll, seq} order the frames: an older frame may never undo a newer one). This module only READS it.
// It never leaves the device and is never an input to crypto: it gates screens.
//
// FAIL CLOSED everywhere a value is wrong, missing, malformed or unreadable: the answer is false and the promise RESOLVES (an error never opens a door,
// and a screen never has to catch). A write that cannot happen REJECTS, so a choice is never silently dropped.
//
// The module takes the owner and the two store calls as parameters (the library's own style): no IndexedDB here, so the whole of it is unit-tested.
// The binding to the real book is one small file (contact-visibility-bound.ts).

import type { KnowChoice } from './visibility-default';

/** Where the owner's answer for this contact is stored (inside share_settings). */
export const KNOW_CHOICE_KEY = 'know_choice';
/** WHO ADDED this person ('owner' | 'file'), kept apart from the answer. Nothing on a screen reads it, no rule uses it, no export carries it. */
export const KNOW_ORIGIN_KEY = 'know_origin';

/** Where the apply slice stores what the other person's last applied frame said about me. */
export const SHOWS_ME_KEY = 'know_shows_me';

/** Durable contact id everywhere in the Know / trust code: the fingerprint, 64 lower-case hex. Nothing else reaches the store. */
const CANONICAL_FP = /^[0-9a-f]{64}$/;

const U32_MAX = 0xffffffff;

export interface ContactLike {
  id: string;
  fingerprint: string;
  metadata?: unknown;
}

export interface ContactVisibilityDeps {
  /** The contact with this fingerprint in this owner's book, or null. Rejects when the book is locked or the record cannot be read. */
  read(ownerFingerprint: string, fingerprint: string): Promise<ContactLike | null>;
  /** Compare-and-swap update of one contact: `decide` runs on the record held NOW (and again on a newer one after a conflict, so it MUST be pure),
   *  and returns the patch to write or null for no write. Rejects when the book is locked. */
  update(id: string, decide: (existing: ContactLike) => { metadata: unknown } | null): Promise<{ applied: boolean }>;
}

export type Visibility = 'visible' | 'hidden' | 'unreadable';
export type KnowChoiceRead = 'shown' | 'private' | 'pending' | 'unasked' | 'unreadable';
export type ShowsMe = 'shown' | 'hidden' | 'unknown' | 'unreadable';

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
/** A stored value is read ONLY from the object's own keys: a prototype (an Object.assign copy of a polluted file, an inherited name) never supplies one. */
const own = (o: Record<string, unknown>, key: string): unknown => (Object.prototype.hasOwnProperty.call(o, key) ? o[key] : undefined);
const isU32 = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= U32_MAX;

/** The owner's stored answer. 'shown' and 'private' are answers; 'pending' is what a contact added while no default was chosen is saved with (private, and not an answer yet); a missing key (or a missing
 *  container) is UNASKED (a contact from before the setting existed); anything else is unreadable. Own keys only. */
export function readKnowChoice(metadata: unknown): KnowChoiceRead {
  if (metadata === undefined || metadata === null) return 'unasked';
  if (!isObject(metadata)) return 'unreadable';
  const ss = own(metadata, 'share_settings');
  if (ss === undefined) return 'unasked';
  if (!isObject(ss)) return 'unreadable';
  const v = own(ss, KNOW_CHOICE_KEY);
  if (v === undefined) return 'unasked';
  return v === 'shown' || v === 'private' || v === 'pending' ? v : 'unreadable';
}

/** The legacy flag as stored, or undefined when there is none. Own keys only; the caller decides what a non-boolean means. */
function storedPrivateFlag(metadata: unknown): unknown {
  if (!isObject(metadata)) return undefined;
  const ss = own(metadata, 'share_settings');
  return isObject(ss) ? own(ss, 'per_contact_private') : undefined;
}

/** True only when the OLD per-contact mark says private (own keys, exactly `true`). The .json book filter needs it apart from the answer: base dropped this mark, and keeps people nobody has asked. */
export function readsLegacyPrivate(metadata: unknown): boolean {
  return storedPrivateFlag(metadata) === true;
}

/** True only when the stored ANSWER and the legacy flag BOTH already say `visible` (shown + flag false, or private + flag true). The ONE "nothing to write" test of every road that sets the switch: a person who READS hidden
 *  because nobody answered (pending, unasked) has not said No yet, so the owner's No must still be written. */
export function holdsAnswer(metadata: unknown, visible: boolean): boolean {
  return readKnowChoice(metadata) === (visible ? 'shown' : 'private') && storedPrivateFlag(metadata) === !visible;
}

export type KnowOrigin = 'owner' | 'file' | 'hand';

/** The stored value as it is, own keys only, or undefined. */
function storedOrigin(metadata: unknown): unknown {
  if (!isObject(metadata)) return undefined;
  const ss = own(metadata, 'share_settings');
  return isObject(ss) ? own(ss, KNOW_ORIGIN_KEY) : undefined;
}

/** The road this person came by. Only the exact strings 'owner' and 'hand' read as themselves; absent, damaged, unknown, inherited or a malformed container read as 'file' (the cautious side). */
export function readKnowOrigin(metadata: unknown): KnowOrigin {
  const o = storedOrigin(metadata);
  return o === 'owner' || o === 'hand' ? o : 'file';
}

/** PURE: the metadata with the road written, every other key kept. Writes the road only; it answers nothing. */
export function withKnowOrigin(metadata: unknown, origin: KnowOrigin): Record<string, unknown> {
  const md = isObject(metadata) ? metadata : {};
  const ss0 = own(md, 'share_settings');
  const ss = isObject(ss0) ? ss0 : {};
  return { ...md, share_settings: { ...ss, [KNOW_ORIGIN_KEY]: origin } };
}

/** PURE: the road for a NEW contact the app adds itself. A record the file road marked 'file' or the hand road marked 'hand' keeps it; anything else a caller carries is replaced by 'owner' (the owner roads write it, a claim does not).
 *  A caller that carries 'hand' on another road keeps it: that can only hold a person back, never show them. */
export function withAddOrigin(metadata: unknown): Record<string, unknown> {
  const o = storedOrigin(metadata);
  return withKnowOrigin(metadata, o === 'file' || o === 'hand' ? o : 'owner');
}

export type HeldKind = 'private' | 'no-choice';

/** For a contact who is NOT shown: did the owner say so ('private': a private answer, or the old per-contact mark true), or did the owner never answer ('no-choice': no answer, or pending)? Call it only for somebody readVisibility calls hidden. */
export function readHeldKind(metadata: unknown): HeldKind {
  const marked = storedPrivateFlag(metadata) === true;
  const answer = readKnowChoice(metadata);
  return marked || answer === 'private' ? 'private' : 'no-choice';
}

/** THE reader of the switch, the ONE place "never asked" is decided. per_contact_private === true => hidden, whatever else is stored. A non-boolean flag => unreadable. Then the answer:
 *  'shown' => visible; unasked or 'private' => hidden; a know_choice that cannot be read => unreadable. A malformed container => unreadable. Every caller treats unreadable as hidden. */
export function readVisibility(metadata: unknown): Visibility {
  const missing = metadata === undefined || metadata === null;
  if (missing) return 'hidden';
  if (!isObject(metadata)) return 'unreadable';
  const ss = own(metadata, 'share_settings');
  if (ss === undefined) return 'hidden';
  if (!isObject(ss)) return 'unreadable';
  const flag = own(ss, 'per_contact_private');
  if (flag === true) return 'hidden';
  if (flag !== undefined && typeof flag !== 'boolean') return 'unreadable';
  const answer = readKnowChoice(metadata);
  return answer === 'shown' ? 'visible' : answer === 'unreadable' ? 'unreadable' : 'hidden';
}

/** The owner hasn't answered for this person: never asked, or asked and left open. The old private mark is an answer. Somebody added by hand or from a card doesn't count,
 *  because their switch may be held shut until the phones are linked, and nobody should be asked for a choice they can't make. Unreadable is not "unanswered". */
export function awaitsKnowAnswer(metadata: unknown): boolean {
  const now = readVisibility(metadata);
  if (now !== 'hidden') return false;
  if (storedPrivateFlag(metadata) === true || readKnowOrigin(metadata) === 'hand') return false;
  const choice = readKnowChoice(metadata);
  return choice === 'pending' || choice === 'unasked';
}

/** STRICT reader of what the other person's applied frames said. absent => unknown; exactly { shown: boolean, roll: u32, seq: u32 } => shown / hidden;
 *  anything else (extra key, wrong type, out of range) => unreadable. */
export function readShowsMe(metadata: unknown): ShowsMe {
  if (metadata === undefined || metadata === null) return 'unknown';
  if (!isObject(metadata)) return 'unreadable';
  const v = own(metadata, SHOWS_ME_KEY);
  if (v === undefined) return 'unknown';
  if (!isObject(v)) return 'unreadable';
  const keys = Object.keys(v);
  // The three names must be among the OWN keys (`in` would also see a prototype); with exactly three own keys, the reads below are own too.
  if (keys.length !== 3 || !keys.includes('shown') || !keys.includes('roll') || !keys.includes('seq')) return 'unreadable';
  if (typeof v.shown !== 'boolean' || !isU32(v.roll) || !isU32(v.seq)) return 'unreadable';
  return v.shown ? 'shown' : 'hidden';
}

/** PURE: the metadata with the ANSWER set (know_choice) and the legacy flag kept in step, every other key kept. This is what the admit builds into a NEW contact record, and what setVisible writes. */
export function applyVisibility(metadata: unknown, visible: boolean): Record<string, unknown> {
  const md = isObject(metadata) ? metadata : {};
  const ss0 = own(md, 'share_settings');
  const ss = isObject(ss0) ? ss0 : {};
  return { ...md, share_settings: { ...ss, per_contact_private: !visible, [KNOW_CHOICE_KEY]: visible ? 'shown' : 'private' } };
}

/** PURE: the metadata with the START value a NEW contact is saved with (visibility-default.ts startKnowChoice). 'shown' and 'private' are written exactly as the owner's own tap writes them (answer + legacy flag in step);
 *  'pending' writes the ONE key, never the legacy flag: it is not an answer, and the old "private" mark must stay something only the owner made. Every other key is kept.
 *  A record that ALREADY carries the legacy flag (true, or anything that is not false) is never started SHOWN: the start rule may only tighten what the record says, and the flag it carries is kept. */
export function withStartChoice(metadata: unknown, choice: KnowChoice): Record<string, unknown> {
  const md = isObject(metadata) ? metadata : {};
  const ss0 = own(md, 'share_settings');
  const ss = isObject(ss0) ? ss0 : {};
  const flag = own(ss, 'per_contact_private');
  const marked = flag !== undefined && flag !== false;
  if (choice === 'shown') return marked ? applyVisibility(md, false) : applyVisibility(md, true);
  if (choice === 'private') return applyVisibility(md, false);
  return { ...md, share_settings: { ...ss, [KNOW_CHOICE_KEY]: 'pending' } };
}

export interface ContactVisibility {
  /** MY switch for that contact. Only an answered 'shown' is true; unasked, hidden, missing, unreadable or any error => false. */
  getVisible(contactId: string): Promise<boolean>;
  /** Set MY switch (writes the answer). Rejects for a malformed id, a missing contact, a locked book, or a row that now belongs to another person. No write when the answer and the flag already hold the value. */
  setVisible(contactId: string, visible: boolean): Promise<void>;
  /** Did that contact's last applied frame say they show me? unknown, hidden, unreadable and every error => false. */
  xShowsMe(contactId: string): Promise<boolean>;
  /** Has a "do they show me" bit EVER been applied for that contact? false only when nothing has arrived (a stored row is absent). A stored value, a value that
   *  cannot be read, a missing contact, a malformed id and every read error => TRUE (they count as "known hidden", so the error path stays shut). */
  xShowsMeKnown(contactId: string): Promise<boolean>;
  /** == getVisible. The name the introduce / send / export code uses for "my switch". */
  shownByMe(contactId: string): Promise<boolean>;
  /** The introduced person's side: == shownByMe(introducer). Never derived from any byte or from the introducer's own setting. */
  canSignIntroduction(introducer: string): Promise<boolean>;
}

export function contactVisibility(ownerFingerprint: string, deps: ContactVisibilityDeps): ContactVisibility {
  const readOne = async (fp: unknown): Promise<ContactLike | null> => {
    if (typeof fp !== 'string' || !CANONICAL_FP.test(fp)) return null;
    try {
      return await deps.read(ownerFingerprint, fp);
    } catch {
      return null; // unreadable: the same answer as "no such contact" for every read
    }
  };

  const getVisible = async (contactId: string): Promise<boolean> => {
    const rec = await readOne(contactId);
    if (rec === null) return false;
    return readVisibility(rec.metadata) === 'visible';
  };

  return {
    getVisible,
    shownByMe: getVisible,
    canSignIntroduction: getVisible,

    async xShowsMe(contactId: string): Promise<boolean> {
      const rec = await readOne(contactId);
      if (rec === null) return false;
      return readShowsMe(rec.metadata) === 'shown';
    },

    async xShowsMeKnown(contactId: string): Promise<boolean> {
      const rec = await readOne(contactId);
      if (rec === null) return true;
      return readShowsMe(rec.metadata) !== 'unknown';
    },

    async setVisible(contactId: string, visible: boolean): Promise<void> {
      if (typeof contactId !== 'string' || !CANONICAL_FP.test(contactId)) throw new Error('contact-visibility: not a contact fingerprint');
      if (typeof visible !== 'boolean') throw new Error('contact-visibility: visible must be a boolean');
      const rec = await deps.read(ownerFingerprint, contactId); // rejects when locked: propagate
      if (rec === null) throw new Error('contact-visibility: no such contact');
      await deps.update(rec.id, (existing) => {
        // The row id is a person's identity ; if it now holds someone else, the choice is NOT applied to them.
        if (existing.fingerprint !== contactId) throw new Error('contact-visibility: the record changed identity');
        // No write only when the ANSWER and the legacy flag both already say it: an unasked person who is told "private" still gets the answer written, or they are asked again.
        if (holdsAnswer(existing.metadata, visible)) return null;
        return { metadata: applyVisibility(existing.metadata, visible) };
      });
    },
  };
}
