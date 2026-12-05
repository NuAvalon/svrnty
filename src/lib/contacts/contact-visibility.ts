// The per-person visibility switch and the one-bit "do they show me" read. The ONLY thing the screens and the introduce / send / export code see.
//
// THE SWITCH ("Show {name} as someone I know"; default ON) IS the existing contact flag
// metadata.share_settings.per_contact_private read INVERTED: visible = NOT per_contact_private. One stored value, one meaning, no second flag that
// could disagree. Its default (absent) is "shown", which is the default it already had.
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

/** The ONE default for a contact that holds no setting: shown ("default on"). */
export const DEFAULT_VISIBLE = true;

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
export type ShowsMe = 'shown' | 'hidden' | 'unknown' | 'unreadable';

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
/** A stored value is read ONLY from the object's own keys: a prototype (an Object.assign copy of a polluted file, an inherited name) never supplies one. */
const own = (o: Record<string, unknown>, key: string): unknown => (Object.prototype.hasOwnProperty.call(o, key) ? o[key] : undefined);
const isU32 = (x: unknown): x is number => typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= U32_MAX;

/** STRICT reader of the switch from a record's metadata. absent => the default; a boolean => as stored; ANYTHING else (a string, 0, null, an object,
 *  a malformed container) => unreadable, which every caller treats as hidden. Stricter than the legacy readers on purpose (they only exclude on a truthy value). */
export function readVisibility(metadata: unknown): Visibility {
  if (metadata === undefined || metadata === null) return DEFAULT_VISIBLE ? 'visible' : 'hidden';
  if (!isObject(metadata)) return 'unreadable';
  const ss = own(metadata, 'share_settings');
  if (ss === undefined) return DEFAULT_VISIBLE ? 'visible' : 'hidden';
  if (!isObject(ss)) return 'unreadable';
  const v = own(ss, 'per_contact_private');
  if (v === undefined) return DEFAULT_VISIBLE ? 'visible' : 'hidden';
  if (typeof v !== 'boolean') return 'unreadable';
  return v ? 'hidden' : 'visible';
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

/** PURE: the metadata with the switch set, every other key kept. This is what the admit builds into a NEW contact record, and what setVisible writes. */
export function applyVisibility(metadata: unknown, visible: boolean): Record<string, unknown> {
  const md = isObject(metadata) ? metadata : {};
  const ss0 = own(md, 'share_settings');
  const ss = isObject(ss0) ? ss0 : {};
  return { ...md, share_settings: { ...ss, per_contact_private: !visible } };
}

export interface ContactVisibility {
  /** MY switch for that contact. Default shown; hidden, missing, unreadable or any error => false. */
  getVisible(contactId: string): Promise<boolean>;
  /** Set MY switch. Rejects for a malformed id, a missing contact, a locked book, or a row that now belongs to another person. No write when it already holds the value. */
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
        if (readVisibility(existing.metadata) === (visible ? 'visible' : 'hidden')) return null;
        return { metadata: applyVisibility(existing.metadata, visible) };
      });
    },
  };
}
