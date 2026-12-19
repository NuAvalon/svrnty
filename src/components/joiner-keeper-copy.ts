// src/components/joiner-keeper-copy.ts
// What the screen of someone who is handed a recovery piece by link says, before and after they keep it (copy ledger row 403). The link is not signed: whoever can send a link
// can write any name and any numbers into it, so every sentence here attributes the name and the count TO THE LINK and says the app has not checked who sent it. None of them says
// the piece is safe, who "entrusted" it, or that the server never saw it. Kept apart from the component so tests can pin the bytes and scan the component for the old phrases.
//   - KEEPER_HELD* is the line after the piece is stored; PRE_* is the screen before Accept. The name comes in quoted and isolated (linkName), so a name that is itself a sentence
//     ("Alice. The app has checked who sent it") reads as one name and never as a second sentence. The quotes come from the fill, not the template.
//   - A name that is not text, or is blank once cleaned, gets the NO_NAME wording: no "their", "Someone" or "Unknown" is put in its place.
//   - The count is shown only when it is usable (shardCountUsable, the giver side's own rule) AND the link's two copies of the threshold agree; otherwise no number from the link appears.
//   - Both attributions go when pieces arrive as sealed notes from a known contact; the last sentence goes when collecting pieces back is built.
// Run: npx tsx --test src/components/joiner-keeper-copy.test.ts
import { shardCountUsable } from './shard-give-copy';

export const KEEPER_HELD = "You've kept the recovery piece from this link. The link says it's from {name}, and that any {threshold} of their keepers together hold enough to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.";
export const KEEPER_HELD_NO_COUNT = "You've kept the recovery piece from this link. The link says it's from {name}, but it doesn't record a usable count, so this device can't tell how many keepers it takes to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.";
export const KEEPER_HELD_NO_NAME = "You've kept the recovery piece from this link. The link doesn't name its sender. It says any {threshold} of the owner's keepers together hold enough to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.";
export const KEEPER_HELD_NO_NAME_NO_COUNT = "You've kept the recovery piece from this link. The link doesn't name its sender or record a usable count, so this device can't tell how many keepers it takes to rebuild the owner's recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.";

export const PRE_HEADING = "This link holds a recovery piece";
export const PRE_FROM = "It says it's from {name}. The app hasn't checked who sent it.";
export const PRE_FROM_NO_NAME = "It doesn't name its sender. The app hasn't checked who sent it.";
export const PRE_BODY = "It was decrypted on your device. The server only holds the encrypted copy.";

// Row 412: what leaves nothing to read. A name is blank when nothing is left after removing the default-ignorable code points (U+200D and U+FE0F among them), U+2800 (braille blank,
// not default-ignorable) and whitespace. Joined emoji and a braille name with U+2800 INSIDE it keep their readable part, so they are not blank.
const NAME_BLANK = /[\p{Default_Ignorable_Code_Point}\u2800\s]/gu;
// Bidi embedding/override/isolate controls and the directional marks (the set a warning's name drops).
const BIDI_CONTROLS = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu;
// Rows 409 + 413: every double quote and its look-alikes (U+2034 and U+2057 too; U+05F4, U+00B4, U+0060 and U+02B9 stay as typed) becomes one ASCII apostrophe, so a name can't look as if it closed the quotes it sits in.
const QUOTE_LIKE = /["\u201C\u201D\uFF02\u2033\u2034\u02BA\u201E\u201F\u2036\u2057\u301D\u301E\u301F\u275D\u275E\u02EE]/gu;
// ...and the fold must not make its own look-alike: two or more apostrophe-like characters in a row read as a closing double quote, so a run becomes ONE apostrophe. A single one stays as typed.
// Rows 411 + 413: invisible marks (any default-ignorable code point) between two of them do not break the run; it acts only BETWEEN two apostrophe-likes, so emoji with U+200D and A U+200B B stay.
const APOSTROPHE_RUN = /['\u2018\u2019\u201B\u02BC\u2032\uFF07](?:\p{Default_Ignorable_Code_Point}*['\u2018\u2019\u201B\u02BC\u2032\uFF07])+/gu;
const NAME_MAX = 80;
const FSI = '\u2068';
const PDI = '\u2069';

// Rows 396 + 409 + 411 + 413, in this order: controls out, whitespace folded, quotes folded, runs of apostrophes made one, then the cap (at most 80 code points).
// The cap comes LAST so that what the fold and the run rule remove does not use up the 80.
function cleanedName(raw: string): string {
  const cleaned = raw.replace(/\p{Cc}/gu, ' ').replace(BIDI_CONTROLS, '').replace(/\s+/gu, ' ').trim();
  return Array.from(cleaned.replace(QUOTE_LIKE, "'").replace(APOSTROPHE_RUN, "'")).slice(0, NAME_MAX).join('');
}

/**
 * The name a link gives, cleaned by the rule of rows 396 + 409 + 411 + 412 + 413 (the rule a name in a warning follows; the shared name cleaning takes this over when it lands and must pass the same table),
 * isolated, and put inside ASCII quotes. null when the link gives no usable name: not text, or nothing readable left. Card text is allowed here, unlike in a security warning: these
 * sentences only say what the LINK says.
 */
export function linkName(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const inner = cleanedName(raw);
  if (inner.replace(NAME_BLANK, '') === '') return null;
  return `"${FSI}${inner}${PDI}"`;
}

export interface KeeperFacts {
  /** The quoted name, or null. */
  name: string | null;
  /** The number of keepers the link says it takes, or null when the count is not usable. */
  threshold: number | null;
}

const rec = (v: unknown): Record<string, unknown> => (v !== null && typeof v === 'object' ? (v as Record<string, unknown>) : {});

/** What the link claims, reduced to what may be shown. The link carries the threshold twice (top level and inside the piece): when both are there and they differ, the count is not usable. */
export function keeperFacts(link: unknown): KeeperFacts {
  const l = rec(link);
  const outer = l.threshold;
  const inner = rec(l.shard).threshold;
  const disagree = outer != null && inner != null && outer !== inner;
  const threshold = outer ?? inner;
  const usable = !disagree && shardCountUsable(l.total as number, threshold as number);
  return { name: linkName(rec(l.from).name), threshold: usable ? (threshold as number) : null };
}

// One pass over the template: a name that contains "{threshold}", "$&" or the like is placed as it is and never read again.
const fill = (template: string, name: string | null, threshold: number | null): string =>
  template.replace(/\{(name|threshold)\}/gu, (_m, key: string) => (key === 'name' ? (name as string) : String(threshold)));

/** The line shown after the piece is kept. */
export function keeperHeldLine(link: unknown): string {
  const { name, threshold } = keeperFacts(link);
  if (name === null) return fill(threshold === null ? KEEPER_HELD_NO_NAME_NO_COUNT : KEEPER_HELD_NO_NAME, null, threshold);
  return fill(threshold === null ? KEEPER_HELD_NO_COUNT : KEEPER_HELD, name, threshold);
}

/** The three lines shown before Accept. */
export function preAcceptLines(link: unknown): { heading: string; from: string; body: string } {
  const { name } = keeperFacts(link);
  return { heading: PRE_HEADING, from: name === null ? PRE_FROM_NO_NAME : fill(PRE_FROM, name, null), body: PRE_BODY };
}
