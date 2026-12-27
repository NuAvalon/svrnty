// The name and the email of a contact are text. A card comes from outside: its signature says who wrote it, not that its fields have the right form.
import { UNNAMED } from './contact-label';

export const MAX_NAME = 120;
export const MAX_EMAIL = 254;

/** Text from outside on one line: control characters and runs of spaces become one space, cut at `max`. Anything that isn't text is empty. */
export function cleanText(v: unknown, max: number): string {
  return (typeof v === 'string' ? v : '').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
}

/** The first of these that is a name one can see, or the word the list uses for no name. Characters that draw nothing are no name. */
export function nameFromOutside(...given: unknown[]): string {
  for (const v of given) {
    const name = cleanText(v, MAX_NAME);
    if (/[^\s\p{Default_Ignorable_Code_Point}\p{Cf}]/u.test(name)) return name;
  }
  return UNNAMED;
}

export const emailFromOutside = (v: unknown): string => cleanText(v, MAX_EMAIL);

type Rule = (v: unknown) => unknown;
const isText = (v: unknown): v is string => typeof v === 'string';
const isBag = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const text: Rule = (v) => (isText(v) ? v : '');
/** Null means "none" and stays. */
const orNone = (rule: Rule): Rule => (v) => (v === null ? v : rule(v));
const listOf = (ok: (v: unknown) => boolean) => orNone((v) => (!Array.isArray(v) ? [] : v.every(ok) ? v : v.filter(ok)));
const mapOf = (ok: (v: unknown) => boolean) => orNone((v) => {
  if (!isBag(v)) return {};
  const all = Object.entries(v), good = all.filter(([, x]) => ok(x));
  return good.length === all.length ? v : Object.fromEntries(good);
});
/** The same object when every field keeps its rule, else a copy with the wrong ones put right. */
function byRules<T extends object>(row: T, rules: Record<string, Rule>): T {
  let out = row as Record<string, unknown>;
  for (const [field, rule] of Object.entries(rules)) {
    const held = out[field];
    if (held === undefined) continue;
    const next = rule(held);
    if (next !== held) out = { ...out, [field]: next };
  }
  return out as T;
}
const fieldsOf = (rules: Record<string, Rule>) => orNone((v) => (isBag(v) ? byRules(v, rules) : {}));
const texts = listOf(isText);
const note = orNone(text);
const pair = (v: unknown) => isBag(v) && isText(v.label) && isText(v.value);
const method = (v: unknown) => isBag(v) && isText(v.kind) && isText(v.value) && (v.label === undefined || isText(v.label));
const DETAILS = fieldsOf({
  phones: texts, emails: texts, urls: texts, handles: mapOf(isText), org: note, title: note, nickname: note, bday: note, adr: note,
  extras: listOf(pair), lens_methods: mapOf(method),
});
const CONTACT: Record<string, Rule> = { name: text, email: text, notes: note, tags: texts, metadata: fieldsOf({ tags: texts, notes: note }), contact_info: DETAILS };

/** The contact row, where what a screen draws as text is text. The rest of a list or map stays, and text stays as it is, whatever its length: it may be the owner's own. */
export const withTextFields = <T extends object>(row: T): T => byRules(row, CONTACT);
