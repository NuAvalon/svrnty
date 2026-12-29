// src/components/contacts/bulk-act.ts
// Block, Trust, Revoke trust and Delete for several contacts at once. One result for the whole selection, made after the last person, so that nobody
// who was not blocked is passed over in silence because the next person went well.
// Run: npx tsx --test src/components/contacts/bulk-act.test.ts
import { CONTACT_FAILURE_MESSAGES } from '../contact-management-copy';
import { contactLabel } from '@/lib/contacts/contact-label';
import { blockedPersonIndex } from '@/lib/trust/admit-person';
import { isContactBlocked } from '@/components/trust-actions/trust-actions';

export type BulkAct = 'block' | 'trust' | 'revoke' | 'delete';

/** How the act ended for one person. `words`: what the screen says about it (a failure's sentence, or a note on an act that did go through). */
export interface ActOutcome { ok: boolean; words?: string }

export interface BulkPerson { id: string; name: string }

/**
 * Whom a Delete reaches: only selected people of the list that is open (the Blocked list, or the one without blocked people). Somebody who was just
 * blocked with a step left open stays selected but has left the open list. Deleting them unseen would also take the row the block is finished by.
 */
export function deleteReach<R extends { id: string; blocked?: boolean; metadata?: { blocked?: boolean } }>(contacts: readonly R[], selected: ReadonlySet<string>, blockedListOpen: boolean): R[] {
  return contacts.filter((c) => selected.has(c.id) && isContactBlocked(c) === blockedListOpen);
}

export interface BulkResult {
  act: BulkAct;
  /** The act does not stand for them. They stay selected. */
  notDone: BulkPerson[];
  /** The act stands, but it reported a failure: a step after it did not finish. */
  unfinished: BulkPerson[];
  done: number;
  /** The book could not be read whole after the run, so nobody is called blocked, and nobody "not blocked". Everybody who may still be there stays selected. */
  unsure: BulkPerson[];
  /** Every sentence said on the way, each one once. */
  words: string[];
}

/** Does the act stand for this person now? Null: the book could not be read whole, so nobody can say. */
export type StandsNow = (id: string) => boolean;

/**
 * Whether the act stands, asked of the book as it is after the run. A block can be in place although the act reported a failure (a later step did
 * not finish), and only the book knows which. Any row that does not open makes the answer null: a person missing from the list is then not "deleted".
 */
export function standsInBook<R extends { id: string }>(act: BulkAct, book: { contacts: readonly R[]; unreadable: number }, holds: (row: R) => boolean): StandsNow | null {
  if (book.unreadable > 0) return null;
  const rows = new Map(book.contacts.map((row) => [row.id, row]));
  const blocked = blockedPersonIndex(book.contacts);
  return (id) => {
    const row = rows.get(id);
    if (act === 'delete') return !row;
    if (!row) return false;
    return act === 'block' ? blocked(row) : holds(row) === (act === 'trust');
  };
}

/** One person after the other. A person who fails, or whose step throws, never stops the next one. */
export async function runBulkAct<P extends BulkPerson>(act: BulkAct, people: readonly P[], one: (person: P) => Promise<ActOutcome>, look: () => Promise<StandsNow | null>): Promise<BulkResult> {
  const outcomes: ActOutcome[] = [];
  for (const person of people) {
    try { outcomes.push(await one(person)); } catch { outcomes.push({ ok: false }); }
  }
  let stands: StandsNow | null = null;
  try { stands = await look(); } catch { /* nobody can say */ }
  const result: BulkResult = { act, notDone: [], unfinished: [], done: 0, unsure: [], words: [] };
  people.forEach(({ id, name }, i) => {
    const { ok, words } = outcomes[i];
    if (words && !result.words.includes(words)) result.words.push(words);
    if (!stands) { if (act !== 'delete' || !ok) result.unsure.push({ id, name }); } // a contact that was deleted has no row to select
    else if (!stands(id)) result.notDone.push({ id, name });
    else if (!ok) result.unfinished.push({ id, name });
    else result.done += 1;
  });
  return result;
}

function names(people: readonly BulkPerson[]): string {
  const said = people.map((p) => contactLabel(p.name));
  if (said.length > 3) return `${said[0]}, ${said[1]} and ${(said.length - 2).toLocaleString('en-US')} others`;
  return said.length < 2 ? said.join('') : `${said.slice(0, -1).join(', ')} and ${said[said.length - 1]}`;
}

const NOT_DONE: Record<BulkAct, (who: string, one: boolean) => string> = {
  block: (who, one) => `${who} ${one ? "wasn't" : "weren't"} blocked.`,
  trust: (who, one) => `${who} ${one ? "wasn't" : "weren't"} trusted.`,
  revoke: (who, one) => `${who} still ${one ? 'has' : 'have'} your trust.`,
  delete: (who, one) => `${who} ${one ? "wasn't" : "weren't"} deleted.`,
};
const NOBODY: Record<BulkAct, string> = {
  block: 'Nobody was blocked.',
  trust: 'Nobody was trusted.',
  revoke: 'They all still have your trust.',
  delete: 'Nobody was deleted.',
};
const UNSURE: Record<BulkAct, string> = {
  block: "The app couldn't check who is blocked now. Everyone stays selected.",
  trust: "The app couldn't check who is trusted now. Everyone stays selected.",
  revoke: "The app couldn't check who still has your trust. Everyone stays selected.",
  delete: "The app couldn't check who is deleted. Everyone still in your list stays selected.",
};
/** The single Block says "this person might not be blocked yet". Here the lines above have just named who isn't, so the reason only says what to do. */
const BLOCK_AGAIN = "Blocking didn't finish. Try again.";
const STATE: Record<BulkAct, (one: boolean) => string> = {
  block: (one) => (one ? 'is blocked' : 'are blocked'),
  trust: (one) => (one ? 'is trusted' : 'are trusted'),
  revoke: (one) => (one ? 'no longer has your trust' : 'no longer have your trust'),
  delete: (one) => (one ? 'is deleted' : 'are deleted'),
};

/**
 * What the screen says once the whole selection is through, one line each: who was not done comes first, then who was with a step left open (opposite news for
 * somebody who needs the block, so never in one line), then the number that worked, then the reasons. Empty: all of them went well and nothing needs saying.
 */
export function bulkResultLines(result: BulkResult): string[] {
  const { act, notDone, unfinished, done, unsure, words } = result;
  const reasons = words.length > 0 ? [words.map((w) => (w === CONTACT_FAILURE_MESSAGES.block ? BLOCK_AGAIN : w)).join(' ')] : [];
  if (unsure.length > 0) return [UNSURE[act], ...reasons];
  if (notDone.length === 0 && unfinished.length === 0) return reasons;
  const lines: string[] = [];
  if (notDone.length > 0) lines.push(`${notDone.length > 1 && unfinished.length === 0 && done === 0 ? NOBODY[act] : NOT_DONE[act](names(notDone), notDone.length === 1)} They stay selected.`);
  if (unfinished.length > 0) lines.push(`${names(unfinished)} ${STATE[act](unfinished.length === 1)}, but one step didn't finish.${act === 'delete' ? '' : ' They stay selected.'}`);
  if (done > 0) lines.push(done === 1 ? `The other one ${STATE[act](true)}.` : `The other ${done.toLocaleString('en-US')} ${STATE[act](false)}.`);
  return [...lines, ...reasons];
}

/** Who stays selected: everybody the act does not fully stand for. A deleted contact has no row to select. */
export function staySelected({ act, notDone, unfinished, unsure }: BulkResult): string[] {
  return [...notDone, ...(act === 'delete' ? [] : unfinished), ...unsure].map((p) => p.id);
}
