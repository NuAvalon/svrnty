// src/components/contacts/bulk-act.test.ts
// Several contacts selected, one act: whoever it did not work for is named, stays selected, and the next person's success wipes nothing.
// Run: npx tsx --test src/components/contacts/bulk-act.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ScriptTarget, transpile } from 'typescript';
import { CONTACT_FAILURE_MESSAGES } from '../contact-management-copy';
import * as bulk from './bulk-act';
import { bulkResultLines, deleteReach, runBulkAct, standsInBook, staySelected, type BulkAct, type BulkResult } from './bulk-act';

const ACTS: BulkAct[] = ['block', 'trust', 'revoke', 'delete'];
const SAID: Record<BulkAct, { one: string; two: string; all: string; rest: string }> = {
  block: { one: "Ana wasn't blocked.", two: "Ana and Ben weren't blocked.", all: 'Nobody was blocked.', rest: 'are blocked' },
  trust: { one: "Ana wasn't trusted.", two: "Ana and Ben weren't trusted.", all: 'Nobody was trusted.', rest: 'are trusted' },
  revoke: { one: 'Ana still has your trust.', two: 'Ana and Ben still have your trust.', all: 'They all still have your trust.', rest: 'no longer have your trust' },
  delete: { one: "Ana wasn't deleted.", two: "Ana and Ben weren't deleted.", all: 'Nobody was deleted.', rest: 'are deleted' },
};
const people = (...names: string[]) => names.map((name) => ({ id: name.toLowerCase(), name }));
const result = (act: BulkAct, notDone: string[], done: number, unfinished: string[] = [], words: string[] = []): BulkResult =>
  ({ act, notDone: people(...notDone), unfinished: people(...unfinished), done, unsure: [], words });
const bulkResultLine = (r: BulkResult) => bulkResultLines(r).join(' ') || null;

test('the line: who was not done comes first, the number that worked second', () => {
  for (const act of ACTS) {
    const s = SAID[act];
    assert.equal(bulkResultLine(result(act, ['Ana'], 5)), `${s.one} They stay selected. The other 5 ${s.rest}.`);
    assert.equal(bulkResultLine(result(act, ['Ana', 'Ben'], 5)), `${s.two} They stay selected. The other 5 ${s.rest}.`);
    assert.equal(bulkResultLine(result(act, ['Ana', 'Ben'], 0)), `${s.all} They stay selected.`);
    assert.equal(bulkResultLine(result(act, ['Ana'], 0)), `${s.one} They stay selected.`, 'one person selected is named');
    assert.equal(bulkResultLine(result(act, [], 7)), null, 'nothing to say when all went well');
  }
  assert.equal(bulkResultLine(result('block', ['Ana', 'Ben', 'Cleo'], 1)), "Ana, Ben and Cleo weren't blocked. They stay selected. The other one is blocked.");
  assert.equal(bulkResultLine(result('block', ['Ana', 'Ben', 'Cleo', 'Dan', 'Eva'], 1200)), "Ana, Ben and 3 others weren't blocked. They stay selected. The other 1,200 are blocked.");
  assert.equal(bulkResultLine(result('block', [' ', 'Ben'], 1)), "Unnamed and Ben weren't blocked. They stay selected. The other one is blocked.");
});

test('the line: a person for whom the act stands is never called "not blocked", and the reason comes last, each one once', () => {
  assert.equal(bulkResultLine(result('block', [], 5, ['Cleo'], ['Why.'])), "Cleo is blocked, but one step didn't finish. They stay selected. The other 5 are blocked. Why.");
  assert.deepEqual(bulkResultLines(result('block', ['Ana'], 2, ['Cleo'], ['Why.', 'And why.'])), ["Ana wasn't blocked. They stay selected.", "Cleo is blocked, but one step didn't finish. They stay selected.", 'The other 2 are blocked.', 'Why. And why.'], 'opposite news never share a line');
  assert.equal(bulkResultLine(result('delete', [], 1, ['Cleo'])), "Cleo is deleted, but one step didn't finish. The other one is deleted.", 'a deleted contact has no row to select');
  assert.deepEqual(staySelected(result('delete', ['Ana'], 1, ['Cleo'])), ['ana']);
  assert.deepEqual(staySelected(result('block', ['Ana'], 1, ['Cleo'])), ['ana', 'cleo']);
  assert.equal(bulkResultLine(result('block', [], 3, [], ['A note.'])), 'A note.', 'a note on an act that went through is not lost either');
});

test('the line: a Block that did not finish says try again, once, and never "might not be blocked" beside a name we know', () => {
  const said = bulkResultLines(result('block', ['Ana', 'Ben'], 1, [], [CONTACT_FAILURE_MESSAGES.block]));
  assert.deepEqual(said, ["Ana and Ben weren't blocked. They stay selected.", 'The other one is blocked.', "Blocking didn't finish. Try again."]);
  assert.match(CONTACT_FAILURE_MESSAGES.block, /might not be blocked yet/, 'the single Block keeps its sentence');
});

test('the book decides who was not done; when it cannot be read whole, nobody is called blocked and everybody stays selected', async () => {
  const id = (n: number) => String(n).repeat(64);
  const rows = [{ id: 'a', fingerprint: id(1), t: true }, { id: 'b', fingerprint: id(2), blocked: true, t: false }];
  const trusted = (r: { t: boolean }) => r.t;
  const ask = (act: BulkAct, unreadable = 0) => standsInBook(act, { contacts: rows, unreadable }, trusted);
  assert.deepEqual(['a', 'b', 'gone'].map((x) => ask('block')!(x)), [false, true, false]);
  assert.deepEqual(['a', 'b', 'gone'].map((x) => ask('trust')!(x)), [true, false, false]);
  assert.deepEqual(['a', 'b', 'gone'].map((x) => ask('revoke')!(x)), [false, true, false]);
  assert.deepEqual(['a', 'b', 'gone'].map((x) => ask('delete')!(x)), [false, false, true]);
  for (const act of ACTS) assert.equal(ask(act, 1), null, 'a row that does not open: a missing person is not "deleted"');

  const twins = [{ id: 'tapped', fingerprint: id(3), t: false }, { id: 'twin', fingerprint: id(3).slice(0, 40).match(/../g)!.join(':'), blocked: true, t: false }, { id: 'other', fingerprint: id(4), t: false }];
  assert.deepEqual(['tapped', 'twin', 'other'].map((x) => standsInBook('block', { contacts: twins, unreadable: 0 }, trusted)!(x)), [true, true, false], 'blocked is asked of the person, over all their rows');

  const two = people('Ana', 'Ben');
  const failAna = async (p: { id: string }) => (p.id === 'ana' ? { ok: false, words: 'Why.' } : { ok: true });
  const stands = await runBulkAct('block', two, failAna, async () => () => true);
  assert.deepEqual([stands.notDone, stands.unfinished, stands.done], [[], people('Ana'), 1], 'reported a failure, yet blocked');
  const lost = await runBulkAct('block', two, async () => ({ ok: true }), async () => (x) => x !== 'ben');
  assert.deepEqual([lost.notDone, lost.done], [people('Ben'), 1], 'reported success, yet not blocked');
  for (const look of [async () => null, async () => { throw new Error('locked'); }]) {
    for (const act of ACTS) {
      const r = await runBulkAct(act, two, failAna, look);
      assert.deepEqual([r.notDone, r.unfinished, r.done], [[], [], 0], 'nobody is reported either way');
      assert.deepEqual(staySelected(r), act === 'delete' ? ['ana'] : ['ana', 'ben']);
      assert.match(bulkResultLine(r)!, act === 'delete' ? /^The app couldn't check who is deleted\. Everyone still in your list stays selected\. Why\.$/ : /^The app couldn't check who .*\. Everyone stays selected\. Why\.$/);
    }
    assert.equal(bulkResultLine(await runBulkAct('block', two, async () => ({ ok: true }), look)), "The app couldn't check who is blocked now. Everyone stays selected.", 'also when every step said it went well');
  }
  const thrown = await runBulkAct('block', two, async (p) => { if (p.id === 'ana') throw new Error('x'); return { ok: true }; }, async () => (x) => x !== 'ana');
  assert.deepEqual([thrown.notDone, thrown.done], [people('Ana'), 1], 'a step that throws stops nobody else');
});

// The component's own text: its three handlers and the act on the selection, with stubs for what they call. React state = plain variables.
const SRC = readFileSync(join(process.cwd(), 'src/components/ContactManagement.tsx'), 'utf8');
const cut = (from: string) => { const a = SRC.indexOf(from); assert.ok(a > 0, from); const b = SRC.indexOf('\n  };', a); assert.ok(b > a, from); return SRC.slice(a, b + 5); };
const CODE = [cut('const handleDeleteContact = async'), cut('const handleToggleTrust = async'), cut('const handleSetBlocked = async'), cut('const actOnSelected = async')].join('\n');
const JS = transpile(`${CODE}\nreturn actOnSelected(act);`, { target: ScriptTarget.ES2022 });

async function onScreen(act: BulkAct, failing: string[], opts: { afterBlock?: boolean; closed?: boolean; only?: string[]; then?: { act: BulkAct; add: string[]; blockedList?: boolean } } = {}) {
  type Row = { id: string; name: string; fingerprint: string; trust_level: string; blocked: boolean };
  let book: Row[] = ['Ana', 'Ben', 'Cleo'].map((name, i) => ({ id: name.toLowerCase(), name, fingerprint: String(i + 1).repeat(64), trust_level: act === 'revoke' ? 'trusted' : 'known', blocked: false }));
  const screen = { error: null as string | null, said: null as { lines: string[]; failed: boolean } | null, selected: opts.only ?? book.map((r) => r.id), selecting: true, running: [] as boolean[] };
  const row = (id: string) => book.find((r) => r.id === id)!;
  const refuse = (id: string) => { if (failing.includes(id)) throw new Error('write refused'); };
  const env: Record<string, unknown> = {
    act, ...bulk, fingerprint: 'aa'.repeat(32), identity: {}, contacts: book.map((r) => ({ ...r })), selectedIds: new Set(screen.selected), selectedContact: null, bulkRunning: false, showBlocked: false,
    assertBookOpens: async () => undefined, setLoading: () => undefined, setError: (e: string | null) => { screen.error = e; },
    getContact: async (id: string) => row(id), derivedIdOfStoredRow: async (r: Row) => r.fingerprint, withSafetyWrite: async (_: string, f: () => unknown) => f(), unblockPerson: async () => 'done',
    blockContactWithSets: async (_: string, id: string) => { refuse(id); row(id).blocked = true; },
    setContactBlocked: async (_o: string, d: string, _b: boolean, w: () => Promise<unknown>) => { await w(); return { finished: !(opts.afterBlock && d.startsWith('1')), inviteDeferred: false }; },
    removeContactWithLatch: async (_: string, id: string) => { refuse(id); book = book.filter((r) => r.id !== id); return { inviteDeferred: false }; },
    applyTrustTransition: async (_: unknown, p: { contactId: string }, next: boolean) => { refuse(p.contactId); row(p.contactId).trust_level = next ? 'trusted' : 'unverified'; },
    listReadableContacts: async () => { if (opts.closed) throw new Error('locked'); return { contacts: book, unreadable: 0 }; }, recordToContact: (r: Row) => r, isTrusted: (r: Row) => r.trust_level === 'trusted', isSvrnNetworkContact: () => true,
    loadContacts: async () => { screen.error = null; }, onContactsChange: () => undefined, reconcileAllowedOnConsentChange: () => undefined, reconcileAllowedOnRemove: () => undefined,
    consentFromRecord: () => ({}), NO_CONSENT: {}, UnblockUnfinishedError: Error, BlockUnfinishedError: Error, INVITE_STEP_DEFERRED_MESSAGES: { block: 'deferred', remove: 'deferred' },
    describeSafetyWriteFailure: () => null, contactFailureMessage: () => 'Why.',
    setSelectedContact: () => undefined, setHeldOpenFor: () => undefined, setShowDetailDialog: () => undefined, setShowEditDialog: () => undefined,
    setBulkRunning: (on: boolean) => { screen.running.push(on); }, setBulkSaid: (s: typeof screen.said) => { screen.said = s; },
    setSelectedIds: (s: Set<string>) => { screen.selected = [...s]; }, setSelectionMode: (on: boolean) => { screen.selecting = on; },
  };
  await new Function(...Object.keys(env), JS)(...Object.values(env));
  if (opts.then) { // the owner goes on with whoever stayed selected, and ticks more people
    Object.assign(env, { act: opts.then.act, showBlocked: opts.then.blockedList === true, contacts: book.map((r) => ({ ...r })), selectedIds: new Set([...screen.selected, ...opts.then.add]) });
    await new Function(...Object.keys(env), JS)(...Object.values(env));
  }
  return { ...screen, left: book.map((r) => r.id) };
}

const NAMES = ['Ana', 'Ben', 'Cleo'];
for (const act of ACTS) {
  for (const [which, failing] of [['first', ['ana']], ['middle', ['ben']], ['last', ['cleo']], ['only one', ['ana', 'ben']], ['all', ['ana', 'ben', 'cleo']], ['none', []]] as Array<[string, string[]]>) {
    test(`screen, ${act}: ${which} fails -> said at the end, and exactly those stay selected`, async () => {
      const s = await onScreen(act, failing);
      assert.deepEqual(s.selected, failing);
      assert.deepEqual(s.running, [true, false], 'the bar is off for the whole run');
      assert.equal(s.selecting, !(act === 'delete' && failing.length === 0), 'the selection closes only after a delete that worked for everybody');
      const who = NAMES.filter((n) => failing.includes(n.toLowerCase()));
      assert.equal(s.said?.lines.join(' ') ?? null, bulkResultLine(result(act, who, 3 - who.length, [], who.length ? ['Why.'] : [])));
      if (who.length === 0) assert.equal(s.said, null);
      else assert.equal(s.said!.failed, true);
      if (who.length > 0 && who.length < 3) for (const n of who) assert.ok(s.said!.lines[0].includes(n), `${n} is named`);
    });
  }
}

test('screen, block: the block is in place but a later step did not finish -> not called "not blocked"', async () => {
  const s = await onScreen('block', [], { afterBlock: true });
  assert.equal(s.said?.lines.join(' '), "Ana is blocked, but one step didn't finish. They stay selected. The other 2 are blocked. Why.");
  assert.deepEqual(s.selected, ['ana']);
});

test('screen, delete: somebody blocked with a step left open has left the open list, so a Delete meant for Ben does not take her', async () => {
  const open = await onScreen('block', [], { only: ['ana'], afterBlock: true, then: { act: 'delete', add: ['ben'] } });
  assert.deepEqual(open.left, ['ana', 'cleo'], 'only Ben, whom the owner ticked');
  const whole = await onScreen('block', [], { only: ['ben'], then: { act: 'delete', add: ['ben'], blockedList: true } });
  assert.deepEqual(whole.left, ['ana', 'cleo'], 'in the Blocked list a blocked person who is ticked is deleted');
  const listed = await onScreen('block', [], { only: ['ana'], afterBlock: true, then: { act: 'delete', add: [], blockedList: true } });
  assert.deepEqual(listed.left, ['ben', 'cleo'], 'and so is she, once the Blocked list is open');
  const again = await onScreen('block', [], { only: ['ana'], afterBlock: true, then: { act: 'block', add: [] } });
  assert.deepEqual(again.selected, ['ana'], 'the second Block still reaches her');
});

test('whom a Delete reaches: the selected people of the open list, also when a group brought a blocked member in; the question and the button ask the same', () => {
  const rows = [{ id: 'a' }, { id: 'b', blocked: true }, { id: 'c', metadata: { blocked: true } }, { id: 'd' }];
  const picked = new Set(['a', 'b', 'c', 'gone']);
  assert.deepEqual(deleteReach(rows, picked, false).map((r) => r.id), ['a']);
  assert.deepEqual(deleteReach(rows, picked, true).map((r) => r.id), ['b', 'c']);
  assert.equal((SRC.match(/deleteReach\(contacts, selectedIds, showBlocked\)/g) ?? []).length, 3, 'the act, the count in the question, the button');
  assert.doesNotMatch(SRC, /Delete \$\{selectedIds\.size\}/);
});

test('screen, block: the book cannot be read after the run -> nobody is called blocked, everybody stays selected', async () => {
  const s = await onScreen('block', [], { closed: true });
  assert.deepEqual(s.said, { owner: 'aa'.repeat(32), lines: ["The app couldn't check who is blocked now. Everyone stays selected."], failed: true });
  assert.deepEqual(s.selected, ['ana', 'ben', 'cleo']);
});

test('screen: the bar has no loop of its own, its buttons are off during a run, and the result stands outside it', () => {
  assert.equal((SRC.match(/actOnSelected\('(trust|revoke|block|delete)'\)/g) ?? []).length, 4);
  const bar = SRC.slice(SRC.indexOf('{selectionMode && ('), SRC.indexOf('{knownGroupTags.length > 0 ? (', SRC.indexOf('{selectionMode && (')));
  assert.doesNotMatch(bar, /handleSetBlocked|handleToggleTrust|handleDeleteContact/);
  assert.equal((bar.match(/disabled=\{/g) ?? []).length, (bar.match(/disabled=\{[^}]*bulkRunning/g) ?? []).length);
  assert.ok(SRC.indexOf('data-testid="bulk-result"') < SRC.indexOf('{selectionMode && ('), 'a delete that closes the selection keeps its note');
  assert.match(SRC, /bulkSaid\.owner === fingerprint \?/, "another identity's names are never shown");
});
