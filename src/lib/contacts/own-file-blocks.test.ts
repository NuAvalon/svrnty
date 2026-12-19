// src/lib/contacts/own-file-blocks.test.ts
// The blocked contacts of a password-protected file on their way in, over a small store in memory: created blocked in one write, never changing somebody who is here, never read from a plain paste.
// The real store and the real Block are in own-file-export-store.test.ts.
// Run: npx tsx --test src/lib/contacts/own-file-blocks.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { blockedImportNote, countBlocked, importBlocked, joinSummaries, splitBlocked, type BlockedPorts } from './own-file-blocks';
import { MAX_CONTACTS_PER_FILE } from './book-import';

const fp = (i: number) => i.toString(16).padStart(64, '0');
const row = (i: number, over: Record<string, unknown> = {}) => ({ name: `P${i}`, email: '', fingerprint: fp(i), public_key: `K${i}`, pq_kem_public_key: 'a', pq_sig_public_key: 'b', ...over });
const shut = (i: number, over: Record<string, unknown> = {}) => row(i, { blocked: true, ...over });

type Held = { id: string; blocked: boolean; log: string[] };
function store(here: Record<string, boolean> = {}) {
  const rows = new Map<string, Held>(Object.entries(here).map(([f, blocked]) => [f, { id: `id-${f.slice(-2)}`, blocked, log: [] }]));
  const calls: string[] = [];
  const ports: BlockedPorts = {
    book: async () => { calls.push('book'); return [...rows].map(([fingerprint, r]) => ({ fingerprint, blocked: r.blocked })); },
    find: async (f) => { calls.push('find'); return rows.get(f) ?? null; },
    addBlocked: async (c) => {
      calls.push('add');
      const held = rows.get(c.fingerprint);
      if (held) return held;
      const made = { id: `id-${c.fingerprint.slice(-2)}`, blocked: true, log: ['created blocked'] };
      rows.set(c.fingerprint, made);
      return made;
    },
    finishBlock: async (r, f) => { calls.push('finish'); assert.equal(rows.get(f)?.id, r.id); rows.get(f)!.log.push('finished'); return true; },
  };
  return { rows, calls, ports };
}

test('K1 the split: exactly the marked entries on one side, the rest in order on the other; any value but absent, false or null is a mark', () => {
  const odd = [null, 5, 'x', [], {}];
  const { blocked, open } = splitBlocked([row(1), shut(2), row(3, { blocked: false }), row(4, { blocked: null }), row(5, { blocked: 'yes' }), row(6, { blocked: 0 }), row(7, { metadata: { blocked: true } }), ...odd]);
  assert.deepEqual(blocked.map((r) => (r as { name: string }).name), ['P2', 'P5', 'P6']);
  assert.deepEqual(open, [row(1), row(3, { blocked: false }), row(4, { blocked: null }), row(7, { metadata: { blocked: true } }), ...odd]);
  assert.equal(countBlocked([row(1), shut(2), shut(3, { public_key: '' })]), 2, 'the count also holds the ones without keys');
});

test('K2 a file over the cap is not split, so the import refuses it whole and nobody is added', () => {
  const many = Array.from({ length: MAX_CONTACTS_PER_FILE + 1 }, () => shut(1));
  const r = splitBlocked(many);
  assert.deepEqual([r.blocked.length, r.open.length], [0, many.length]);
  assert.equal(splitBlocked(many.slice(1)).blocked.length, MAX_CONTACTS_PER_FILE, 'exactly the cap is split');
});

test('K3 somebody new: created blocked first, then the Block is finished; counted as added and as blocked', async () => {
  const s = store();
  const r = await importBlocked([shut(1), shut(2)], 2, s.ports);
  assert.deepEqual([r.cameIn, r.unfinished, r.leftOpen, r.notBrought, r.summary.added, r.summary.existing], [2, 0, 0, 0, 2, 0]);
  assert.deepEqual([...s.rows.values()].map((x) => x.log), [['created blocked', 'finished'], ['created blocked', 'finished']]);
});

test('K4 somebody who is here is not touched, open or blocked: no Block is run on them, and only the open one is mentioned', async () => {
  const s = store({ [fp(1)]: false, [fp(2)]: true });
  const r = await importBlocked([shut(1), shut(2)], 2, s.ports);
  assert.equal(s.calls.includes('finish'), false);
  assert.deepEqual([...s.rows.values()].map((x) => [x.blocked, x.log.length]), [[false, 0], [true, 0]]);
  assert.deepEqual([r.cameIn, r.leftOpen, r.notBrought, r.summary.added, r.summary.existing], [0, 1, 0, 0, 2]);
});

test('K5 the race: they were not here at the look, but somebody else\'s add won; the open entry that came back is left alone', async () => {
  const s = store({ [fp(1)]: false });
  const r = await importBlocked([shut(1)], 1, { ...s.ports, book: async () => [], find: async () => null });
  assert.equal(s.calls.includes('finish'), false, 'no Block on an entry this import did not make');
  assert.deepEqual([r.cameIn, r.leftOpen, r.summary.existing], [0, 1, 1]);
});

test('K6 the second half of the Block fails or throws: the person counts as in and blocked, and as unfinished; the next one is still imported', async () => {
  const s = store();
  let n = 0;
  const r = await importBlocked([shut(1), shut(2), shut(3)], 3, { ...s.ports, finishBlock: async () => { n += 1; if (n === 1) throw new Error('storage'); return n !== 2; } });
  assert.deepEqual([r.cameIn, r.unfinished, r.summary.added, r.summary.failed.length], [3, 2, 3, 0]);
});

test('K7 a blocked entry the store refuses, or one without keys, is counted as not brought in, also when the caller never handed it over', async () => {
  const s = store();
  const r = await importBlocked([shut(1), shut(2, { public_key: '' }), shut(3)], 4, { ...s.ports, addBlocked: async (c) => { if (c.fingerprint === fp(3)) throw new Error('binding failed'); return s.ports.addBlocked(c); } });
  assert.deepEqual([r.cameIn, r.notBrought, r.summary.failed.length], [1, 3, 2]);
});

test('K8 the two halves make one summary; a refusal of either is kept', () => {
  const a = { total: 2, added: 1, existing: 1, failed: [{ label: 'a', reason: 'x' }] }, b = { total: 5, added: 3, existing: 1, failed: [{ label: 'b', reason: 'y' }] };
  assert.deepEqual(joinSummaries(a, b), { total: 7, added: 4, existing: 2, failed: [...a.failed, ...b.failed] });
  assert.equal(joinSummaries(a, { ...b, refused: 'too many' }).refused, 'too many');
  assert.equal(joinSummaries({ ...a, refused: 'first' }, b).refused, 'first');
});

test('K9 the note: numbers only, each sentence only when its number is not zero, and nothing when there is nothing to say', () => {
  const zero = { cameIn: 0, unfinished: 0, leftOpen: 0, notBrought: 0 };
  assert.equal(blockedImportNote(zero), null);
  assert.equal(blockedImportNote({ ...zero, cameIn: 1 }), "1 contact came in blocked. They're in your blocked list, where you can unblock them. If you didn't block them yourself, check that this file is yours.");
  assert.match(blockedImportNote({ ...zero, cameIn: 3 })!, /^3 contacts came in blocked\./);
  assert.equal(blockedImportNote({ ...zero, leftOpen: 1 }), '1 contact is marked blocked in this file but is already in your contacts here. They stay as they are, not blocked. To block them, open their card.');
  assert.equal(blockedImportNote({ ...zero, leftOpen: 2 }), '2 contacts are marked blocked in this file but are already in your contacts here. They stay as they are, not blocked. To block one, open their card.');
  assert.equal(blockedImportNote({ ...zero, notBrought: 1 }), "1 blocked contact couldn't be added, so they aren't blocked here.");
  assert.match(blockedImportNote({ ...zero, notBrought: 2 })!, /^2 blocked contacts couldn't be added/);
  assert.match(blockedImportNote({ ...zero, cameIn: 1, unfinished: 1 })!, /came in blocked.* A Block didn't finish\. The app tries again the next time you unlock it\.$/);
  assert.match(blockedImportNote({ ...zero, cameIn: 3, unfinished: 2 })!, / 2 Blocks didn't finish\. The app tries again the next time you unlock it\.$/);
});

const id = (c: string) => c.repeat(64);
const spelled = (c: string) => id(c).toUpperCase().match(/.{4}/g)!.join(':');

test('K11 one mark is enough for the person: all their entries go to the blocked side, in any order and under any spelling of the id, and nobody else does', () => {
  const a = row(1, { fingerprint: id('a') }), b = row(2, { fingerprint: id('b') });
  for (const mark of [id('a'), spelled('a'), id('a').slice(0, 20)]) {
    const m = shut(3, { fingerprint: mark });
    for (const file of [[a, m, b], [m, b, a]]) {
      const r = splitBlocked(file);
      assert.deepEqual([new Set(r.blocked), r.open], [new Set([a, m]), [b]], mark);
    }
  }
  assert.deepEqual(splitBlocked([a, b, shut(3, { fingerprint: '' }), shut(4, { fingerprint: 5 }), shut(5, { fingerprint: 'aaaa' })]).open, [a, b], 'a mark that names nobody marks nobody else');
});

test('K12 a marked entry that is not handed over (no keys) still marks the person\'s other entry', () => {
  const a = row(1, { fingerprint: id('a') }), b = row(2, { fingerprint: id('b') }), keyless = { name: 'A', fingerprint: id('a'), blocked: true };
  assert.deepEqual(splitBlocked([a, b], [keyless, a, b]), { blocked: [a], open: [b] });
});

test('K13 two entries for one person and the store fails on the first: the second brings them in, blocked; they count once and nothing is reported as lost', async () => {
  const s = store();
  let n = 0;
  const file = [shut(1), row(1)];
  const { blocked, open } = splitBlocked(file);
  const r = await importBlocked(blocked, countBlocked(file), { ...s.ports, addBlocked: async (c) => { n += 1; if (n === 1) throw new Error('storage'); return s.ports.addBlocked(c); } });
  assert.deepEqual([open, r.cameIn, r.notBrought, r.leftOpen, s.rows.get(fp(1))?.blocked], [[], 1, 0, 0, true]);
});

test('K14 somebody who is here by a saved row the look-up can\'t read: nothing is added for them, open or blocked, under any spelling of the saved id', async () => {
  for (const saved of [id('a'), spelled('a'), id('a').slice(0, 20)]) for (const blocked of [false, true]) {
    const s = store();
    const r = await importBlocked([shut(1, { fingerprint: id('a') })], 1, { ...s.ports, book: async () => [{ fingerprint: saved, blocked }, { fingerprint: id('b') }] });
    assert.deepEqual([s.calls.includes('add'), s.calls.includes('finish'), r.cameIn, r.leftOpen, r.notBrought, r.summary.existing], [false, false, 0, blocked ? 0 : 1, 0, 1], `${saved.slice(0, 24)} ${blocked}`);
  }
});

test('K15 people are counted, not entries: somebody marked twice is one, here or new; entries that name nobody count one by one', async () => {
  assert.deepEqual([countBlocked([shut(1), shut(1), shut(2), row(3)]), countBlocked([shut(1, { fingerprint: '' }), shut(2, { fingerprint: undefined })])], [2, 2]);
  const here = store({ [fp(1)]: false }), fresh = store();
  const a = await importBlocked([shut(1), shut(1)], 1, here.ports), b = await importBlocked([shut(1), shut(1)], 1, fresh.ports);
  assert.deepEqual([a.cameIn, a.leftOpen, a.notBrought, b.cameIn, b.leftOpen, b.notBrought], [0, 1, 0, 1, 0, 0]);
  assert.equal(fresh.calls.filter((c) => c === 'finish').length, 1, 'and the Block is finished once');
  assert.equal(here.calls.filter((c) => c === 'book').length, 1, 'the book is read once per file');
});

// ── the screen ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('K10 the import screen: only a sealed file can mark anybody; the marked ones are imported before the rest; a storage fault is not called an unreadable file; the note is shown', () => {
  const src = readFileSync(join(__dirname, '..', '..', 'components', 'ContactManagement.tsx'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
  const a = src.indexOf('const handleImportContacts = async'), body = src.slice(a, src.indexOf('const openEditDialog', a));
  const sealed = body.indexOf('if (importSealed) {'), plain = body.indexOf('entries = contactBookEntries(importData);');
  const split = body.indexOf('({ blocked: marked, open: entries } = splitBlocked(split.attempt, file.entries));'), count = body.indexOf('markedInFile = countBlocked(file.entries);');
  assert.ok(sealed >= 0 && split > sealed && count > split && plain > count, 'the mark is read inside the sealed branch only');
  assert.equal((body.match(/splitBlocked\(|countBlocked\(/g) ?? []).length, 2);
  assert.match(body, /let marked: unknown\[\] = \[\];\s*let markedInFile = 0;/, 'a plain paste marks nobody');
  const shutAt = body.indexOf('const shut = markedInFile > 0 ? await importBlockedInto(fingerprint, marked, markedInFile) : null;');
  assert.ok(shutAt > plain && body.indexOf('importContactBook(entries,') > shutAt, 'after the file is open and before the open contacts');
  assert.ok(body.slice(sealed, plain).indexOf('importBlockedInto(') < 0, 'outside the try whose sentence is "can\'t read this file"');
  assert.match(body, /const summary = shut \? joinSummaries\(shut\.summary, openSummary\) : openSummary;/);
  assert.match(body, /shut \? blockedImportNote\(shut\) : null,/);
});
