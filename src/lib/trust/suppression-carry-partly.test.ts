// src/lib/trust/suppression-carry-partly.test.ts
// Part B of the block-list carry: an old persons entry that the one-person-one-id rule REFUSES no longer leaves the whole record out of the vault. The accepted entries are carried,
// the refused ones are counted by the SAME function that sets them aside, and the owner is told only for a refused entry that matches no contact row in the book. The removed list,
// the groups and every cap stay all-or-nothing.
// Run: npx tsx --test src/lib/trust/suppression-carry-partly.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as carry from '@/lib/trust/suppression-carry';
import { CARRY_MAX_ENTRIES, carrySuppression } from '@/lib/trust/suppression-carry';
import { restoreSuppression, suppressionCarryStatus, suppressionToCarry, type RestorePorts, type SealedRead } from '@/lib/trust/suppression-restore';
import type { SuppressionRecord } from '@/lib/trust/suppression';

const hex = (n: number): string => n.toString(16).padStart(64, '0');
const ids = (from: number, count: number): string[] => Array.from({ length: count }, (_, i) => hex(from + i));
const BAD63 = hex(0xabc).slice(1); // 63 hex: the rule refuses it
const BADG = `${hex(0xabd).slice(0, 63)}g`; // a non-hex character: the rule refuses it
const rec = (persons: string[], over: Partial<SuppressionRecord> = {}): SuppressionRecord => ({ global: false, groups: [], persons, ...over });
const ok = (value: SuppressionRecord): SealedRead<SuppressionRecord> => ({ state: 'ok', value });
const absent: SealedRead<string[]> = { state: 'absent' };
const list = (value: string[]): SealedRead<string[]> => ({ state: 'ok', value });

// The new counter, called by name so that a missing export fails ONE test with a TypeError, not the whole file.
const withoutRow = (r: SuppressionRecord | null, rowIds: string[]): number => (carry as unknown as { refusedPersonsWithoutRow: (r: SuppressionRecord | null, ids: string[]) => number }).refusedPersonsWithoutRow(r, rowIds);

test('P1 a refused persons entry is set aside and the rest is carried, in order, once', () => {
  const out = carrySuppression(rec([hex(1), BAD63, hex(2), BADG, hex(3)]), [hex(9)]);
  assert.deepEqual(out, { v: 1, global: false, groups: [], persons: [hex(1), hex(2), hex(3)], removed: [hex(9)] });
});

test('P2 capitals and duplicates still collapse to one canonical id (first position kept) beside a refused entry', () => {
  assert.deepEqual(carrySuppression(rec([hex(0xabc).toUpperCase(), BAD63, hex(0xabc), hex(2)]), [])?.persons, [hex(0xabc), hex(2)]);
});

test('P3 a record whose ONLY persons are refused still carries (an empty persons list), with global and groups kept', () => {
  const out = carrySuppression(rec([BAD63], { global: true, groups: ['family'] }), []);
  assert.deepEqual(out, { v: 1, global: true, groups: ['family'], persons: [], removed: [] });
});

test('P4 CONTROLS that stay all-or-nothing: a bad group, a bad removed id, a removed list over the cap, accepted persons over the cap', () => {
  assert.equal(carrySuppression(rec([hex(1), BAD63], { groups: ['Family'] }), []), undefined, 'a bad group omits the whole record');
  assert.equal(carrySuppression(rec([hex(1), BAD63]), ['not-hex']), undefined, 'a bad removed id omits the whole record');
  assert.equal(carrySuppression(rec([hex(1), BAD63]), ids(5000, CARRY_MAX_ENTRIES + 1)), undefined, 'a removed list over the cap omits the whole record, never cut short');
  assert.equal(carrySuppression(rec([...ids(1, CARRY_MAX_ENTRIES + 1), BAD63]), []), undefined, 'accepted persons over the cap omit the whole record');
  assert.equal(carrySuppression(null, []), undefined, 'an unreadable or absent record is omitted');
});

test('P5 suppressionToCarry and suppressionCarryStatus follow: a refused persons entry is carried, not left out', () => {
  const r = rec([hex(1), BAD63]);
  assert.deepEqual(suppressionToCarry(r, absent)?.persons, [hex(1)]);
  assert.equal(suppressionCarryStatus(ok(r), absent), 'carried');
  assert.equal(suppressionCarryStatus(ok(rec([BAD63])), list([])), 'carried');
});

test('P6 the two statuses do not mix: a refused persons entry AND a removed list over the cap is LEFT OUT whole, and the count still sees the refused entry', () => {
  const r = rec([hex(1), BAD63]);
  const over = list(ids(5000, CARRY_MAX_ENTRIES + 1));
  assert.equal(suppressionCarryStatus(ok(r), over), 'left-out');
  assert.equal(suppressionToCarry(r, over), undefined);
  assert.equal(withoutRow(r, []), 1, 'the refused entry is still counted by the function; the dialog shows the left-out notice alone (the line shows only when carried)');
});

test('P7 the count: a refused entry with a row in the book is 0, with no row is 1, two of three is 2', () => {
  const r = rec([hex(1), BAD63, BADG]);
  assert.equal(withoutRow(r, [BAD63]), 1, 'BAD63 has its row, BADG has none');
  assert.equal(withoutRow(r, [BAD63, BADG]), 0, 'both have a row');
  assert.equal(withoutRow(r, []), 2, 'neither has a row');
  assert.equal(withoutRow(r, [hex(1)]), 2, 'the row of an ACCEPTED entry does not stand for a refused one');
});

test('P8 the row match is the old comparison: trim and lower-case on both sides, nothing else', () => {
  const spaced = `  ${BAD63.toUpperCase()}  `;
  assert.equal(withoutRow(rec([spaced]), [BAD63]), 0, 'padding and capitals on the entry');
  assert.equal(withoutRow(rec([BAD63]), [`\t${BAD63.toUpperCase()} `]), 0, 'padding and capitals on the row');
  const colons = BAD63.replace(/(..)/g, '$1:');
  assert.equal(withoutRow(rec([colons]), [BAD63]), 1, 'a separator is NOT removed by the match: a row of another spelling is not this entry');
});

test('P9 an entry listed twice is one refused entry; a null record or one with nothing refused counts 0', () => {
  assert.equal(withoutRow(rec([BAD63, BAD63, ` ${BAD63.toUpperCase()}`]), []), 1);
  assert.equal(withoutRow(null, []), 0);
  assert.equal(withoutRow(rec([hex(1), hex(2).toUpperCase()]), []), 0, 'an accepted entry is never counted');
});

test('P10 ONE place sets entries aside: the carry and the count both call the same splitter, and nothing else in the module tests canonicalPersonId', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/trust/suppression-carry.ts'), 'utf8').replace(/\/\/.*$/gm, '');
  const body = (name: string): string => { const a = src.indexOf(`function ${name}(`); assert.ok(a >= 0, `${name} exists`); return src.slice(a, src.indexOf('\n}\n', a)); };
  assert.match(body('carrySuppression'), /splitPersons\(/);
  assert.match(body('refusedPersonsWithoutRow'), /splitPersons\(/);
  assert.equal([...src.matchAll(/canonicalPersonId\(/g)].length, 1, 'canonicalPersonId is called in exactly one place (the splitter)');
});

test('P11 a HOLE or a non-string in the persons list is corruption, not an old entry: the whole record is omitted (as before), and neither function throws', () => {
  const hole = [hex(1), , hex(2)] as unknown as string[]; // a sparse array: index 1 is a hole
  assert.equal(carrySuppression(rec(hole), []), undefined, 'a hole omits the whole record');
  assert.equal(carrySuppression(rec([hex(1), 7 as unknown as string]), []), undefined, 'a non-string omits the whole record');
  assert.equal(carrySuppression(rec([hex(1), null as unknown as string, BAD63]), []), undefined, 'a null beside a refused string still omits the whole record');
  assert.doesNotThrow(() => withoutRow(rec(hole), []));
  assert.equal(withoutRow(rec([BAD63, undefined as unknown as string]), []), 1, 'the count never throws on a non-string; it counts the strings it can read');
});

test('P12 B-2: the RESTORE reader does not change. A hand-built file whose record holds a refused persons entry is refused whole: nothing is written, no port is touched, the tally says none', async () => {
  const touched: string[] = [];
  const trap = (name: string) => async (): Promise<never> => { touched.push(name); throw new Error(`port ${name} touched`); };
  const ports = { updateSuppression: trap('updateSuppression'), updateRemoved: trap('updateRemoved'), readPending: trap('readPending'), writePending: trap('writePending'), clearPending: trap('clearPending') } as unknown as RestorePorts;
  const file = { v: 1, global: false, groups: [], persons: [hex(1), BAD63], removed: [hex(9)] };
  const report = await restoreSuppression(file, { backupAt: '2026-12-01T00:00:00Z', restoredAt: '2026-12-07T00:00:00Z' }, ports);
  assert.deepEqual(report, { suppression: 'none-no-carried-record', pendingGlobalOff: false, removed: 'none-no-carried-record' });
  assert.deepEqual(touched, []);
});

test('P13 B-3: what goes into the file is the five fields and nothing else: no count, no status word, no trace of the entry that was set aside', () => {
  const out = carrySuppression(rec([hex(1), BAD63, BADG], { groups: ['family'] }), [hex(9)]);
  assert.deepEqual(Object.keys(out ?? {}).sort(), ['global', 'groups', 'persons', 'removed', 'v']);
  const text = JSON.stringify(out);
  assert.ok(!text.includes(BAD63) && !text.includes(BADG), 'the set-aside entries are not in the file in any form');
  assert.ok(!/refused|partly|count/i.test(text));
});

test('P14 a blank or white-space entry names nobody: it is set aside but never counted, and a row with an empty fingerprint covers nothing', () => {
  assert.equal(withoutRow(rec(['', '   ', '\t']), []), 0, 'blank entries are not counted');
  assert.equal(withoutRow(rec(['', BAD63]), ['']), 1, 'an empty row fingerprint does not cover the real entry, and the blank entry adds nothing');
  assert.deepEqual(carrySuppression(rec([hex(1), '', '  ']), [])?.persons, [hex(1)], 'they are still set aside from the carry');
});
