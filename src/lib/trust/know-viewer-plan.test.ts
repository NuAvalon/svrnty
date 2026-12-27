import assert from 'node:assert/strict';
import test from 'node:test';
import type { CarrierKeySets } from '@/lib/carrier/update-carrier';
import { readKnowLetter, KNOW_LETTER_FIELD_BYTES, KNOW_LETTER_MAX } from './know-letter';
import { checkTable } from './know-table';
import { applySmall } from './know-small';
import { decodeKnowTable, knowPlaceKey } from './know-tables';
import type { KnowContactSets } from './know-slot-sets';
import {
  KNOW_ASK_ANSWERS_PER_DAY,
  clearKnowPending,
  planKnowViewer,
  removeFromKnowRow,
  type KnowPlan,
  type KnowPlanInput,
  type KnowRandom,
  type KnowViewerRow,
} from './know-viewer-plan';

const fp = (n: number) => n.toString(16).padStart(64, '0');
// Contacts are fp(c) for small c; the owner and the viewer sit far above every contact id, so no contact is either.
const ME = fp(0xa1a1a1), Y = fp(0xeeeeee);
const key = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + n) & 0xff);
const pid = (k: Uint8Array) => `p${k[0]}-${k[1]}`;
const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60 * 1000;

// A seeded random source, so every run draws the same places and keys.
function seeded(seed: number): KnowRandom {
  let s = seed >>> 0 || 1;
  const next = () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s; };
  return { bytes: (n) => Uint8Array.from({ length: n }, () => next() & 0xff), index: (k) => next() % k };
}

const current = (c: number, k: number): KnowContactSets => ({ peer: fp(c), kind: 'sets', sets: { current: { key: key(k), passId: pid(key(k)) }, others: [] } });
function moving(c: number, oldK: number[], newK: number): KnowContactSets {
  const sets: CarrierKeySets = { current: { key: key(newK), passId: pid(key(newK)) }, others: oldK.map((o) => ({ key: key(o), state: 'leaving' as const, passId: pid(key(o)) })) };
  return { peer: fp(c), kind: 'sets', sets };
}
const contacts = (ids: number[]) => ids.map((c) => current(c, c));
const field = (b = 0) => new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(b);

let rnd = seeded(7);
function plan(row: KnowViewerRow | null, cs: readonly KnowContactSets[], over: Partial<KnowPlanInput> = {}): KnowPlan {
  return planKnowViewer({ row, myFp: ME, viewerFp: Y, contacts: cs, trustField: field(), trustBreak: false, ask: false, now: NOW, random: rnd, ...over });
}
// The carrier took every pending letter: step 3, one batch id at a time.
const sent = (row: KnowViewerRow) => row.pending.reduce((r, p) => clearKnowPending(r, p.batchId), row);

// What the viewer does with a SMALL letter: read it and apply it to the table it holds.
function viewerApplies(held: Uint8Array, letter: Uint8Array): Uint8Array {
  const read = readKnowLetter(letter);
  assert.equal(read.state, 'read');
  assert.ok(read.state === 'read' && read.part.kind === 'small', 'a SMALL letter');
  const res = applySmall(held, read.state === 'read' && read.part.kind === 'small' ? read.part.bytes : null);
  assert.equal(res.state, 'applied', `the viewer applies it (${res.state})`);
  return res.state === 'applied' ? res.table : new Uint8Array();
}

test('KV-1 a first plan is one FULL (bulk); while it is pending nothing new is built; after the send a quiet plan sends nothing', () => {
  rnd = seeded(1);
  const p1 = plan(null, contacts([1, 2, 3]));
  assert.deepEqual(p1.letters.map((l) => l.carrierClass), ['bulk']);
  assert.deepEqual(p1.row.table, p1.letters[0].bytes, 'the row keeps the table it sends');
  assert.equal(p1.row.pending.length, 1);
  const held = plan(p1.row, contacts([1, 2, 3, 4]));
  assert.equal(held.letters.length, 0, 'no letter over a pending one');
  assert.equal(held.row, p1.row, 'the row is returned unchanged');
  const quiet = plan(sent(p1.row), contacts([1, 2, 3]));
  assert.equal(quiet.letters.length, 0, 'no change and the same field: no letter');
});

test('KV-2 a hide is a SMALL marked breakKind; the viewer gets exactly the row\'s table; the hidden contact keeps its place', () => {
  rnd = seeded(2);
  const r0 = sent(plan(null, contacts([1, 2, 3])).row);
  const p = plan(r0, contacts([1, 3]));
  assert.equal(p.letters.length, 1);
  assert.equal(p.letters[0].carrierClass, 'letter');
  assert.equal(p.letters[0].breakKind, true, 'a hide is breakKind');
  assert.deepEqual(viewerApplies(r0.table, p.letters[0].bytes), p.row.table);
  const k2 = knowPlaceKey('know', fp(2));
  assert.equal(p.row.state.places.get(k2), r0.state.places.get(k2), 'the hidden contact keeps its place');
});

test('KV-3 show, hide, show again: the place gets new bytes each time (the count goes up), and each SMALL applies', () => {
  rnd = seeded(3);
  let row = sent(plan(null, contacts([1, 2])).row);
  const at = row.state.places.get(knowPlaceKey('know', fp(2))) as number;
  const seen = new Set<string>();
  for (const cs of [contacts([1]), contacts([1, 2]), contacts([1]), contacts([1, 2]), contacts([1])]) {
    const p = plan(row, cs);
    assert.equal(p.letters.length, 1);
    const after = viewerApplies(row.table, p.letters[0].bytes);
    assert.deepEqual(after, p.row.table);
    row = sent(p.row);
    seen.add(Buffer.from(row.table.subarray(18 + at * 32, 18 + (at + 1) * 32)).toString('hex'));
  }
  assert.equal(seen.size, 4, 'three different paddings and the slot');
});

test('KV-4 a key change is found at the same place (compared by bytes, not by the map)', () => {
  rnd = seeded(4);
  const r0 = sent(plan(null, [current(1, 1), current(2, 2)]).row);
  const p = plan(r0, [current(1, 1), current(2, 9)]);
  assert.equal(p.letters.length, 1, 'the new slot goes out');
  assert.equal(p.letters[0].breakKind, false, 'a new key is not a hide');
  assert.deepEqual(viewerApplies(r0.table, p.letters[0].bytes), p.row.table);
  assert.deepEqual([...p.row.state.places], [...r0.state.places], 'no place moved');
});

test('KV-5 a Trust field change alone sends a field-only letter (kind 3) in the letter class, breakKind as given', () => {
  rnd = seeded(5);
  const r0 = sent(plan(null, contacts([1])).row);
  for (const trustBreak of [false, true]) {
    const p = plan(r0, contacts([1]), { trustField: field(trustBreak ? 9 : 8), trustBreak });
    assert.equal(p.letters.length, 1, 'a Trust change alone still sends');
    const read = readKnowLetter(p.letters[0].bytes);
    assert.ok(read.state === 'read' && read.part.kind === 'field-only');
    assert.equal(p.letters[0].carrierClass, 'letter');
    assert.equal(p.letters[0].breakKind, trustBreak);
    assert.deepEqual(p.row.table, r0.table, 'the table is unchanged');
  }
});

test('KV-6 more than 24 changes is a FULL; with a Trust break in the same plan the field-only letter goes FIRST, as breakKind', () => {
  rnd = seeded(6);
  const r0 = sent(plan(null, contacts([1])).row);
  const many = contacts(Array.from({ length: 26 }, (_, i) => i + 1));
  const p = plan(r0, many, { trustField: field(5), trustBreak: true });
  assert.deepEqual(p.letters.map((l) => l.carrierClass), ['letter', 'bulk']);
  const first = readKnowLetter(p.letters[0].bytes);
  assert.ok(first.state === 'read' && first.part.kind === 'field-only');
  assert.equal(p.letters[0].breakKind, true, 'the break is not lost behind the FULL');
  assert.notEqual(p.letters[0].batchId, p.letters[1].batchId, 'each its own batch id');
  // A stop after the first was sent: the second is still pending and goes later.
  const half = clearKnowPending(p.row, p.letters[0].batchId);
  assert.deepEqual(half.pending.map((x) => x.carrierClass), ['bulk']);
  assert.equal(plan(half, many, { trustField: field(5) }).letters.length, 0, 'nothing new while the FULL waits');
});

test('KV-7 the ASK cap: 3 answers a day, the 4th stays owed and is answered when the day allows; a FULL needed otherwise is never held; a future time counts as expired', () => {
  rnd = seeded(8);
  let row = sent(plan(null, contacts([1])).row);
  for (let i = 0; i < KNOW_ASK_ANSWERS_PER_DAY; i++) {
    const p = plan(row, contacts([1]), { ask: true, now: NOW + i });
    assert.deepEqual(p.letters.map((l) => l.carrierClass), ['bulk'], `answer ${i + 1}`);
    row = sent(p.row);
  }
  const fourth = plan(row, contacts([1]), { ask: true, now: NOW + 10 });
  assert.equal(fourth.letters.length, 0, 'the 4th ask is not answered today');
  assert.equal(fourth.row.askOwed, true, 'and stays owed');
  const step = plan(fourth.row, contacts(Array.from({ length: 30 }, (_, i) => i + 1)), { now: NOW + 11 });
  assert.deepEqual(step.letters.map((l) => l.carrierClass), ['bulk'], 'a FULL we need ourselves is never held');
  assert.equal(step.row.askOwed, false, 'and that FULL answers the owed ask');
  assert.equal(step.row.askAnswers.length, KNOW_ASK_ANSWERS_PER_DAY, 'without counting as an answer');
  const nextDay = plan(fourth.row, contacts([1]), { now: NOW + DAY + 1 });
  assert.deepEqual(nextDay.letters.map((l) => l.carrierClass), ['bulk'], 'with no other FULL, the owed ask is answered when the day allows');
  assert.equal(nextDay.row.askOwed, false);
  const future = { ...sent(nextDay.row), askAnswers: [NOW + 9 * DAY, NOW + 9 * DAY, NOW + 9 * DAY] };
  assert.deepEqual(plan(future, contacts([1]), { ask: true, now: NOW + DAY + 2 }).letters.map((l) => l.carrierClass), ['bulk'], 'times in the future do not block');
});

test('KV-8 (W1) 240 places, 150 shown, 60 hidden, 40 re-linking: no place twice, and leaving slots never cause a FULL', () => {
  rnd = seeded(9);
  const ids = Array.from({ length: 210 }, (_, i) => i + 1);
  let row = sent(plan(null, contacts(ids)).row);
  assert.equal(row.state.size, 240);
  const shown = ids.slice(0, 150);
  let p: KnowPlan;
  // 60 hidden, in SMALL-sized groups (more than 24 changes at once would be a FULL by count).
  for (let cut = 210; cut > 150; cut -= 20) {
    p = plan(row, contacts(ids.slice(0, cut - 20)));
    assert.equal(p.letters[0].carrierClass, 'letter', `hiding 20 more is a SMALL (at ${cut})`);
    row = sent(p.row);
  }
  for (let i = 0; i < 40; i += 10) {
    const relink = shown.map((c, j) => (j >= i && j < i + 10 ? moving(c, [c], c + 1000) : j < i ? moving(c, [c], c + 1000) : current(c, c)));
    p = plan(row, relink);
    assert.equal(p.letters[0]?.carrierClass, 'letter', `re-linking 10 more is a SMALL (from ${i})`);
    row = sent(p.row);
  }
  const placesUsed = [...row.state.places.values()];
  assert.equal(new Set(placesUsed).size, placesUsed.length, 'no place given twice');
  assert.equal(row.state.size, 240, 'still one edition at 240');
});

test('KV-9 (W2) the step never shrinks inside an edition; a new edition may shrink it', () => {
  rnd = seeded(10);
  let row = sent(plan(null, contacts(Array.from({ length: 300 }, (_, i) => i + 1))).row);
  assert.equal(row.state.size, 480);
  for (let n = 300; n > 220; n -= 20) row = sent(plan(row, contacts(Array.from({ length: n - 20 }, (_, i) => i + 1))).row);
  assert.equal(row.state.size, 480, 'below 240 shown, the edition keeps 480');
  const ask = plan(row, contacts(Array.from({ length: 200 }, (_, i) => i + 1)), { ask: true });
  assert.equal(ask.row.state.size, 240, 'a new edition takes the smaller step');
});

test('KV-10 Remove: all the contact\'s places leave the map, their counts go up, nobody new gets them, and the next plan pads them as breakKind (also with a letter pending)', () => {
  for (const pendingAtRemove of [false, true]) {
    rnd = seeded(pendingAtRemove ? 12 : 11);
    // C (contact 2) has its current place and two leaving places.
    let p = plan(null, [current(1, 1), moving(2, [20, 21], 22), current(3, 3)]);
    let row = pendingAtRemove ? p.row : sent(p.row);
    const cPlaces = [...row.state.places].filter(([k]) => k.endsWith(fp(2))).map(([, at]) => at);
    assert.equal(cPlaces.length, 3);
    row = removeFromKnowRow(row, fp(2));
    assert.ok(![...row.state.places.keys()].some((k) => k.endsWith(fp(2))), 'C\'s fingerprint is in no entry');
    for (const at of cPlaces) assert.equal(row.state.writes[at], 1, 'each of C\'s places was raised');
    if (pendingAtRemove) row = sent(row);
    const before = row.table;
    p = plan(row, [current(1, 1), current(3, 3), current(4, 4)]);
    for (const at of cPlaces) assert.ok(![...p.row.state.places.values()].filter((x) => x === at).length, 'D never gets C\'s place');
    assert.equal(p.letters.length, 1);
    assert.equal(p.letters[0].breakKind, true, 'the remove goes out as breakKind');
    assert.deepEqual(viewerApplies(before, p.letters[0].bytes), p.row.table);
  }
});

test('KV-11 Remove at the largest count never wraps to 0: the viewer is owed a FULL', () => {
  rnd = seeded(13);
  const row = sent(plan(null, contacts([1, 2])).row);
  const at = row.state.places.get(knowPlaceKey('know', fp(2))) as number;
  row.state.writes[at] = 0xffffffff;
  const after = removeFromKnowRow(row, fp(2));
  assert.equal(after.state.writes[at], 0xffffffff, 'not wrapped');
  assert.equal(after.fullOwed, true);
  assert.deepEqual(plan(after, contacts([1])).letters.map((l) => l.carrierClass), ['bulk']);
});

test('KV-12 no free place left: a new contact is a FULL (no step jump, few changes); a new leaving slot is left out, no FULL', () => {
  rnd = seeded(14);
  let ids = Array.from({ length: 235 }, (_, i) => i + 1);
  let row = sent(plan(null, contacts(ids)).row);
  assert.equal(row.state.size, 240);
  // Remove one and link one, five times: each link takes a free place; a removed place is never free again.
  for (let n = 0; n < 5; n++) {
    row = removeFromKnowRow(row, fp(ids[0]));
    ids = [...ids.slice(1), 600 + n];
    const p = plan(row, contacts(ids));
    assert.equal(p.letters[0]?.carrierClass, 'letter', `link ${n + 1} is a SMALL`);
    row = sent(p.row);
  }
  // No free place now. A leaving slot finds none: left out, the SMALL carries the new current slot only.
  const leave = plan(row, [moving(ids[0], [ids[0]], 900), ...contacts(ids.slice(1))]);
  assert.equal(leave.letters[0]?.carrierClass, 'letter', 'no FULL for a leaving slot');
  assert.equal(leave.row.state.places.size, row.state.places.size, 'the leaving slot got no place');
  row = sent(leave.row);
  // Remove one more and link one more: still 235 contacts (no step jump), but no place is free: one FULL.
  row = removeFromKnowRow(row, fp(ids[1]));
  const link = plan(row, [moving(ids[0], [ids[0]], 900), ...contacts(ids.slice(2)), current(999, 999)]);
  assert.deepEqual(link.letters.map((l) => l.carrierClass), ['bulk'], 'one FULL, nothing thrown');
  const used = [...link.row.state.places.values()];
  assert.equal(new Set(used).size, used.length, 'no place twice');
});

test('KV-13 step 3 clears only its own batch id from the row as it is NOW: a Remove between step 1 and step 3 stays', () => {
  rnd = seeded(15);
  const r0 = sent(plan(null, contacts([1, 2, 3])).row);
  const step1 = plan(r0, contacts([1, 2, 3, 4]));
  const removed = removeFromKnowRow(step1.row, fp(2));
  const cleared = clearKnowPending(removed, step1.letters[0].batchId);
  assert.equal(cleared.pending.length, 0);
  assert.ok(![...cleared.state.places.keys()].some((k) => k.endsWith(fp(2))), 'C stays out');
  const at = r0.state.places.get(knowPlaceKey('know', fp(2))) as number;
  assert.equal(cleared.state.writes[at], removed.state.writes[at], 'the raised count stays');
  const next = plan(cleared, contacts([1, 3, 4]));
  assert.equal(next.letters[0]?.breakKind, true, 'the next plan sends the remove');
});

test('KV-14 (T5) a contact with no K gets no slot: nothing computed for it, only padding', () => {
  rnd = seeded(16);
  const none: KnowContactSets = { peer: fp(5), kind: 'sets', sets: null };
  const p = plan(null, [none]);
  assert.equal(p.row.state.places.size, 0, 'no place for a pair with no K');
  const p2 = plan(sent(plan(null, contacts([1])).row), [current(1, 1), none]);
  assert.equal(p2.letters.length, 0, 'adding a contact with no K sends nothing');
});

test('KV-15 (C4) the cut of a full step is drawn per edition: over many editions no contact is always the one cut', () => {
  rnd = seeded(15);
  const cs = contacts(Array.from({ length: 2000 }, (_, i) => i + 1));
  const cuts: Set<string>[] = [];
  for (let e = 0; e < 10; e++) {
    const p = plan(null, cs);
    assert.equal(p.cut.length, 2000 - 1920, 'a full step of 1,920 places cuts the rest');
    cuts.push(new Set(p.cut));
  }
  const always = [...cuts[0]].filter((c) => cuts.every((s) => s.has(c)));
  assert.deepEqual(always, [], 'no contact is cut in every edition');
  assert.ok(cuts.some((s) => [...s].some((c) => !cuts[0].has(c))), 'the cut set changes between editions');
});

test('KV-16 (C6) a FULL is bulk and passes checkTable; every SMALL and every field-only letter is in the 1,024 letter class', () => {
  rnd = seeded(16);
  const first = plan(null, contacts([1, 2, 3, 4, 5]));
  const letters = [...first.letters];
  let row = sent(first.row);
  const small = plan(row, contacts([1, 2, 3, 4, 5, 6]));
  letters.push(...small.letters);
  row = sent(small.row);
  const fieldOnly = plan(row, contacts([1, 2, 3, 4, 5, 6]), { trustField: field(9) });
  letters.push(...fieldOnly.letters);
  const bulk = letters.filter((l) => l.carrierClass === 'bulk');
  assert.equal(bulk.length, 1, 'one FULL');
  checkTable(decodeKnowTable(bulk[0].bytes).places);
  const rest = letters.filter((l) => l.carrierClass === 'letter');
  assert.ok(rest.length >= 2, 'a SMALL and a field-only letter were made');
  for (const l of rest) {
    assert.ok(l.bytes.length <= KNOW_LETTER_MAX, `a letter fits the cell (${l.bytes.length})`);
    assert.equal(readKnowLetter(l.bytes).state, 'read', 'and reads as a letter');
  }
});

test('KV-17 a FULL with no row before it is ALWAYS breakKind (an unreadable row was deleted whole: a hide in it is unknown); with a row and no hide it is not', () => {
  rnd = seeded(17);
  const first = plan(null, contacts([1, 2, 3]));
  assert.equal(first.letters.find((l) => l.carrierClass === 'bulk')?.breakKind, true, 'no row: breakKind');
  const row = sent(first.row);
  const grown = plan(row, contacts(Array.from({ length: 40 }, (_, i) => i + 1)));
  const bulk = grown.letters.find((l) => l.carrierClass === 'bulk');
  assert.ok(bulk, 'control: 37 additions make a FULL');
  assert.equal(bulk.breakKind, false, 'a FULL of additions over a row is not a hide');
});

test('KV-18 (A) over 1,920 contacts: the first plan is one FULL that cuts the rest; later plans with nothing changed send nothing and still report the cut', () => {
  rnd = seeded(3);
  const cs = contacts(Array.from({ length: 1930 }, (_, i) => i + 1));
  const p1 = plan(null, cs);
  assert.deepEqual(p1.letters.map((l) => l.carrierClass), ['bulk']);
  assert.equal(p1.cut.length, 10);
  const p2 = plan(sent(p1.row), cs);
  assert.equal(p2.letters.length, 0, 'no FULL again for the same cut contacts');
  assert.deepEqual(new Set(p2.cut), new Set(p1.cut), 'the cut is reported on every plan, not only the FULL');
  const p3 = plan(sent(p2.row), cs);
  assert.equal(p3.letters.length, 0);
  // Control: at exactly 1,920 nothing is cut and the second plan sends nothing either.
  const c = contacts(Array.from({ length: 1920 }, (_, i) => i + 1));
  const q1 = plan(null, c);
  assert.equal(q1.cut.length, 0);
  assert.equal(plan(sent(q1.row), c).letters.length, 0);
});

test('KV-19 (B) an ask while a SMALL waits stays owed and is answered after the send; an ask while a FULL waits is answered by that FULL', () => {
  rnd = seeded(4);
  const r0 = sent(plan(null, contacts([1, 2, 3])).row);
  const p1 = plan(r0, contacts([1, 2]));
  assert.deepEqual(p1.letters.map((l) => l.carrierClass), ['letter'], 'a hide goes as a SMALL');
  const p2 = plan(p1.row, contacts([1, 2]), { ask: true });
  assert.equal(p2.letters.length, 0, 'nothing new while the SMALL waits');
  assert.equal(p2.row.askOwed, true, 'the ask is kept, not lost');
  const p3 = plan(sent(p2.row), contacts([1, 2]));
  assert.deepEqual(p3.letters.map((l) => l.carrierClass), ['bulk'], 'answered once the SMALL is sent');
  assert.equal(p3.row.askOwed, false);
  assert.equal(p3.row.askAnswers.length, 1, 'and it counts as one answer');
  // A FULL already waits: it answers the ask, so nothing stays owed.
  const f = plan(null, contacts([1]));
  assert.deepEqual(f.letters.map((l) => l.carrierClass), ['bulk']);
  assert.equal(plan(f.row, contacts([1]), { ask: true }).row.askOwed, false);
});

test('KV-20 at the largest step nobody is cut while a FULL has room: rounds of 10 out and 10 in at 1,900 cut nobody; at 1,930 exactly the 10 that do not fit', () => {
  for (const total of [1900, 1930]) {
    rnd = seeded(11);
    let ids = Array.from({ length: total }, (_, i) => i + 1);
    let r = sent(plan(null, contacts(ids)).row);
    for (let round = 0; round < 4; round++) {
      const out = ids.slice(0, 10), inn = Array.from({ length: 10 }, (_, i) => 3000 + round * 10 + i);
      for (const c of out) r = removeFromKnowRow(r, fp(c));
      ids = [...ids.slice(10), ...inn];
      const p = plan(r, contacts(ids));
      assert.equal(p.cut.length, Math.max(0, total - 1920), `${total} contacts, round ${round}: cut only what a FULL cannot hold`);
      r = sent(p.row);
    }
  }
});
