import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import type { CarrierKeySets } from '@/lib/carrier/update-carrier';
import { KNOW_LEAVING_KINDS, knowSlotsFor, knowTableSlots, type KnowContactSets } from './know-slot-sets';
import { createKnowTies } from './know-ties';
import { buildKnowFull, decodeKnowTable, drawKnowPlaces, knowPlaceKey } from './know-tables';

const fp = (n: number) => n.toString(16).padStart(64, '0');
const A = fp(0xa1), B = fp(0xb2), Z = fp(0xcc), W = fp(0xdd);
const key = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + n) & 0xff);
const OLD = key(1), NEW = key(2);
const pid = (k: Uint8Array) => `p${k[0]}`;

// One end's sets in a re-link: 0 = before (old current), 1 = moved (new current, old leaving), 2 = retired (new only).
function phase(p: 0 | 1 | 2): CarrierKeySets {
  if (p === 0) return { current: { key: OLD, passId: pid(OLD) }, others: [] };
  if (p === 1) return { current: { key: NEW, passId: pid(NEW) }, others: [{ key: OLD, state: 'leaving', passId: pid(OLD) }] };
  return { current: { key: NEW, passId: pid(NEW) }, others: [] };
}

// A FULL table for viewer Z holding `me`'s places for `peer`, as K2 would build it; returned as the places Z's matcher takes.
function tableFor(me: string, peer: string, sets: CarrierKeySets | null): Uint8Array {
  const { size, slots } = knowTableSlots({ contacts: [{ peer, kind: 'sets', sets }], before: new Map(), myFp: me, viewerFp: Z });
  const places = drawKnowPlaces([...slots.keys()], size, (k) => Math.floor(Math.random() * k));
  const full = buildKnowFull({ padKey: randomBytes(32), viewerFp: Z, edition: randomBytes(16), size, slots, places, writes: () => 0 });
  return decodeKnowTable(full).places;
}

// Every order in which Z can get the two ends' tables: each step moves one end forward by one phase, or by two (Z missed the middle table).
function* orders(a: number, b: number, path: Array<[number, number]>): Generator<Array<[number, number]>> {
  if (a === 2 && b === 2) { yield path; return; }
  for (const [da, db] of [[1, 0], [2, 0], [0, 1], [0, 2]] as const) {
    const na = a + da, nb = b + db;
    if (na <= 2 && nb <= 2) yield* orders(na, nb, [...path, [na, nb]]);
  }
}

test('KS-1 every order of the two ends\' tables reaching the third person: the tie holds until a side\'s old set goes; dark only in the written bound, never wrong', () => {
  let paths = 0, steps = 0, boundSteps = 0;
  for (const path of orders(0, 0, [])) {
    paths++;
    const ties = createKnowTies();
    ties.setTable(A, tableFor(A, B, phase(0)));
    ties.setTable(B, tableFor(B, A, phase(0)));
    ties.setTable(W, tableFor(W, A, phase(0))); // a stranger's table: never tied to anybody
    assert.deepEqual(ties.ties(), [[A, B]]);
    let at: [number, number] = [0, 0];
    for (const [za, zb] of path) {
      if (za !== at[0]) ties.setTable(A, tableFor(A, B, phase(za as 0 | 1 | 2)));
      if (zb !== at[1]) ties.setTable(B, tableFor(B, A, phase(zb as 0 | 1 | 2)));
      at = [za, zb];
      steps++;
      // The bound: one end's old set is gone at Z while the other end's new table has not reached Z.
      const bound = (za === 2 && zb === 0) || (za === 0 && zb === 2);
      if (bound) boundSteps++;
      assert.deepEqual(ties.ties(), bound ? [] : [[A, B]], `Z holds A at ${za}, B at ${zb}`);
    }
  }
  assert.ok(paths >= 6 && steps > paths && boundSteps > 0, `${paths} orders, ${steps} steps, ${boundSteps} in the bound`);
});

test('KS-2 a re-link started by the joiner: the joiner\'s new set is WAITING (no place), the giver\'s old set is leaving, so the tie stays lit', () => {
  const joiner: CarrierKeySets = { current: { key: OLD, passId: pid(OLD) }, others: [{ key: NEW, state: 'waiting', passId: pid(NEW) }] };
  const slots = knowSlotsFor({ sets: joiner, myFp: B, peerFp: A, viewerFp: Z });
  assert.deepEqual([...slots.keys()], [knowPlaceKey('know', A)], 'a waiting set gets no place');
  const ties = createKnowTies();
  ties.setTable(A, tableFor(A, B, phase(1)));
  ties.setTable(B, tableFor(B, A, joiner));
  assert.deepEqual(ties.ties(), [[A, B]]);
});

test('KS-3 Remove, Block or a hide empty the list: no place at all for the contact, current and leaving together', () => {
  const moved = knowSlotsFor({ sets: phase(1), myFp: A, peerFp: B, viewerFp: Z });
  assert.equal(moved.size, 2);
  assert.equal(knowSlotsFor({ sets: null, myFp: A, peerFp: B, viewerFp: Z }).size, 0);
  const ties = createKnowTies();
  ties.setTable(B, tableFor(B, A, phase(1)));
  ties.setTable(A, tableFor(A, B, phase(1)));
  assert.deepEqual(ties.ties(), [[A, B]]);
  ties.setTable(A, tableFor(A, B, null));
  assert.deepEqual(ties.ties(), [], 'neither the old nor the new place is left');
});

test('KS-4 lanes go oldest first: a new leaving set takes the next lane and no place moves; more than four is refused, never cut', () => {
  const L = [key(11), key(12), key(13), key(14), key(15)];
  const sets = (n: number): CarrierKeySets => ({
    current: { key: NEW, passId: pid(NEW) },
    others: L.slice(0, n).map((k) => ({ key: k, state: 'leaving' as const, passId: pid(k) })).reverse(), // the carrier's list is newest first
  });
  const three = knowSlotsFor({ sets: sets(3), myFp: A, peerFp: B, viewerFp: Z });
  const four = knowSlotsFor({ sets: sets(4), myFp: A, peerFp: B, viewerFp: Z });
  assert.equal(three.size, 4);
  assert.equal(four.size, 5);
  for (let i = 0; i < 3; i++) {
    const lane = knowPlaceKey(KNOW_LEAVING_KINDS[i], B);
    assert.deepEqual(four.get(lane), three.get(lane), `lane ${i + 1} did not move`);
  }
  const oldest = knowSlotsFor({ sets: { current: null, others: [{ key: L[0], state: 'leaving', passId: pid(L[0]) }] }, myFp: A, peerFp: B, viewerFp: Z });
  assert.deepEqual(four.get(knowPlaceKey(KNOW_LEAVING_KINDS[0], B)), oldest.get(knowPlaceKey(KNOW_LEAVING_KINDS[0], B)), 'lane 1 is the oldest set');
  assert.throws(() => knowSlotsFor({ sets: sets(5), myFp: A, peerFp: B, viewerFp: Z }), /more leaving sets than places/);
});

test('KS-5 old and new both matching at the third person count as one tie', () => {
  const ties = createKnowTies();
  ties.setTable(A, tableFor(A, B, phase(1)));
  ties.setTable(B, tableFor(B, A, phase(1)));
  assert.deepEqual(ties.ties(), [[A, B]]);
  assert.deepEqual(ties.tiesOf(A), [B]);
});

// n contacts on their current set only, plus `moving` contacts who each hold a leaving set too.
function book(n: number, moving: number): KnowContactSets[] {
  return Array.from({ length: n }, (_, i) => ({ peer: fp(0x1000 + i), kind: 'sets' as const, sets: i < moving ? phase(1) : phase(0) }));
}
const leavingCount = (slots: Map<string, Uint8Array>) => [...slots.keys()].filter((k) => k.startsWith('know-leaving-')).length;

test('KS-6 the step comes from the current places alone: leaving places only fill free ones, so a re-link never changes the size or throws', () => {
  const full = knowTableSlots({ contacts: book(240, 1), before: new Map(), myFp: A, viewerFp: Z });
  assert.equal(full.size, 240);
  assert.equal(full.slots.size, 240);
  assert.equal(leavingCount(full.slots), 0, 'no free place: the leaving one is left out');
  const room = knowTableSlots({ contacts: book(239, 1), before: new Map(), myFp: A, viewerFp: Z });
  assert.equal(room.size, 240);
  assert.equal(leavingCount(room.slots), 1, 'one free place: the leaving one takes it');
  const step = knowTableSlots({ contacts: book(200, 130), before: new Map(), myFp: A, viewerFp: Z });
  assert.equal(step.size, 240, '200 contacts re-linking 130 of them stay at 240');
  assert.equal(leavingCount(step.slots), 40);
  const largest = knowTableSlots({ contacts: book(1920, 1), before: new Map(), myFp: A, viewerFp: Z });
  assert.equal(largest.size, 1920);
  assert.equal(leavingCount(largest.slots), 0);
});

test('KS-7 a key list that cannot be read keeps that contact\'s last places; the others\' changes still go; emptying it never reads the list', () => {
  const C = fp(0x2001), D = fp(0x2002);
  const first = knowTableSlots({ contacts: [{ peer: C, kind: 'sets', sets: phase(1) }, { peer: D, kind: 'sets', sets: phase(0) }], before: new Map(), myFp: A, viewerFp: Z });
  const cKeys = [...first.slots.keys()].filter((k) => k.endsWith(`:${C}`));
  assert.equal(cKeys.length, 2);
  const next = knowTableSlots({ contacts: [{ peer: C, kind: 'unreadable' }, { peer: D, kind: 'sets', sets: phase(1) }], before: first.slots, myFp: A, viewerFp: Z });
  for (const k of cKeys) assert.deepEqual(next.slots.get(k), first.slots.get(k), `${k} kept as it was`);
  assert.equal([...next.slots.keys()].filter((k) => k.endsWith(`:${D}`)).length, 2, 'D\'s change still goes');
  const removedD = knowTableSlots({ contacts: [{ peer: C, kind: 'unreadable' }, { peer: D, kind: 'emptied' }], before: next.slots, myFp: A, viewerFp: Z });
  assert.equal([...removedD.slots.keys()].filter((k) => k.endsWith(`:${D}`)).length, 0, 'a Remove of somebody else does not wait');
  assert.equal([...removedD.slots.keys()].filter((k) => k.endsWith(`:${C}`)).length, 2);
  const removedC = knowTableSlots({ contacts: [{ peer: C, kind: 'emptied' }], before: removedD.slots, myFp: A, viewerFp: Z });
  assert.equal(removedC.slots.size, 0, 'a Remove of that contact empties it without the list');
});

test('KS-8 lanes move only on the carrier\'s cap: a new leaving set and a retire of all of them leave every other place as it was', () => {
  const L = [key(21), key(22), key(23), key(24), key(25)];
  const withLeaving = (ks: Uint8Array[]): CarrierKeySets => ({
    current: { key: NEW, passId: pid(NEW) },
    others: ks.map((k) => ({ key: k, state: 'leaving' as const, passId: pid(k) })).reverse(),
  });
  const at = (ks: Uint8Array[]) => knowSlotsFor({ sets: withLeaving(ks), myFp: A, peerFp: B, viewerFp: Z });
  const same = (a: Map<string, Uint8Array>, b: Map<string, Uint8Array>, k: string) => a.has(k) && b.has(k) && Buffer.from(a.get(k)!).equals(Buffer.from(b.get(k)!));
  const lane = (i: number) => knowPlaceKey(KNOW_LEAVING_KINDS[i], B);
  const two = at(L.slice(0, 2));
  // A new leaving set: lanes 1 and 2 and the current place keep their slots; the new set is lane 3.
  const three = at(L.slice(0, 3));
  for (const k of [knowPlaceKey('know', B), lane(0), lane(1)]) assert.ok(same(two, three, k), `${k} unchanged by a new leaving set`);
  // A retire takes every leaving set in one commit (the store's retire): only the current place is left, unchanged.
  const retired = at([]);
  assert.deepEqual([...retired.keys()], [knowPlaceKey('know', B)]);
  assert.ok(same(three, retired, knowPlaceKey('know', B)), 'the current place is unchanged by a retire');
  // The cap: a fifth leaving set drops the oldest; this is the one road that moves lanes (lane 1 now holds what lane 2 held).
  const four = at(L.slice(0, 4));
  const capped = at(L.slice(1, 5));
  assert.ok(same(four, capped, knowPlaceKey('know', B)));
  assert.ok(same(capped, four, lane(0)) === false && Buffer.from(capped.get(lane(0))!).equals(Buffer.from(four.get(lane(1))!)), 'the cap moves each lane down by one');
  // A road that retired ONE middle set would move lanes the same way; this test then says so (lane 2 would hold lane 3's slot).
  const middleGone = at([L[0], L[2], L[3]]);
  assert.equal(same(four, middleGone, lane(1)), false, 'retiring a middle set moves the lanes above it: no road may do that');
});

test('KS-9 more current places than the largest step: the step is the largest, every current slot is returned and no leaving one; nothing throws', () => {
  const over = knowTableSlots({ contacts: book(1925, 1), before: new Map(), myFp: A, viewerFp: Z });
  assert.equal(over.size, 1920);
  assert.equal(over.slots.size, 1925, 'the sender cuts, not this function');
  assert.equal(leavingCount(over.slots), 0);
});

test('KS-10 buildKnowFull refuses more slots than places: a caller that forgets to cut gets an error, never a table missing someone silently', () => {
  const over = knowTableSlots({ contacts: book(1925, 1), before: new Map(), myFp: A, viewerFp: Z });
  const places = new Map([...over.slots.keys()].map((k, i) => [k, i % 1920] as [string, number]));
  assert.throws(() => buildKnowFull({ padKey: new Uint8Array(32), viewerFp: Z, edition: new Uint8Array(16), size: 1920, slots: over.slots, places, writes: () => 0 }), /two slots at one place|a slot without a place/);
});
