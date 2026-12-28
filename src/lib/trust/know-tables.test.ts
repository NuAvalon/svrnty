// Run: npx tsx --test src/lib/trust/know-tables.test.ts
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { checkTable } from './know-table';
import {
  KNOW_READ_TABLE_SIZES,
  KNOW_TABLE_SIZES,
  buildKnowFull,
  decodeKnowTable,
  decodeKnowViewerState,
  knowTableDigest,
  drawKnowPlaces,
  encodeKnowTable,
  encodeKnowViewerState,
  knowPadding,
  knowPlaceKey,
  knowTableSizeFor,
  newKnowViewerState,
  writeKnowPlace,
} from './know-tables';

// Known answers from scripts/known-answers/know_tables_ka.py (hmac and hashlib only).
const KEY = Uint8Array.from({ length: 32 }, (_, i) => i);
const VIEWER = 'ab'.repeat(32);
const ED = new Uint8Array(16).fill(0x11);

function seeded(seed: number): (k: number) => number {
  let s = seed >>> 0;
  return (k) => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s % k;
  };
}

test('KA padding: two known answers', () => {
  assert.equal(bytesToHex(knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 0, writes: 0 })),
    '8b65367ca722e9b8ca0169af656c49fad715b15741116fb9bd347ebc2e01096f');
  assert.equal(bytesToHex(knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 1919, writes: 7 })),
    '390d8039ce838473ac0e876a16945fdc3dd3248d9b66583f58acf5211bbf100f');
});

test('KA full table: one slot at place 5, padding with write count 0 elsewhere, 240 places', () => {
  const t = buildKnowFull({
    padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240,
    slots: new Map([['c', new Uint8Array(32).fill(0x22)]]), places: new Map([['c', 5]]), writes: () => 0,
  });
  assert.equal(t.length, 7698);
  assert.equal(bytesToHex(sha256(t)), 'e6ca093d613b27d9f08758ec0e6a17575d5f26a4467a76c2fa9a40c7d843f1aa');
});

test('byte form: encode then decode gives the same edition and places for every size; the size is written big endian', () => {
  for (const size of KNOW_TABLE_SIZES) {
    const places = Uint8Array.from({ length: size * 32 }, (_, i) => (i * 7 + size) & 0xff);
    const bytes = encodeKnowTable({ edition: ED, places });
    assert.equal(bytes.length, 18 + size * 32);
    assert.equal((bytes[16] << 8) | bytes[17], size);
    const back = decodeKnowTable(bytes);
    assert.deepEqual(back.edition, ED);
    assert.deepEqual(back.places, places);
  }
});

test('byte form: a wrong size, a length that does not fit the size, a short input and a wrong edition are refused', () => {
  const good = encodeKnowTable({ edition: ED, places: new Uint8Array(240 * 32) });
  const badSize = good.slice();
  badSize[17] = 241 & 0xff; badSize[16] = 0;
  assert.throws(() => decodeKnowTable(badSize));
  assert.throws(() => decodeKnowTable(good.slice(0, good.length - 1)));
  assert.throws(() => decodeKnowTable(new Uint8Array([...good, 0])));
  assert.throws(() => decodeKnowTable(good.slice(0, 17)));
  assert.throws(() => encodeKnowTable({ edition: new Uint8Array(15), places: new Uint8Array(240 * 32) }));
  assert.throws(() => encodeKnowTable({ edition: ED, places: new Uint8Array(241 * 32) }));
});

test('padding: the same inputs give the same value; another viewer, edition, place or write count gives another', () => {
  const base = { padKey: KEY, viewerFp: VIEWER, edition: ED, place: 9, writes: 2 };
  const v = bytesToHex(knowPadding(base));
  assert.equal(bytesToHex(knowPadding({ ...base })), v);
  for (const other of [
    { ...base, viewerFp: 'cd'.repeat(32) },
    { ...base, edition: new Uint8Array(16).fill(0x12) },
    { ...base, place: 10 },
    { ...base, writes: 3 },
    { ...base, padKey: Uint8Array.from({ length: 32 }, (_, i) => 31 - i) },
  ]) assert.notEqual(bytesToHex(knowPadding(other)), v);
});

test('padding: a pad key that is not 32 bytes, a place outside, a negative write count are refused', () => {
  const base = { padKey: KEY, viewerFp: VIEWER, edition: ED, place: 0, writes: 0 };
  assert.throws(() => knowPadding({ ...base, padKey: new Uint8Array(31) }));
  assert.throws(() => knowPadding({ ...base, place: 1920 }));
  assert.throws(() => knowPadding({ ...base, writes: -1 }));
});

test('size steps: the smallest step that holds n; above 1,920 throws', () => {
  assert.equal(knowTableSizeFor(0), 240);
  assert.equal(knowTableSizeFor(240), 240);
  assert.equal(knowTableSizeFor(241), 480);
  assert.equal(knowTableSizeFor(1920), 1920);
  assert.throws(() => knowTableSizeFor(1921));
});

test('places: every contact gets its own place inside the size; two seeds give two maps; a name twice is refused', () => {
  const contacts = Array.from({ length: 200 }, (_, i) => `c${i}`);
  const a = drawKnowPlaces(contacts, 240, seeded(1));
  const b = drawKnowPlaces(contacts, 240, seeded(2));
  assert.equal(new Set(a.values()).size, 200);
  for (const p of a.values()) assert.ok(p >= 0 && p < 240);
  assert.notDeepEqual([...a.values()], [...b.values()]);
  assert.throws(() => drawKnowPlaces(['x', 'x'], 240, seeded(1)));
  assert.throws(() => drawKnowPlaces(Array.from({ length: 241 }, (_, i) => `c${i}`), 240, seeded(1)));
});

test('full table: each slot sits at its place, everything else is padding, and the result passes checkTable', () => {
  const contacts = Array.from({ length: 50 }, (_, i) => `c${i}`);
  const places = drawKnowPlaces(contacts, 240, seeded(3));
  const slots = new Map(contacts.map((c, i) => [c, Uint8Array.from({ length: 32 }, (_, j) => (i * 31 + j * 17 + 1) & 0xff)]));
  const t = decodeKnowTable(buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240, slots, places, writes: () => 0 }));
  checkTable(t.places);
  for (const [c, slot] of slots) assert.deepEqual(t.places.slice(places.get(c)! * 32, places.get(c)! * 32 + 32), slot);
  const free = [...Array(240).keys()].find((p) => ![...places.values()].includes(p))!;
  assert.deepEqual(t.places.slice(free * 32, free * 32 + 32), knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: free, writes: 0 }));
});

test('full table: a written-again place gets a new padding value (write count), a slot without a place and two slots at one place are refused', () => {
  const one = (w: number) => decodeKnowTable(buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240, slots: new Map(), places: new Map(), writes: () => w })).places.slice(0, 32);
  assert.notDeepEqual(one(0), one(1));
  const s = new Uint8Array(32).fill(1);
  assert.throws(() => buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240, slots: new Map([['a', s]]), places: new Map(), writes: () => 0 }));
  assert.throws(() => buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240, slots: new Map([['a', s], ['b', new Uint8Array(32).fill(2)]]), places: new Map([['a', 1], ['b', 1]]), writes: () => 0 }));
});

test('source pin: no randomness, clock, network, store or carrier in the module', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/trust/know-tables.ts'), 'utf8').replace(/\/\/.*$/gm, '');
  for (const bad of ['Math.random', 'getRandomValues', 'Date', 'fetch', 'carrier', '-store', 'indexedDB']) assert.ok(!src.includes(bad), bad);
});

test('full table: two contacts with equal slot bytes make a table checkTable refuses, so nothing is built', () => {
  const s = new Uint8Array(32).fill(7);
  assert.throws(() => buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 240, slots: new Map([['a', s], ['b', s.slice()]]), places: new Map([['a', 1], ['b', 2]]), writes: () => 0 }));
});

// The sender's state for one viewer: the write count of every place, kept in the same record as the place map.
const ANN = knowPlaceKey('know', 'a1'.repeat(32));
const BO = knowPlaceKey('know', 'b2'.repeat(32));
const SLOT = new Uint8Array(32).fill(9);

function annAt5(): ReturnType<typeof newKnowViewerState> {
  return newKnowViewerState(ED, 240, new Map([[ANN, 5], [BO, 17]]));
}

function hideShowHide(start: ReturnType<typeof newKnowViewerState>) {
  const w = (state: typeof start, slot: Uint8Array | null) => writeKnowPlace({ state, padKey: KEY, viewerFp: VIEWER, place: 5, slot });
  const h1 = w(start, null);
  const s1 = w(h1.state, SLOT);
  const h2 = w(s1.state, null);
  return { h1, s1, h2 };
}

test('viewer state: hide, show, hide gives a NEW padding each time; the count is raised for slots too', () => {
  const { h1, s1, h2 } = hideShowHide(annAt5());
  assert.deepEqual(s1.bytes, SLOT);
  assert.notDeepEqual(h1.bytes, h2.bytes);
  assert.deepEqual(h1.bytes, knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 5, writes: 1 }));
  assert.deepEqual(h2.bytes, knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 5, writes: 3 }));
  // The FULL's padding at a place is write 0, so no later padding repeats it.
  const full0 = knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 5, writes: 0 });
  assert.notDeepEqual(h1.bytes, full0);
  assert.deepEqual([h1.state.writes[5], s1.state.writes[5], h2.state.writes[5]], [1, 2, 3]);
  assert.equal(h2.state.writes[17], 0);
});

test('viewer state: after a reload the count goes on where it was, so the next padding is new again', () => {
  const { h1, h2 } = hideShowHide(annAt5());
  const back = decodeKnowViewerState(encodeKnowViewerState(h2.state));
  assert.equal(back.writes[5], 3);
  assert.deepEqual(back.edition, ED);
  assert.deepEqual([...back.places], [[ANN, 5], [BO, 17]]);
  const shown = writeKnowPlace({ state: back, padKey: KEY, viewerFp: VIEWER, place: 5, slot: SLOT });
  const hidden = writeKnowPlace({ state: shown.state, padKey: KEY, viewerFp: VIEWER, place: 5, slot: null });
  assert.equal(hidden.state.writes[5], 5);
  for (const seen of [h1.bytes, h2.bytes]) assert.notDeepEqual(hidden.bytes, seen);
});

test('viewer state: the byte form round-trips for every size, with counts and a seeded place map', () => {
  for (const size of KNOW_TABLE_SIZES) {
    const contacts = Array.from({ length: 40 }, (_, i) => knowPlaceKey('know', i.toString(16).padStart(2, '0').repeat(32)));
    let state = newKnowViewerState(ED, size, drawKnowPlaces(contacts, size, seeded(size)));
    for (let i = 0; i < 30; i++) state = writeKnowPlace({ state, padKey: KEY, viewerFp: VIEWER, place: (i * 37) % size, slot: null }).state;
    const back = decodeKnowViewerState(encodeKnowViewerState(state));
    assert.deepEqual(back.writes, state.writes);
    assert.deepEqual([...back.places], [...state.places]);
    assert.equal(back.size, size);
  }
});

test('viewer state: the state passed in is never changed, and a place outside or a short slot is refused', () => {
  const start = annAt5();
  const before = encodeKnowViewerState(start);
  hideShowHide(start);
  assert.deepEqual(encodeKnowViewerState(start), before);
  assert.throws(() => writeKnowPlace({ state: start, padKey: KEY, viewerFp: VIEWER, place: 240, slot: null }));
  assert.throws(() => writeKnowPlace({ state: start, padKey: KEY, viewerFp: VIEWER, place: 1, slot: new Uint8Array(31) }));
});

test('viewer state: at the largest count it throws instead of starting again from 0', () => {
  const start = annAt5();
  start.writes[5] = 0xffffffff;
  assert.throws(() => writeKnowPlace({ state: start, padKey: KEY, viewerFp: VIEWER, place: 5, slot: null }), /FULL/);
  assert.equal(start.writes[5], 0xffffffff);
});

test('viewer state: a record that does not fit is refused (version, length, size, a contact twice, a place outside)', () => {
  const good = encodeKnowViewerState(annAt5());
  const bad = (edit: (b: Uint8Array) => Uint8Array) => assert.throws(() => decodeKnowViewerState(edit(good.slice())));
  bad((b) => { b[0] = 2; return b; });
  bad((b) => b.subarray(0, b.length - 1));
  bad((b) => { b[17] = 0; b[18] = 241; return b; });
  bad((b) => { b.set(b.subarray(22, 54), 57); return b; });
  bad((b) => { b[54] = 0; b[55] = 240; return b; });
  assert.throws(() => newKnowViewerState(ED, 240, new Map([[ANN, 5], [BO, 5]])));
});

test('viewer state: the map is keyed by kind and contact; an unknown kind in a stored record is refused, never guessed', () => {
  const good = encodeKnowViewerState(annAt5());
  assert.equal(good[21], 1);
  for (const k of [0, 6, 255]) {
    const b = good.slice();
    b[21] = k;
    assert.throws(() => decodeKnowViewerState(b), /kind/);
  }
  // 2 to 5 are the leaving places, read back as themselves.
  for (const [k, kind] of [[2, 'know-leaving-1'], [5, 'know-leaving-4']] as const) {
    const b = good.slice();
    b[21] = k;
    const keys = [...decodeKnowViewerState(b).places.keys()];
    assert.ok(keys.includes(knowPlaceKey(kind, 'a1'.repeat(32))) && !keys.includes(ANN) && keys.includes(BO));
  }
  assert.throws(() => newKnowViewerState(ED, 240, new Map([['a1'.repeat(32), 5]])));
  assert.throws(() => newKnowViewerState(ED, 240, new Map([['trust:' + 'a1'.repeat(32), 5]])));
  assert.throws(() => knowPlaceKey('trust' as 'know', 'a1'.repeat(32)));
});

test('sizes: a reader takes 3,840 places; the sender never builds or keeps more than 1,920', () => {
  assert.deepEqual([...KNOW_TABLE_SIZES], [240, 480, 960, 1920]);
  assert.deepEqual([...KNOW_READ_TABLE_SIZES], [240, 480, 960, 1920, 3840]);
  const big = new Uint8Array(3840 * 32);
  for (let p = 0; p < 3840; p++) big.set(sha256(Uint8Array.of(p >> 8, p & 0xff)), p * 32);
  checkTable(big);
  const back = decodeKnowTable(encodeKnowTable({ edition: ED, places: big }));
  assert.deepEqual(back.places, big);
  assert.throws(() => decodeKnowTable(encodeKnowTable({ edition: ED, places: big }).subarray(0, 18 + 1920 * 32)));
  assert.throws(() => knowTableSizeFor(1921));
  assert.throws(() => buildKnowFull({ padKey: KEY, viewerFp: VIEWER, edition: ED, size: 3840, slots: new Map(), places: new Map(), writes: () => 0 }));
  assert.throws(() => drawKnowPlaces([], 3840, seeded(1)));
  assert.throws(() => newKnowViewerState(ED, 3840, new Map()));
  assert.throws(() => knowPadding({ padKey: KEY, viewerFp: VIEWER, edition: ED, place: 1920, writes: 0 }));
});

test('the digest of a table binds the places and the edition, and is of a table only', () => {
  const places = Uint8Array.from({ length: 240 * 32 }, (_, i) => (i * 5) & 0xff);
  const t = encodeKnowTable({ edition: ED, places });
  const d = knowTableDigest(t);
  assert.equal(d.length, 32);
  assert.deepEqual(knowTableDigest(t.slice()), d, 'the same bytes, the same digest');
  // Worked out by hand from the rule: SHA-256(lp(domain) | lp(table)), each length as 4 bytes big endian.
  const lp = (b: Uint8Array) => { const out = new Uint8Array(4 + b.length); new DataView(out.buffer).setUint32(0, b.length, false); out.set(b, 4); return out; };
  const domain = new TextEncoder().encode('svrnty:know-digest:v1');
  const whole = new Uint8Array([...lp(domain), ...lp(t)]);
  assert.equal(bytesToHex(d), bytesToHex(sha256(whole)));
  const onePlace = places.slice(); onePlace[32 * 7] ^= 1;
  assert.notDeepEqual(knowTableDigest(encodeKnowTable({ edition: ED, places: onePlace })), d, 'one place differs');
  assert.notDeepEqual(knowTableDigest(encodeKnowTable({ edition: new Uint8Array(16).fill(0x12), places })), d, 'another edition, the same places');
  assert.throws(() => knowTableDigest(t.slice(0, t.length - 1)), 'not a table: no digest');
  assert.throws(() => knowTableDigest(new Uint8Array(0)));
});
