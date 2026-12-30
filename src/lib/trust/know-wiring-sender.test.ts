import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { CarrierKeySets, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { KNOW_DIGEST_PERIOD_MS, decodeKnowTable, knowDigestDue, knowDigestOffset, knowTableDigest } from './know-tables';
import { applySmall } from './know-small';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter, readKnowLetter } from './know-letter';
import { createSealedKnowViewerStore, knowViewerSendRows, type KnowViewerLeaveDeps } from './know-viewer-store';
import { KNOW_ASK_ANSWERS_PER_DAY, cleanKnowRow, type KnowViewerRow } from './know-viewer-plan';
import { createKnowTies } from './know-ties';
import type { KnowTableStore } from './know-table-store';
import { KNOW_FEATURE, KNOW_FULL_FEATURE, KNOW_WIRED_TABLE_PLACES, createKnowAskBudget, createKnowSender, createKnowWiring, type KnowBookEntry, type KnowSenderDeps } from './know-wiring';

// X (me) has the viewer V and the contacts A, B, P. A and B are shown, P is linked and private.
const me = 'ab'.repeat(32), V = '10'.repeat(32), A = '2a'.repeat(32), B = '3b'.repeat(32), P = '4c'.repeat(32);
const keyOf = (peer: string) => new Uint8Array(createHash('sha256').update('K' + peer).digest());
const digest = (b: Uint8Array) => `${b.length}:${createHash('sha256').update(b).digest('hex')}`;
const rowIdOf = async (viewer: string) => createHmac('sha256', 'fixture').update(viewer).digest('hex');
const entry = (peer: string, over: Partial<KnowBookEntry> = {}): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible', ...over });
const slotFor = (contact: string, viewer = V) => myKnowSlot({ K: keyOf(contact), myFp: me, peerFp: contact, viewerFp: viewer });

/** Whether `table` (one byte form) holds `slot` at any place. */
function holds(table: Uint8Array, slot: Uint8Array): boolean {
  const { places } = decodeKnowTable(table);
  for (let o = 0; o < places.length; o += KNOW_SLOT_BYTES) if (Buffer.compare(places.subarray(o, o + KNOW_SLOT_BYTES), slot) === 0) return true;
  return false;
}

async function world() {
  const rows = new Map<string, string>();
  const secret = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const encode = (s: string) => new TextEncoder().encode(s);
  const sealer = {
    async seal(aad: string, value: unknown) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad: string, blob: string) {
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad) }, secret, bytes.subarray(12));
      return JSON.parse(new TextDecoder().decode(plain));
    },
  };
  const kv = {
    async get(key: string) { return rows.get(key); },
    async swap(key: string, expected: string | undefined, next: string | undefined) {
      if (rows.get(key) !== expected) return false;
      if (next === undefined) rows.delete(key); else rows.set(key, next);
      return true;
    },
    async keys(prefix: string) { return [...rows.keys()].filter((k) => k.startsWith(prefix)); },
  };
  const viewers = createSealedKnowViewerStore({ owner: me, rowIdOf, kv, sealer });
  const leave: KnowViewerLeaveDeps = {
    owner: me, rowIdOf, keys: (p) => kv.keys(p), sealer, unlocked: () => true,
    get: async (key) => (rows.has(key) ? { value: rows.get(key) } : undefined),
  };
  // The store's commit, in memory: every pin must still hold, then every write lands.
  async function sendRows(viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>): Promise<KnowViewerRow | null> {
    for (let i = 0; i < 8; i++) {
      const s = await knowViewerSendRows(leave, viewer, decide);
      if (!s.pins.every((pin) => (pin.row === null ? !rows.has(pin.key) : rows.get(pin.key) === pin.row.value))) continue;
      for (const w of s.writes) { if (w.blob === undefined) rows.delete(w.key); else rows.set(w.key, w.blob); }
      if (!s.wiped) return s.row;
    }
    throw new Error('a send kept losing');
  }
  const book = new Map<string, KnowBookEntry>([[V, entry(V)], [A, entry(A)], [B, entry(B)], [P, entry(P, { visibility: 'hidden' })]]);
  const sets = new Map<string, CarrierKeySets | null | 'unreadable'>();
  const sent: CarrierOutgoing[] = [];
  const cuts: Array<[string, readonly string[]]> = [];
  const unread: Array<[string, readonly string[]]> = [];
  const clock = { now: 5_000_000 };
  const state = { bookFails: false, field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false, onSend: null as null | ((out: CarrierOutgoing) => void | Promise<void>) };
  let n = 0;
  const random = {
    bytes: (len: number) => new Uint8Array(createHash('sha512').update(`r${++n}`).digest().subarray(0, len)),
    index: (k: number) => createHash('sha256').update(`i${++n}`).digest().readUInt32BE(0) % k,
  };
  const deps: KnowSenderDeps = {
    me,
    carrier: { async send(out) { if (state.onSend) await state.onSend(out); sent.push(out); return { seq: BigInt(sent.length) }; } },
    book: async () => { if (state.bookFails) throw new Error('the book is locked'); return [...book.values()]; },
    keySets: async (peer) => {
      const s = sets.get(peer);
      if (s === 'unreadable') throw new Error('unreadable');
      return s === undefined ? { current: { key: keyOf(peer), passId: 'p' }, others: [] } : s;
    },
    // The periodic check's own-key port: the same stored sets, read outside any plan (in the app, the guarded reader).
    digestKeySets: async (viewer) => {
      const s = sets.get(viewer);
      if (s === 'unreadable') throw new Error('unreadable');
      return s === undefined ? { current: { key: keyOf(viewer), passId: 'p' }, others: [] } : s;
    },
    sendRows,
    readRow: async (viewer) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; },
    clear: (viewer, batchId) => viewers.clear(viewer, batchId),
    trustField: async () => ({ field: state.field, isBreak: state.isBreak }),
    random,
    now: () => clock.now,
    onCut: (viewer, cut) => { cuts.push([viewer, cut]); },
    onUnreadable: (viewer, contacts) => { unread.push([viewer, contacts]); },
  };
  const sender = createKnowSender(deps);
  const rowOf = async (viewer: string) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; };
  /** The viewer's table after every letter sent so far, as its own app would hold it. */
  function viewerTable(): Uint8Array {
    let held: Uint8Array | null = null;
    for (const out of sent.filter((o) => o.peer === V)) {
      if (out.feature === KNOW_FULL_FEATURE) { held = out.body; continue; }
      const read = readKnowLetter(out.body);
      assert.equal(read.state, 'read');
      if (read.state === 'read' && read.part.kind === 'small') {
        const r = applySmall(held!, read.part.bytes);
        assert.equal(r.state, 'applied');
        if (r.state === 'applied') held = r.table;
      }
    }
    return held!;
  }
  return { rows, book, sets, sent, cuts, unread, clock, state, sender, rowOf, viewerTable, deps, viewers };
}

test('who is in a table: linked, not blocked, not latched and shown, every one of the four; a private contact is in nobody\'s table', async () => {
  const w = await world();
  for (const p of ['50', '51', '52', '53'].map((x) => x.repeat(32))) w.book.set(p, entry(p));
  const [blocked, latched, unlinked, unread] = ['50', '51', '52', '53'].map((x) => x.repeat(32));
  w.book.set(blocked, entry(blocked, { blocked: true }));
  w.book.set(latched, entry(latched, { latched: true }));
  w.book.set(unlinked, entry(unlinked, { linked: false }));
  w.book.set(unread, entry(unread, { visibility: 'unreadable' }));
  await w.sender.run(V);
  assert.equal(w.sent.length, 1);
  const [first] = w.sent;
  assert.deepEqual([first.peer, first.kind, first.feature, first.breakKind], [V, 'bulk', KNOW_FULL_FEATURE, true]);
  assert.equal(decodeKnowTable(first.body).places.length, KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
  for (const shown of [A, B]) assert.ok(holds(first.body, slotFor(shown)), 'a shown contact has its slot');
  assert.ok(!holds(first.body, slotFor(P)), 'a private contact is in nobody\'s table');
  for (const hidden of [blocked, latched, unlinked, unread]) assert.ok(!holds(first.body, slotFor(hidden)), 'linked alone is never enough');
  const row = await w.rowOf(V);
  assert.ok(row && row.pending.length === 0, 'the letter is cleared once the carrier has it');
  assert.equal(first.ref, w.sent[0].ref);
  assert.match(first.ref ?? '', /^[0-9a-f]{32}$/);
});

test('who gets a letter: a viewer who is blocked, latched or not linked gets no row and no letter', async () => {
  for (const over of [{ blocked: true }, { latched: true }, { linked: false }] as Partial<KnowBookEntry>[]) {
    const w = await world();
    w.book.set(V, entry(V, over));
    await w.sender.run(V);
    assert.equal(w.sent.length, 0, JSON.stringify(over));
    assert.equal(await w.rowOf(V), null);
  }
  // Shown first, then blocked: the row goes and nothing more is sent.
  const w = await world();
  await w.sender.run(V);
  w.book.set(V, entry(V, { blocked: true }));
  await w.sender.run(V);
  assert.equal(w.sent.length, 1);
  assert.equal(await w.rowOf(V), null);
});

/** No place of `table` holds the slot of any of `contacts`. */
const holdsNone = (table: Uint8Array, contacts: string[]) => contacts.every((c) => !holds(table, slotFor(c)));

test('who is shown a table: a private viewer still gets the letter, with padding only, in the same classes as everybody', async () => {
  for (const visibility of ['hidden', 'unreadable'] as const) {
    const w = await world();
    w.book.set(V, entry(V, { visibility }));
    await w.sender.run(V);
    assert.equal(w.sent.length, 1, visibility);
    assert.deepEqual([w.sent[0].kind, w.sent[0].feature], ['bulk', KNOW_FULL_FEATURE]);
    assert.equal(decodeKnowTable(w.sent[0].body).places.length, KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
    assert.ok(holdsNone(w.sent[0].body, [A, B, P]), `${visibility}: no slot of anybody`);
    // The Trust field still reaches them: a change goes as a letter of the letter class.
    w.state.field = new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(6);
    await w.sender.run(V);
    assert.equal(w.sent.length, 2);
    assert.deepEqual([w.sent[1].kind, w.sent[1].feature], ['letter', KNOW_FEATURE]);
    const read = readKnowLetter(w.sent[1].body);
    assert.ok(read.state === 'read' && read.field[0] === 6 && read.part.kind === 'field-only');
  }
});

test('shown, then private: the letter that empties what the viewer holds goes at that change, as a break letter; shown again, the slots are back', async () => {
  const w = await world();
  await w.sender.run(V);
  assert.ok(holds(w.viewerTable(), slotFor(A)) && holds(w.viewerTable(), slotFor(B)));
  w.book.set(V, entry(V, { visibility: 'hidden' }));
  await w.sender.run(V);
  assert.equal(w.sent.length, 2, 'a letter at that change');
  assert.deepEqual([w.sent[1].kind, w.sent[1].feature, w.sent[1].breakKind], ['letter', KNOW_FEATURE, true]);
  assert.ok(holdsNone(w.viewerTable(), [A, B, P]), 'the viewer holds no tie of mine');
  w.book.set(V, entry(V));
  await w.sender.run(V);
  assert.equal(w.sent.length, 3);
  assert.ok(holds(w.viewerTable(), slotFor(A)) && holds(w.viewerTable(), slotFor(B)) && !holds(w.viewerTable(), slotFor(P)));
});

test('made private while a letter waits: the waiting letter goes, and the emptying one follows in the same run', async () => {
  const w = await world();
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await w.sender.run(V);
  w.book.set(A, entry(A));
  w.state.onSend = (out) => { if (out.kind === 'letter') { w.state.onSend = null; w.book.set(V, entry(V, { visibility: 'hidden' })); } };
  await w.sender.run(V);
  assert.equal(w.sent.length, 3);
  assert.deepEqual(w.sent.slice(1).map((s) => [s.kind, s.breakKind]), [['letter', false], ['letter', true]]);
  assert.ok(holdsNone(w.viewerTable(), [A, B, P]));
});

test('a run says how it ended: waiting is false when the plan had no more letter, true when it stopped at its round limit', async () => {
  const w = await world();
  assert.deepEqual(await w.sender.run(V), { waiting: false }, 'the first table went and nothing waits');
  // Every letter that leaves flips A's setting, so every plan after it has one more letter: the run stops at its round limit.
  let hidden = false;
  w.state.onSend = () => { hidden = !hidden; w.book.set(A, entry(A, hidden ? { visibility: 'hidden' } : {})); };
  hidden = true;
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  const before = w.sent.length;
  assert.deepEqual(await w.sender.run(V), { waiting: true });
  assert.equal(w.sent.length - before, 8, 'eight rounds, one letter each');
  // Control: the flipping stops; the next run sends what is still owed and ends with nothing waiting.
  w.state.onSend = null;
  assert.deepEqual(await w.sender.run(V), { waiting: false });
});

test('no pair key for the viewer: nothing is computed and nothing is sent', async () => {
  for (const none of [null, { current: null, others: [{ key: keyOf(V), state: 'waiting' as const, passId: 'w' }] }]) {
    const w = await world();
    w.sets.set(V, none);
    await w.sender.run(V);
    assert.equal(w.sent.length, 0);
    assert.equal(await w.rowOf(V), null);
  }
});

test('a hide goes as a break letter in the letter class, a show as an ordinary one, and nothing goes when nothing changed', async () => {
  const w = await world();
  await w.sender.run(V);
  await w.sender.run(V);
  assert.equal(w.sent.length, 1, 'nothing changed: no letter');
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await w.sender.run(V);
  assert.equal(w.sent.length, 2);
  assert.deepEqual([w.sent[1].kind, w.sent[1].feature, w.sent[1].breakKind], ['letter', KNOW_FEATURE, true]);
  assert.ok(!holds(w.viewerTable(), slotFor(A)) && holds(w.viewerTable(), slotFor(B)));
  w.book.set(A, entry(A));
  await w.sender.run(V);
  assert.deepEqual([w.sent[2].kind, w.sent[2].feature, w.sent[2].breakKind], ['letter', KNOW_FEATURE, false]);
  assert.ok(holds(w.viewerTable(), slotFor(A)));
  assert.equal(new Set(w.sent.map((s) => s.ref)).size, 3, 'every letter has its own ref');
});

test('a key list that cannot be read keeps the contact\'s place; it is never read as no sets', async () => {
  const w = await world();
  await w.sender.run(V);
  w.sets.set(A, 'unreadable');
  await w.sender.run(V);
  assert.equal(w.sent.length, 1, 'no letter: the place is kept');
  assert.ok(holds(w.viewerTable(), slotFor(A)));
});

test('a stop between the store and the carrier, nothing changed meanwhile: the stored bytes go again, never a new plan over them', async () => {
  const w = await world();
  let fail = true;
  w.state.onSend = () => { if (fail) throw new Error('stopped'); };
  await assert.rejects(w.sender.run(V), /stopped/);
  const waiting = await w.rowOf(V);
  assert.equal(waiting?.pending.length, 1);
  fail = false;
  await w.sender.run(V);
  assert.equal(w.sent.length, 1);
  assert.equal(digest(w.sent[0].body), digest(waiting!.pending[0].bytes), 'the same bytes');
  assert.equal(w.sent[0].ref, waiting!.pending[0].batchId, 'under the same id');
  assert.equal((await w.rowOf(V))?.pending.length, 0);
});

test('a stop between the store and the carrier, a contact hidden meanwhile: the stored table is dropped and a whole table without them goes', async () => {
  // This rule changed: the stored letter used to go first and still held the contact hidden meanwhile, the hide behind it.
  const w = await world();
  let fail = true;
  w.state.onSend = () => { if (fail) throw new Error('stopped'); };
  await assert.rejects(w.sender.run(V), /stopped/);
  const waiting = await w.rowOf(V);
  assert.equal(waiting?.pending.length, 1);
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  fail = false;
  await w.sender.run(V);
  assert.ok(w.sent.every((o) => !holds(o.body, slotFor(A))), 'no letter that left holds the contact hidden meanwhile');
  assert.ok(w.sent.every((o) => o.ref !== waiting!.pending[0].batchId), 'the stored letter did not go');
  assert.deepEqual([w.sent.at(-1)!.kind, w.sent.at(-1)!.breakKind], ['bulk', true], 'a whole table goes, as a hide');
  assert.ok(!holds(w.viewerTable(), slotFor(A)));
  assert.equal((await w.rowOf(V))?.pending.length, 0);
});

test('a hide while a letter waits: two letters reach the carrier in one run, in order, the second a break letter without the slot', async () => {
  const w = await world();
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await w.sender.run(V);
  w.book.set(A, entry(A));
  // The letter that adds A is stored; the owner hides A again before the carrier has it.
  w.state.onSend = (out) => { if (out.kind === 'letter') { w.state.onSend = null; w.book.set(A, entry(A, { visibility: 'hidden' })); } };
  await w.sender.run(V);
  assert.equal(w.sent.length, 3, 'the adding letter and the hide, with no further nudge');
  assert.deepEqual(w.sent.slice(1).map((s) => [s.kind, s.breakKind]), [['letter', false], ['letter', true]]);
  assert.ok(!holds(w.viewerTable(), slotFor(A)));
});

test('an ASK is answered with a FULL at most three times a day', async () => {
  const w = await world();
  await w.sender.run(V);
  for (let i = 0; i < KNOW_ASK_ANSWERS_PER_DAY + 1; i++) await w.sender.run(V, { ask: true });
  assert.equal(w.sent.length, 1 + KNOW_ASK_ANSWERS_PER_DAY);
  assert.ok(w.sent.slice(1).every((s) => s.kind === 'bulk' && s.feature === KNOW_FULL_FEATURE));
  w.clock.now += 24 * 60 * 60 * 1000;
  await w.sender.run(V);
  assert.equal(w.sent.length, 2 + KNOW_ASK_ANSWERS_PER_DAY, 'the owed ASK is answered when the day allows');
});

test('more shown contacts than the table holds: the same ones are left out at every plan and the owner is told', async () => {
  const w = await world();
  const many = Array.from({ length: KNOW_WIRED_TABLE_PLACES + 3 }, (_, i) => createHash('sha256').update(`c${i}`).digest('hex'));
  w.book.clear();
  w.book.set(V, entry(V));
  for (const p of many) w.book.set(p, entry(p));
  await w.sender.run(V);
  const left = [...many].sort().slice(KNOW_WIRED_TABLE_PLACES);
  assert.equal(w.sent.length, 1);
  assert.equal(decodeKnowTable(w.sent[0].body).places.length, KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
  // Every plan reports who is left out (the run plans once more after its letter went): the same people each time.
  assert.ok(w.cuts.length >= 1);
  for (const cut of w.cuts) assert.deepEqual(cut, [V, left]);
  for (const p of left) assert.ok(!holds(w.sent[0].body, slotFor(p)));
  assert.ok(holds(w.sent[0].body, slotFor([...many].sort()[0])));
  await w.sender.run(V);
  assert.equal(w.sent.length, 1, 'nothing changes hands at the next plan');
});

test('runs for one viewer never overlap: a nudge during a run makes it go once more', async () => {
  const w = await world();
  let inside = 0, most = 0;
  w.state.onSend = async () => { inside++; most = Math.max(most, inside); await new Promise((r) => setTimeout(r, 5)); inside--; };
  const first = w.sender.run(V);
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  const second = w.sender.run(V);
  await Promise.all([first, second]);
  assert.equal(most, 1);
  assert.ok(!holds(w.viewerTable(), slotFor(A)));
});

test('both halves in one step: the ack listener is registered first, and a row reset starts the viewer again with a FULL', async () => {
  const w = await world();
  const order: string[] = [];
  const resets: Array<(peer: string) => Promise<void>> = [];
  const noTable = { rowOf: async () => null } as unknown as KnowTableStore; // nobody has a received row here
  createKnowWiring({
    ...w.deps,
    carrier: {
      send: w.deps.carrier.send,
      onPhoneAcked() { order.push('acked'); },
      onDeliver(feature) { order.push(feature); },
      onRowReset(handler) { order.push('reset'); resets.push(handler); },
    },
    tables: noTable,
    ties: createKnowTies(),
    latched: async () => false,
    onTrustField: async () => {},
    budget: createKnowAskBudget(),
    newRef: () => 'r',
    forgetRow: (viewer) => w.viewers.forget(viewer),
  });
  assert.equal(order[0], 'acked', 'before anything can be sent with a ref');
  assert.deepEqual(order.slice(1).sort(), [KNOW_FEATURE, KNOW_FULL_FEATURE, 'reset', 'reset'].sort());
  await w.sender.run(V);
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  for (const reset of resets) await reset(V);
  // The reset starts the run and returns (it is reported inside a send, and the run must not wait for that send): wait for the FULL.
  for (let i = 0; i < 100 && w.sent.length < 2; i++) await new Promise<void>((r) => { setTimeout(r, 1); });
  assert.equal(w.sent.length, 2);
  assert.deepEqual([w.sent[1].kind, w.sent[1].feature], ['bulk', KNOW_FULL_FEATURE], 'a FULL from the book as it is, not a SMALL over a row the viewer may not hold');
  assert.ok(!holds(w.sent[1].body, slotFor(A)) && holds(w.sent[1].body, slotFor(B)));
});

test('a book that cannot be read at all plans nothing: no letter and no emptying for anybody, and the rows stay as they are', async () => {
  const w = await world();
  for (const viewer of [V, A, B]) await w.sender.run(viewer);
  const letters = w.sent.length;
  const before = [...w.rows];
  w.state.bookFails = true; // locked, not opened yet, or a storage fault: not "every setting is unreadable"
  for (const viewer of [V, A, B]) await assert.rejects(w.sender.run(viewer), /locked/);
  assert.equal(w.sent.length, letters);
  assert.deepEqual([...w.rows], before);
  w.state.bookFails = false;
  for (const viewer of [V, A, B]) await w.sender.run(viewer);
  assert.equal(w.sent.length, letters, 'and nothing changed meanwhile');
});

test('one contact whose setting cannot be understood counts as hidden: that viewer gets the emptying letter, the others get that contact taken out, and the owner is told', async () => {
  const w = await world();
  for (const viewer of [V, A]) await w.sender.run(viewer);
  const before = w.sent.length;
  w.book.set(V, entry(V, { visibility: 'unreadable' }));
  await w.sender.run(V);
  assert.equal(w.sent.length, before + 1);
  assert.deepEqual([w.sent[before].peer, w.sent[before].kind, w.sent[before].breakKind], [V, 'letter', true]);
  assert.ok(holdsNone(w.viewerTable(), [A, B, P]));
  // Told at every plan (a run plans again after a clear), like a cut: the owner's app keeps the last word, not a count.
  assert.ok(w.unread.length >= 1);
  for (const told of w.unread) assert.deepEqual(told, [V, [V]]);
  // B's setting reads fine, and B's own table changes only by V leaving it: one letter to A, none about B.
  await w.sender.run(A);
  assert.equal(w.sent.length, before + 2);
  assert.deepEqual([w.sent[before + 1].peer, w.sent[before + 1].kind, w.sent[before + 1].breakKind], [A, 'letter', true]);
  await w.sender.run(A);
  assert.equal(w.sent.length, before + 2);
});

// The periodic check, the sender's side. V's instants are k x period + offset; a window (o - 1, o] holds the instant k = 0.
const kindOf = (out: CarrierOutgoing) => out.body[0];
function windows() {
  const o = knowDigestOffset(keyOf(V), me, V);
  return { due: { since: o - 1, now: o }, notDue: { since: o, now: o + 1 } };
}

test('DS1 a due viewer with nothing else to send gets one digest letter: its Trust field and the digest of the table it holds; not due, nothing', async () => {
  const w = await world();
  await w.sender.run(V);
  const before = w.sent.length;
  const { due, notDue } = windows();
  assert.equal(await w.sender.digestDue(V, notDue), false);
  await w.sender.run(V, { digest: notDue });
  assert.equal(w.sent.length, before);
  assert.equal(await w.sender.digestDue(V, due), true);
  await w.sender.run(V, { digest: due });
  const fresh = w.sent.slice(before);
  assert.equal(fresh.length, 1);
  assert.equal(kindOf(fresh[0]), 4);
  assert.equal(fresh[0].feature, KNOW_FEATURE);
  assert.equal(fresh[0].breakKind, false);
  const read = readKnowLetter(fresh[0].body);
  assert.ok(read.state === 'read' && read.part.kind === 'digest');
  if (read.state === 'read' && read.part.kind === 'digest') {
    assert.equal(digest(read.part.digest), digest(knowTableDigest(w.viewerTable())));
    assert.equal(digest(read.field), digest(w.state.field));
  }
  assert.equal((await w.rowOf(V))?.pending.length, 0);
});

test('DS2 a viewer who gets a SMALL at that run gets no digest: the SMALL ends in the hash of the table it leads to', async () => {
  const w = await world();
  await w.sender.run(V);
  const before = w.sent.length;
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await w.sender.run(V, { digest: windows().due });
  assert.deepEqual(w.sent.slice(before).map(kindOf), [1]);
});

test('DS3 a field-only letter checks nothing, so the digest still goes after it, carrying the same field', async () => {
  const w = await world();
  await w.sender.run(V);
  const before = w.sent.length;
  w.state.field = new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(7);
  await w.sender.run(V, { digest: windows().due });
  const fresh = w.sent.slice(before);
  assert.deepEqual(fresh.map(kindOf), [3, 4]);
  const read = readKnowLetter(fresh[1].body);
  assert.ok(read.state === 'read' && read.field.every((b) => b === 7));
});

test('DS4 a lost withdrawal: the letter that emptied the table never arrived; the next round\'s digest is of the EMPTY table, so the viewer\'s check fails and it asks', async () => {
  const w = await world();
  await w.sender.run(V);
  const held = w.viewerTable(); // what V holds: A and B shown
  assert.ok(holds(held, slotFor(A)) && holds(held, slotFor(B)));
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await w.sender.run(V);
  const emptied = w.viewerTable();
  assert.ok(!holds(emptied, slotFor(A)) && !holds(emptied, slotFor(B)));
  w.sent.splice(1); // the emptying letter is lost on the way: V still holds A and B
  await w.sender.run(V, { digest: windows().due });
  const last = w.sent[w.sent.length - 1];
  assert.equal(kindOf(last), 4);
  const read = readKnowLetter(last.body);
  assert.ok(read.state === 'read' && read.part.kind === 'digest');
  if (read.state === 'read' && read.part.kind === 'digest') {
    assert.equal(digest(read.part.digest), digest(knowTableDigest(emptied)));
    assert.notEqual(digest(read.part.digest), digest(knowTableDigest(held))); // the reader's DG2: that table goes and one ASK goes
  }
});

test('DS5 no pair key for the viewer: the check THROWS (the round keeps that window) and nothing is sent; a FULL that waits (first letter) takes no digest beside it', async () => {
  const w = await world();
  w.sets.set(V, null);
  await assert.rejects(w.sender.digestDue(V, windows().due), /no usable key/, 'no usable key throws: a false would pass the window');
  await w.sender.run(V, { digest: windows().due });
  assert.equal(w.sent.length, 0);
  const v = await world();
  await v.sender.run(V, { digest: windows().due });
  assert.equal(v.sent.length, 1);
  assert.equal(v.sent[0].feature, KNOW_FULL_FEATURE);
});

test('DS6 the offset is a keyed hash under the pair key: the same two fingerprints with another pair key give another offset', () => {
  const k1 = new Uint8Array(32).fill(1), k2 = new Uint8Array(32).fill(2);
  const a = knowDigestOffset(k1, me, V), b = knowDigestOffset(k2, me, V);
  assert.notEqual(a, b);
  assert.ok(a >= 0 && a < KNOW_DIGEST_PERIOD_MS && b >= 0 && b < KNOW_DIGEST_PERIOD_MS);
  assert.equal(knowDigestOffset(k1, me, V), a);
  // Due: one answer however many instants lie in the window; none in a window that holds none; none when the window runs backwards.
  assert.equal(knowDigestDue(a, a - 1 - 30 * KNOW_DIGEST_PERIOD_MS, a), true);
  assert.equal(knowDigestDue(a, a, a + KNOW_DIGEST_PERIOD_MS - 1), false);
  assert.equal(knowDigestDue(a, a + 5, a - 5), false);
});

test('DS7 a waiting digest letter becomes a field-only letter when the cleaning takes somebody out of that row (cleanKnowRow, by name)', async () => {
  const w = await world();
  await w.sender.run(V);
  const row = (await w.rowOf(V))!;
  const field = new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(9);
  const waiting = { batchId: 'b1', carrierClass: 'letter' as const, bytes: packKnowLetter({ kind: 4, field, digest: knowTableDigest(row.table) }), breakKind: false };
  const r = cleanKnowRow({ ...row, pending: [waiting] }, [{ person: A, at: 2 }], 1);
  assert.equal(r.took, true);
  assert.equal(r.row.pending.length, 1);
  assert.equal(r.row.pending[0].batchId, 'b1');
  const read = readKnowLetter(r.row.pending[0].bytes);
  assert.ok(read.state === 'read' && read.part.kind === 'field-only' && read.field.every((b) => b === 9));
  assert.equal(r.row.fullOwed, true);
});
