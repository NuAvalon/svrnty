import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { CarrierIncoming, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { createSealedKnowTableStore, KnowTableError, type KnowTableStore } from './know-table-store';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { createKnowTies } from './know-ties';
import { decodeKnowTable, encodeKnowTable, knowTableDigest } from './know-tables';
import { buildSmall } from './know-small';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter } from './know-letter';
import { KNOW_ASKS_PER_DAY, KNOW_FEATURE, KNOW_FULL_FEATURE, KNOW_WIRED_TABLE_PLACES, createKnowAskBudget, createKnowReceiver } from './know-wiring';

// Y (me) receives tables from A and B. A and B each show the other to Y: one tie, A - B.
const me = 'ab'.repeat(32), A = '12'.repeat(32), B = 'fe'.repeat(32), C = '77'.repeat(32);
const K = new Uint8Array(32).fill(7);
const rowIdOf = async (contact: string) => createHmac('sha256', 'fixture').update(contact).digest('hex');
const digest = (b: Uint8Array | null) => (b === null ? 'none' : `${b.length}:${createHash('sha256').update(b).digest('hex')}`);
const field = (n = 0) => new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(n);

/** A place that holds no slot: its first and last bytes differ from every other place's, as padding does. */
const pad = (i: number, fill = 0) => {
  const bytes = new Uint8Array(KNOW_SLOT_BYTES).fill(fill);
  for (const o of [0, 30]) bytes.set([i >> 8, i & 255], o);
  return bytes;
};
/** A table in its one byte form: padding everywhere, and `slot` (when given) at place 0. */
function table(edition: number, slot: Uint8Array | null, places = KNOW_WIRED_TABLE_PLACES, fill = 0): Uint8Array {
  const bytes = new Uint8Array(places * KNOW_SLOT_BYTES);
  for (let i = 0; i < places; i++) bytes.set(pad(i, fill), i * KNOW_SLOT_BYTES);
  if (slot) bytes.set(slot);
  return encodeKnowTable({ edition: new Uint8Array(16).fill(edition), places: bytes });
}
const slotOf = (from: string, to: string) => myKnowSlot({ K, myFp: from, peerFp: to, viewerFp: me });
/** A SMALL that overwrites place 0 of `before` with `bytes` (a hide when they are padding). */
const small = (before: Uint8Array, bytes: Uint8Array, f = field()) => {
  const s = buildSmall(before, [[0, bytes]]);
  return { letter: packKnowLetter({ kind: 1, field: f, small: s.bytes }), after: s.after };
};
const hideOf = (before: Uint8Array) => small(before, pad(9999, 0x55));

async function world(opts: { latched?: (peer: string) => Promise<boolean> } = {}) {
  const rows = new Map<string, string>();
  const kv = {
    async get(key: string) { return rows.get(key); },
    async swap(key: string, expected: string | undefined, next: string | undefined) {
      if (rows.get(key) !== expected) return false;
      if (next === undefined) rows.delete(key); else rows.set(key, next);
      return true;
    },
    async keys() { return [...rows.keys()]; },
  };
  const secret = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const encode = (s: string) => new TextEncoder().encode(s);
  const lock = { locked: false };
  const sealer = {
    async seal(aad: string, value: unknown) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad: string, blob: string) {
      if (lock.locked) throw new Error('locked');
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad) }, secret, bytes.subarray(12));
      return JSON.parse(new TextDecoder().decode(plain));
    },
  };
  const tables: KnowTableStore = createSealedKnowTableStore({ owner: me, kv, sealer, rowIdOf, unlocked: () => !lock.locked });
  const ties = createKnowTies();
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  const resets: Array<(peer: string) => Promise<void>> = [];
  const sent: CarrierOutgoing[] = [];
  const fields: Array<[string, number]> = [];
  const asked: string[] = [];
  const clock = { now: 1_000_000 };
  let refs = 0;
  const deps = {
    carrier: {
      onDeliver(feature: string, handler: (msg: CarrierIncoming) => Promise<void>) { handlers.set(feature, handler); },
      onRowReset(handler: (peer: string) => Promise<void>) { resets.push(handler); },
      async send(out: CarrierOutgoing) { sent.push(out); return { seq: BigInt(sent.length) }; },
    },
    tables,
    ties,
    latched: opts.latched ?? (async () => false),
    onTrustField: async (peer: string, f: Uint8Array) => { fields.push([peer, f[0]]); },
    onAsk: async (peer: string) => { asked.push(peer); },
    fieldFor: async () => field(3),
    budget: createKnowAskBudget(),
    now: () => clock.now,
    newRef: () => `ask-${++refs}`,
  };
  const receiver = createKnowReceiver(deps);
  const deliver = (feature: string, peer: string, seq: number, body: Uint8Array, era = 0) =>
    handlers.get(feature)!({ peer, era, seq: BigInt(seq), g: 0, cut: false, feature, body });
  const letter = (peer: string, seq: number, body: Uint8Array, era = 0) => deliver(KNOW_FEATURE, peer, seq, body, era);
  const full = (peer: string, seq: number, body: Uint8Array, era = 0) => deliver(KNOW_FULL_FEATURE, peer, seq, body, era);
  /** A and B linked, each with a table that shows the other to me: the tie A - B is lit. */
  async function lit() {
    for (const p of [A, B]) assert.equal(await receiver.openKnowRow(p), 'open');
    const a = table(1, slotOf(A, B)), b = table(2, slotOf(B, A));
    await full(A, 1, a);
    await full(B, 1, b);
    assert.deepEqual(ties.ties(), [[A, B]]);
    return { a, b };
  }
  return { rows, tables, ties, handlers, resets, sent, fields, asked, clock, deps, receiver, letter, full, lit, lock };
}

test('both handlers and the reset listener are registered in one step', async () => {
  const w = await world();
  assert.deepEqual([...w.handlers.keys()].sort(), [KNOW_FEATURE, KNOW_FULL_FEATURE].sort());
  assert.equal(w.resets.length, 1);
});

test('a contact without a row: no letter of either tag writes anything or is answered, and the Trust field still counts', async () => {
  const w = await world();
  const a = table(1, slotOf(A, B));
  await w.full(A, 1, a);
  await w.letter(A, 2, hideOf(a).letter);
  await w.letter(A, 3, packKnowLetter({ kind: 3, field: field(8) }));
  await w.letter(A, 4, new Uint8Array(5000)); // refused as a whole
  assert.equal(w.rows.size, 0);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 0, 'no ASK to somebody who is not in the book');
  assert.deepEqual(w.fields, [[A, 0], [A, 8]]);
});

test('a row is opened first and the latch read after: a Remove that lands meanwhile leaves no row and no tie', async () => {
  // The repair read the book while A was still in it; the Remove (latch, then forget) lands before the repair's open returns.
  let removed = false;
  const w = await world({ latched: async (peer) => peer === A && removed });
  const open = w.tables.open.bind(w.tables);
  w.tables.open = async (peer) => {
    removed = true;
    await w.receiver.forgetKnowPeer(A);
    return open(peer);
  };
  assert.equal(await w.receiver.openKnowRow(A), 'latched');
  assert.equal(w.rows.size, 0);
  await w.full(A, 1, table(1, slotOf(A, B)));
  assert.equal(w.rows.size, 0);
  assert.deepEqual(w.ties.tiesOf(A), []);
});

test('a FULL is stored under the proven sender and lights the tie; a SMALL of that edition is applied and a hide in it darkens the tie', async () => {
  const w = await world();
  const { a } = await w.lit();
  assert.equal(digest(await w.tables.tableOf(A)), digest(a));
  const hide = hideOf(a);
  await w.letter(A, 2, hide.letter);
  assert.equal(digest(await w.tables.tableOf(A)), digest(hide.after));
  assert.deepEqual(w.ties.ties(), []);
  // Shown again: the slot is back at its place.
  const show = small(hide.after, slotOf(A, B));
  await w.letter(A, 3, show.letter);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  assert.equal(w.sent.length, 0);
});

test('a letter that cannot be used, with a hide in it: the sender is dark, one ASK goes, and the answering FULL brings the table back', async () => {
  const cases: Array<[string, (a: Uint8Array) => Uint8Array]> = [
    ['another edition', () => hideOf(table(9, slotOf(A, B))).letter],
    ['a hash that differs', (a) => { const l = hideOf(a).letter; l[l.length - 1] ^= 1; return l; }],
    ['a refused SMALL', (a) => { const s = buildSmall(a, [[0, pad(9999)]]).bytes; s[16] = 0; return packKnowLetter({ kind: 1, field: field(), small: s }); }],
    ['an unusable part', () => { const l = packKnowLetter({ kind: 3, field: field() }); const out = new Uint8Array(l.length + 1); out.set(l); return out; }],
    ['a letter refused as a whole', () => new Uint8Array(4000)],
  ];
  for (const [name, bad] of cases) {
    const w = await world();
    const { a } = await w.lit();
    await w.letter(A, 2, bad(a));
    assert.deepEqual(w.ties.ties(), [], `${name}: the tie is dark`);
    assert.equal(await w.tables.tableOf(A), null, `${name}: the whole table is dropped`);
    assert.equal(w.rows.size, 2, `${name}: the row stays`);
    assert.equal(w.sent.length, 1, `${name}: one ASK`);
    const ask = w.sent[0];
    assert.deepEqual([ask.peer, ask.kind, ask.feature, ask.ref, ask.breakKind ?? false], [A, 'letter', KNOW_FEATURE, 'ask-1', false], name);
    assert.equal(digest(ask.body), digest(packKnowLetter({ kind: 2, field: field(3) })), `${name}: the ASK carries the field as last sent`);
    // Nothing more comes: it stays dark. Then the FULL that answers the ASK, with the contact hidden: stored, and still dark.
    const answer = table(5, null);
    await w.full(A, 3, answer);
    assert.equal(digest(await w.tables.tableOf(A)), digest(answer), `${name}: the table is back`);
    assert.deepEqual(w.ties.ties(), [], `${name}: the hidden tie stays dark`);
    assert.equal(w.sent.length, 1, name);
  }
});

test('the two tags are ordered by one position: a FULL handed over after the SMALL that followed it is not taken', async () => {
  for (const held of [true, false]) {
    const w = await world();
    for (const p of [A, B]) await w.receiver.openKnowRow(p);
    await w.full(B, 1, table(2, slotOf(B, A)));
    if (held) await w.full(A, 1, table(1, slotOf(A, B))); // edition 1; else no table held at all
    // X sent FULL (number 5, edition 4, with the tie) and then hid it in a SMALL of that edition (number 6). The FULL's handler was held up.
    const fullFive = table(4, slotOf(A, B));
    await w.letter(A, 6, hideOf(fullFive).letter);
    assert.equal(w.sent.length, 1, 'the SMALL fits no table held here: drop and ASK');
    await w.full(A, 5, fullFive);
    assert.equal(await w.tables.tableOf(A), null, `held=${held}: the late FULL is not taken`);
    assert.deepEqual(w.ties.ties(), [], `held=${held}: the hidden tie is dark`);
    await w.full(A, 7, table(6, null));
    assert.deepEqual(w.ties.ties(), [], `held=${held}: and dark after the ASK's FULL`);
    assert.equal(digest(await w.tables.tableOf(A)), digest(table(6, null)));
  }
});

test('a letter handed over twice changes nothing and asks nothing', async () => {
  const w = await world();
  const { a } = await w.lit();
  const hide = hideOf(a);
  await w.letter(A, 2, hide.letter);
  await w.letter(A, 2, hide.letter);
  assert.equal(digest(await w.tables.tableOf(A)), digest(hide.after));
  // A newer FULL stands; the SMALL before it is handed over once more (its handler had not returned): the table stays.
  const next = table(3, slotOf(A, B));
  await w.full(A, 3, next);
  await w.letter(A, 2, hide.letter);
  await w.full(A, 3, next);
  assert.equal(digest(await w.tables.tableOf(A)), digest(next));
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  assert.equal(w.sent.length, 0);
  assert.equal(w.fields.filter(([p]) => p === A).length, 3, 'the Trust field is handed on each time');
});

test('a damaged own table is dropped and asked for, and the handler does not throw', async () => {
  const w = await world();
  const { a } = await w.lit();
  const rowOf = w.tables.rowOf.bind(w.tables);
  w.tables.rowOf = async (peer) => { const row = await rowOf(peer); return row && row.table ? { ...row, table: row.table.slice(0, 100) } : row; };
  await w.letter(A, 2, hideOf(a).letter);
  assert.equal(await w.tables.tableOf(A), null);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 1);
});

test('a FULL that is not one table of the wired size is never stored: drop and ASK', async () => {
  for (const body of [table(4, slotOf(A, B), 480), table(4, slotOf(A, B)).slice(0, -1), new Uint8Array(0)]) {
    const w = await world();
    await w.lit();
    await w.full(A, 2, body);
    assert.equal(await w.tables.tableOf(A), null);
    assert.deepEqual(w.ties.ties(), []);
    assert.equal(w.sent.length, 1);
  }
});

test('an ASK and a field-only letter leave the table standing; an ASK reaches the sender half', async () => {
  const w = await world();
  const { a } = await w.lit();
  await w.letter(A, 2, packKnowLetter({ kind: 2, field: field(4) }));
  await w.letter(A, 3, packKnowLetter({ kind: 3, field: field(5) }));
  assert.deepEqual(w.asked, [A]);
  assert.deepEqual(w.fields.slice(-2), [[A, 4], [A, 5]]);
  assert.equal(digest(await w.tables.tableOf(A)), digest(a));
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  assert.equal(w.sent.length, 0);
});

test('at most three ASKs go to one sender in a day; one more is dropped and counted, and the next day asks again', async () => {
  const w = await world();
  await w.receiver.openKnowRow(A);
  for (let n = 1; n <= KNOW_ASKS_PER_DAY + 1; n++) await w.letter(A, n, hideOf(table(9, null)).letter);
  assert.equal(w.sent.length, KNOW_ASKS_PER_DAY);
  assert.equal(w.receiver.asksDropped(), 1);
  assert.deepEqual(w.sent.map((s) => s.ref), ['ask-1', 'ask-2', 'ask-3']);
  w.clock.now += 24 * 60 * 60 * 1000;
  await w.letter(A, 9, hideOf(table(9, null)).letter);
  assert.equal(w.sent.length, KNOW_ASKS_PER_DAY + 1);
});

test('a row reset: the table and the order go, an ASK goes, and a FULL with a lower number is stored', async () => {
  const w = await world();
  await w.lit();
  await w.full(A, 50, table(3, slotOf(A, B)), 4);
  await w.resets[0](A);
  assert.equal(await w.tables.tableOf(A), null);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 1);
  await w.full(A, 1, table(7, slotOf(A, B)), 0);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  // Somebody without a row: nothing is written and nothing asked.
  await w.resets[0](C);
  assert.equal(w.rows.size, 2);
  assert.equal(w.sent.length, 1);
});

test('an empty row is the standing sign that a table is owed: the start asks for it, and for no other', async () => {
  const w = await world();
  await w.lit();
  await w.receiver.openKnowRow(C);
  await w.receiver.askForEmptyKnowRows([A, B, C, '99'.repeat(32)]);
  assert.deepEqual(w.sent.map((s) => s.peer), [C]);
});

test('a row that cannot be read goes, without an ASK and without a throw; only the repair opens a new one', async () => {
  const w = await world();
  const { a } = await w.lit();
  const key = 'know_table:' + me + ':' + await rowIdOf(A);
  w.rows.set(key, 'unreadable');
  await w.letter(A, 2, hideOf(a).letter);
  assert.ok(!w.rows.has(key));
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 0);
  w.rows.set(key, 'unreadable');
  assert.equal(await w.receiver.openKnowRow(A), 'open');
  assert.deepEqual(await w.tables.rowOf(A), { table: null, at: null });
});

test('a storage fault is thrown, so the carrier hands the letter over again; the letter is then used', async () => {
  const w = await world();
  const { a } = await w.lit();
  const take = w.tables.take.bind(w.tables);
  let fail = true;
  w.tables.take = async (...args) => { if (fail) throw new KnowTableError('storage'); return take(...args); };
  const hide = hideOf(a);
  await assert.rejects(w.letter(A, 2, hide.letter), { code: 'storage' });
  assert.deepEqual(w.ties.ties(), [[A, B]], 'nothing changed yet');
  fail = false;
  await w.letter(A, 2, hide.letter);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 0);
});

test('Remove and Block: the row and the ties go, and a letter still on its way brings nothing back', async () => {
  const w = await world();
  const { a } = await w.lit();
  await w.receiver.forgetKnowPeer(A);
  assert.deepEqual(w.ties.ties(), []);
  await w.full(A, 2, a);
  await w.letter(A, 3, hideOf(a).letter);
  assert.equal(await w.tables.rowOf(A), null);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 0);
  assert.equal(decodeKnowTable((await w.tables.tableOf(B))!).places.length, KNOW_WIRED_TABLE_PLACES * KNOW_SLOT_BYTES);
});

test('the session locks while a letter is handled: the handler throws, the row is not forgotten, and the same letter is used after the unlock', async () => {
  const w = await world();
  const { a } = await w.lit();
  const key = 'know_table:' + me + ':' + await rowIdOf(A);
  const before = w.rows.get(key);
  const hide = hideOf(a);
  w.lock.locked = true;
  await assert.rejects(w.letter(A, 2, hide.letter), { name: 'KnowTableError', code: 'storage' });
  await assert.rejects(w.full(A, 3, table(3, null)), { name: 'KnowTableError', code: 'storage' });
  assert.equal(w.rows.get(key), before, 'a locked row is whole: it is neither forgotten nor emptied');
  assert.deepEqual(w.ties.ties(), [[A, B]], 'and what was lit stays lit');
  assert.equal(w.sent.length, 0, 'no ASK');
  w.lock.locked = false;
  await w.letter(A, 2, hide.letter); // the carrier hands it over again
  assert.equal(digest(await w.tables.tableOf(A)), digest(hide.after));
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(w.sent.length, 0);
});

test('the latch can not be read: openKnowRow fails, a row that holds a table keeps it and its ties, and a row made by that call is gone again', async () => {
  let fail = false;
  const w = await world({ latched: async () => { if (fail) throw new Error('latch unreadable'); return false; } });
  const { a } = await w.lit();
  fail = true;
  // A's row was there before and holds a table: it is left as it is.
  await assert.rejects(w.receiver.openKnowRow(A), /latch unreadable/);
  assert.equal(digest(await w.tables.tableOf(A)), digest(a), 'the table is still there');
  assert.deepEqual(w.ties.ties(), [[A, B]], 'and so are its ties');
  // C has no row: the one this call makes does not stay behind a latch nobody could read.
  const before = w.rows.size;
  await assert.rejects(w.receiver.openKnowRow(C), /latch unreadable/);
  assert.equal(w.rows.size, before, 'no row was left for C');
  // Control: once the latch reads again, the same two calls answer open and nothing was lost.
  fail = false;
  assert.equal(await w.receiver.openKnowRow(A), 'open');
  assert.equal(digest(await w.tables.tableOf(A)), digest(a));
  assert.equal(await w.receiver.openKnowRow(C), 'open');
  assert.equal(w.rows.size, before + 1);
});

test('the repair runs while the session is locked: openKnowRow throws and a row that holds a table keeps it', async () => {
  const w = await world();
  const { a } = await w.lit();
  w.lock.locked = true;
  await assert.rejects(w.receiver.openKnowRow(A), { name: 'KnowTableError', code: 'storage' });
  w.lock.locked = false;
  assert.equal(digest(await w.tables.tableOf(A)), digest(a), 'the table is still there');
  assert.equal(await w.receiver.openKnowRow(A), 'open');
  assert.equal(digest(await w.tables.tableOf(A)), digest(a));
  assert.deepEqual(w.ties.ties(), [[A, B]]);
});

// The periodic check: a letter with the digest of the table the reader should hold.
const check = (of: Uint8Array, f = field()) => packKnowLetter({ kind: 4, field: f, digest: knowTableDigest(of) });

test('DG1 a digest letter that names the table held: nothing is written and nothing is asked, and its Trust field counts', async () => {
  const w = await world();
  const { a, b } = await w.lit();
  const before = new Map(w.rows);
  await w.letter(A, 2, check(a, field(6)));
  assert.deepEqual(w.rows, before, 'no row was written');
  assert.deepEqual(w.fields.at(-1), [A, 6]);
  assert.deepEqual(w.ties.ties(), [[A, B]]);
  assert.equal(w.sent.length, 0);
  // The table still takes the next SMALL: the digest letter did not move the order.
  await w.letter(A, 3, hideOf(a).letter);
  assert.deepEqual(w.ties.ties(), []);
  assert.equal(digest(await w.tables.tableOf(B)), digest(b));
});

test('DG2 a digest that names another table: that sender\'s table goes and one ASK goes; nobody else\'s table is touched; the FULL brings it back', async () => {
  const cases: Array<[string, (a: Uint8Array) => Uint8Array]> = [
    ['another edition, the same places', (a) => check(encodeKnowTable({ edition: new Uint8Array(16).fill(8), places: decodeKnowTable(a).places }))],
    ['the same edition, one place differs', (a) => check(hideOf(a).after)],
    ['a digest of nothing we know', () => packKnowLetter({ kind: 4, field: field(), digest: new Uint8Array(32).fill(1) })],
  ];
  for (const [name, bad] of cases) {
    const w = await world();
    const { a, b } = await w.lit();
    await w.letter(A, 2, bad(a));
    assert.equal(await w.tables.tableOf(A), null, `${name}: the sender's table is dropped`);
    assert.equal(digest(await w.tables.tableOf(B)), digest(b), `${name}: the other sender's table stands`);
    assert.deepEqual(w.ties.ties(), [], `${name}: the tie is dark`);
    assert.deepEqual(w.sent.map((o) => [o.peer, o.feature, o.ref]), [[A, KNOW_FEATURE, 'ask-1']], `${name}: one ASK, to that sender`);
    await w.full(A, 3, a);
    assert.equal(digest(await w.tables.tableOf(A)), digest(a), `${name}: the table is back`);
    assert.deepEqual(w.ties.ties(), [[A, B]], name);
  }
});

test('DG3 an old digest letter handed over after the table moved on changes nothing, the first time and again', async () => {
  const w = await world();
  const { a } = await w.lit();
  const old = check(a);
  const hide = hideOf(a);
  await w.letter(A, 3, hide.letter); // the table moved on before the digest letter (number 2) came
  const after = new Map(w.rows);
  await w.letter(A, 2, old);
  await w.letter(A, 2, old);
  assert.deepEqual(w.rows, after, 'the digest of the table before the change wrote nothing');
  assert.equal(digest(await w.tables.tableOf(A)), digest(hide.after));
  assert.equal(w.sent.length, 0);
  // And one that was used once (it named the table held) is handed over again after a later change: nothing.
  await w.letter(A, 4, check(hide.after));
  const show = small(hide.after, slotOf(A, B));
  await w.letter(A, 5, show.letter);
  await w.letter(A, 4, check(hide.after));
  assert.equal(digest(await w.tables.tableOf(A)), digest(show.after));
  assert.equal(w.sent.length, 0);
});

test('DG7 a digest letter that overtakes a SMALL still on its way: the table goes and ONE ask goes; the late SMALL asks nothing again; the FULL mends it', async () => {
  const w = await world();
  const { a } = await w.lit();
  const hide = hideOf(a);
  // The sender sent the SMALL (number 3) and then, at a round, the digest of the table it leads to (number 4). The digest comes first.
  await w.letter(A, 4, check(hide.after));
  assert.equal(await w.tables.tableOf(A), null, 'the table that does not match is dropped');
  assert.deepEqual(w.sent.map((o) => [o.peer, o.ref]), [[A, 'ask-1']]);
  const after = new Map(w.rows);
  await w.letter(A, 3, hide.letter);
  await w.letter(A, 3, hide.letter);
  assert.deepEqual(w.rows, after, 'the late SMALL, older than the drop, writes nothing');
  assert.equal(w.sent.length, 1, 'and asks nothing again');
  await w.full(A, 5, hide.after);
  assert.equal(digest(await w.tables.tableOf(A)), digest(hide.after));
});

test('DG4 an empty row and no row: a digest letter asks nothing itself and writes nothing', async () => {
  const w = await world();
  await w.receiver.openKnowRow(A);
  const before = new Map(w.rows);
  await w.letter(A, 1, check(table(1, null)));
  await w.letter(C, 1, check(table(1, null)));
  assert.deepEqual(w.rows, before);
  assert.equal(w.sent.length, 0);
  assert.equal(await w.tables.tableOf(A), null);
});

test('DG5 a contact who sends a wrong digest again and again uses no more than the day\'s ASKs and never touches another\'s table', async () => {
  const w = await world();
  const { a, b } = await w.lit();
  let seq = 2;
  for (let round = 0; round < KNOW_ASKS_PER_DAY + 2; round++) {
    await w.letter(A, seq++, packKnowLetter({ kind: 4, field: field(), digest: new Uint8Array(32).fill(round + 1) }));
    assert.equal(await w.tables.tableOf(A), null, 'their own table is dark');
    await w.full(A, seq++, a); // the answer to the ASK, or the sender's next whole table
    assert.equal(digest(await w.tables.tableOf(B)), digest(b));
  }
  assert.equal(w.sent.length, KNOW_ASKS_PER_DAY, 'the day\'s count holds');
  assert.equal(w.sent.every((o) => o.peer === A), true);
  assert.equal(w.receiver.asksDropped(), 2);
});

test('DG6 our own table can not be read as a table when a digest letter comes: it goes and is asked for, and the handler does not throw', async () => {
  const w = await world();
  const { a } = await w.lit();
  const rowOf = w.tables.rowOf.bind(w.tables);
  w.tables.rowOf = async (peer) => { const row = await rowOf(peer); return row && row.table ? { ...row, table: row.table.slice(0, 100) } : row; };
  await w.letter(A, 2, check(a));
  assert.equal(await w.tables.tableOf(A), null);
  assert.equal(w.sent.length, 1);
});
