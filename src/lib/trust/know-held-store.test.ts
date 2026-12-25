// Run: npx tsx --test src/lib/trust/know-held-store.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { KnowHeldUnreadableError, createSealedKnowHeldStore, type KnowCellPosition } from './know-held-store';
import { buildTokenCell, readTokenCell, type KnowCell } from './know-token';
import type { KnowKV, KnowSealer } from './know-session-store';

const fp = (i: number) => i.toString(16).padStart(64, '0');
const OWNER = fp(0xa), BOB = fp(0xb), CAROL = fp(0xc), DAVE = fp(0xd);
const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const at = (era: number, seq: number): KnowCellPosition => ({ era, seq: BigInt(seq) });
const token = (fill: number): KnowCell => ({ kind: 'token', token: new Uint8Array(32).fill(fill) });
const NONE: KnowCell = { kind: 'none' };

/** In memory, for tests only. `loseNext` makes that many swaps lose. */
function memKV(): KnowKV & { m: Map<string, string>; loseNext: number; swaps: number } {
  const m = new Map<string, string>();
  const kv = {
    m,
    loseNext: 0,
    swaps: 0,
    async get(k: string) { return m.get(k); },
    async swap(k: string, expected: string | undefined, next: string | undefined) {
      kv.swaps++;
      if (kv.loseNext > 0) { kv.loseNext--; return false; }
      if (m.get(k) !== expected) return false;
      if (next === undefined) m.delete(k); else m.set(k, next);
      return true;
    },
    async keys(p: string) { return [...m.keys()].filter((k) => k.startsWith(p)); },
  };
  return kv;
}

/** AES-GCM under one key, the AAD bound; `locked` makes open throw. */
async function aesSealer() {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const state = { locked: false };
  const enc = new TextEncoder(), dec = new TextDecoder();
  const sealer: KnowSealer = {
    async seal(aad, value) {
      const iv = rng(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(value))));
      return Buffer.from([...iv, ...ct]).toString('base64');
    },
    async open(aad, blob) {
      if (state.locked) throw new Error('locked');
      const b = Buffer.from(blob, 'base64');
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc.encode(aad) }, key, b.subarray(12));
      return JSON.parse(dec.decode(pt));
    },
  };
  return { sealer, state };
}

/** Runs `land` once, right after the next read has returned: a write that lands between a read and the swap decided on it. Returns the undo. */
function landAfterNextRead(kv: { get(k: string): Promise<string | undefined> }, land: () => Promise<unknown>): () => void {
  const real = kv.get.bind(kv);
  let landed = false;
  kv.get = async (k) => {
    const v = await real(k);
    if (!landed) { landed = true; await land(); }
    return v;
  };
  return () => { kv.get = real; };
}

const rowIdOf = async (contact: string) => createHmac('sha256', 'row-id-key').update(contact).digest('hex');
const keyOf = async (contact: string, owner = OWNER) => `know_held:${owner}:${await rowIdOf(contact)}`;
const aadOf = async (contact: string, owner = OWNER) => `know-held:${owner}:${await rowIdOf(contact)}`;

async function world() {
  const kv = memKV(), { sealer, state } = await aesSealer();
  const s = createSealedKnowHeldStore({ kv, sealer, owner: OWNER, rowIdOf });
  const stored = async (contact: string) => (await sealer.open(await aadOf(contact), kv.m.get(await keyOf(contact))!)) as Record<string, unknown>;
  const put = async (contact: string, value: unknown) => { kv.m.set(await keyOf(contact), await sealer.seal(await aadOf(contact), value)); };
  const heldToken = async (contact: string) => { const t = await s.tokenFor(contact); return t ? hex(t) : null; };
  return { kv, sealer, state, s, stored, put, heldToken };
}

test('H1 three states: nothing yet, then a token, then "not permitted"; a token is stored with its position, and "none" deletes the token that was held', async () => {
  const w = await world();
  assert.equal(await w.s.heldFor(BOB), 'nothing-yet');
  assert.equal(await w.s.tokenFor(BOB), null);
  assert.equal(w.kv.m.size, 0); // reading writes nothing
  assert.deepEqual(await w.s.take(BOB, token(0x11), at(1, 5)), { result: 'stored', was: 'nothing-yet', recheckOwed: true });
  assert.equal(await w.s.heldFor(BOB), 'token');
  assert.equal(await w.heldToken(BOB), '11'.repeat(32));
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: '11'.repeat(32), at: { era: 1, seq: '5' }, recheck: true });
  assert.deepEqual(await w.s.take(BOB, NONE, at(1, 6)), { result: 'stored', was: 'token', recheckOwed: true });
  assert.equal(await w.s.heldFor(BOB), 'not-permitted');
  assert.equal(await w.s.tokenFor(BOB), null);
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'not-permitted', at: { era: 1, seq: '6' }, recheck: true }); // no token bytes are left in the row
  assert.deepEqual(await w.s.take(BOB, token(0x22), at(1, 7)), { result: 'stored', was: 'not-permitted', recheckOwed: true });
  assert.equal(await w.heldToken(BOB), '22'.repeat(32));
  // one row per contact; another contact is its own row and its own state
  assert.deepEqual(await w.s.take(CAROL, NONE, at(0, 0)), { result: 'stored', was: 'nothing-yet', recheckOwed: true });
  assert.equal(await w.s.heldFor(CAROL), 'not-permitted');
  assert.equal(await w.s.heldFor(BOB), 'token');
  assert.equal(await w.s.heldFor(DAVE), 'nothing-yet');
  assert.equal(w.kv.m.size, 2);
});

test('H2 the key and the AAD never name the contact, and the token is never in the stored blob', async () => {
  const w = await world();
  await w.s.take(BOB, token(0xcd), at(1, 1));
  const [key] = [...w.kv.m.keys()];
  assert.equal(key, `know_held:${OWNER}:${await rowIdOf(BOB)}`);
  assert.ok(!key.includes(BOB));
  const blob = w.kv.m.get(key)!;
  const t = 'cd'.repeat(32);
  assert.ok(!blob.includes(t) && !Buffer.from(blob, 'base64').toString('latin1').includes(t) && !Buffer.from(blob, 'base64').toString('hex').includes(t));
  assert.ok(!Buffer.from(blob, 'base64').toString('latin1').includes(BOB));
  assert.ok(!JSON.stringify(await w.stored(BOB)).includes(BOB)); // the opened row does not name the contact either
});

test('H3 the element reader gives the token ONLY in state "token": null for "not permitted" and for nothing yet, never zero bytes; the three-state read gives no bytes', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x33), at(1, 1));
  await w.s.take(CAROL, NONE, at(1, 1));
  const t = await w.s.tokenFor(BOB);
  assert.ok(t instanceof Uint8Array && t.length === 32);
  assert.equal(hex(t), '33'.repeat(32));
  assert.equal(await w.s.tokenFor(CAROL), null);
  assert.equal(await w.s.tokenFor(DAVE), null);
  assert.deepEqual([await w.s.heldFor(BOB), await w.s.heldFor(CAROL), await w.s.heldFor(DAVE)], ['token', 'not-permitted', 'nothing-yet']);
  // the bytes handed out are a copy: a caller that scribbles on them does not change what is held
  t.fill(0);
  assert.equal(await w.heldToken(BOB), '33'.repeat(32));
});

test('H4 newest by (era, seq) wins: a cell that arrives late with an older position never replaces a newer one, whatever it says', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x44), at(3, 10));
  const blob = w.kv.m.get(await keyOf(BOB));
  const older: KnowCellPosition[] = [at(3, 9), at(3, 0), at(2, 10), at(2, 11), at(2, 999), at(0, 1_000_000)];
  for (const p of older) {
    assert.deepEqual(await w.s.take(BOB, NONE, p), { result: 'ignored', was: 'token', recheckOwed: true }, `${p.era}/${p.seq}`);
    assert.deepEqual(await w.s.take(BOB, token(0x55), p), { result: 'ignored', was: 'token', recheckOwed: true }, `${p.era}/${p.seq}`);
    assert.deepEqual(await w.s.take(BOB, token(0x44), p), { result: 'ignored', was: 'token', recheckOwed: true }, `${p.era}/${p.seq}`);
  }
  assert.equal(w.kv.m.get(await keyOf(BOB)), blob); // nothing was written
  assert.equal(await w.heldToken(BOB), '44'.repeat(32));
  // above: a higher number in the era, or a higher era with any number
  assert.equal((await w.s.take(BOB, token(0x55), at(3, 11))).result, 'stored');
  assert.equal((await w.s.take(BOB, NONE, at(4, 0))).result, 'stored');
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'not-permitted', at: { era: 4, seq: '0' }, recheck: true });
});

test('H5 the number inside an era is compared as a number, not as text, and beyond the safe integers', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x01), at(1, 9));
  assert.equal((await w.s.take(BOB, token(0x02), at(1, 10))).result, 'stored'); // "10" is above "9"
  assert.equal((await w.s.take(BOB, token(0x03), at(1, 9))).result, 'ignored');
  const big = BigInt('18446744073709551616'); // 2^64
  assert.equal((await w.s.take(BOB, token(0x04), { era: 1, seq: big })).result, 'stored');
  assert.equal((await w.stored(BOB)).at && ((await w.stored(BOB)).at as { seq: string }).seq, '18446744073709551616');
  assert.equal((await w.s.take(BOB, token(0x05), { era: 1, seq: big - BigInt(1) })).result, 'ignored');
  assert.equal((await w.s.take(BOB, token(0x06), { era: 1, seq: big })).result, 'ignored');
  assert.equal((await w.s.take(BOB, token(0x07), { era: 1, seq: big + BigInt(1) })).result, 'stored');
  assert.equal(await w.heldToken(BOB), '07'.repeat(32));
});

test('H6 taking one cell twice is the same as taking it once: the second run writes nothing and says "again"; another cell at that same position changes nothing', async () => {
  const w = await world();
  for (const cell of [token(0x66), NONE]) {
    const p = cell.kind === 'token' ? at(2, 4) : at(2, 5);
    await w.s.take(BOB, cell, p);
    const blob = w.kv.m.get(await keyOf(BOB)), swaps = w.kv.swaps;
    const was = cell.kind === 'token' ? 'token' : 'not-permitted';
    for (let i = 0; i < 3; i++) assert.deepEqual(await w.s.take(BOB, cell, p), { result: 'again', was, recheckOwed: true });
    assert.equal(w.kv.m.get(await keyOf(BOB)), blob);
    assert.equal(w.kv.swaps, swaps);
    // equal is not above: something else at the kept position is not taken
    assert.deepEqual(await w.s.take(BOB, token(0x67), p), { result: 'ignored', was, recheckOwed: true });
    assert.deepEqual(await w.s.take(BOB, cell.kind === 'token' ? NONE : token(0x66), p), { result: 'ignored', was, recheckOwed: true });
    assert.equal(w.kv.m.get(await keyOf(BOB)), blob);
  }
  assert.equal(await w.s.heldFor(BOB), 'not-permitted');
});

test('H7 a newer cell that says what is already held changes no state but moves the position up, so a cell from in between cannot land afterwards', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x77), at(1, 5));
  assert.deepEqual(await w.s.take(BOB, token(0x77), at(1, 8)), { result: 'same', was: 'token', recheckOwed: true });
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: '77'.repeat(32), at: { era: 1, seq: '8' }, recheck: true });
  assert.deepEqual(await w.s.take(BOB, token(0x70), at(1, 6)), { result: 'ignored', was: 'token', recheckOwed: true }); // sent between the two, arrived last
  assert.deepEqual(await w.s.take(BOB, NONE, at(1, 7)), { result: 'ignored', was: 'token', recheckOwed: true });
  assert.equal(await w.heldToken(BOB), '77'.repeat(32));
  await w.s.take(CAROL, NONE, at(1, 5));
  assert.deepEqual(await w.s.take(CAROL, NONE, at(1, 8)), { result: 'same', was: 'not-permitted', recheckOwed: true });
  assert.deepEqual(await w.s.take(CAROL, token(0x70), at(1, 6)), { result: 'ignored', was: 'not-permitted', recheckOwed: true });
  assert.equal(await w.s.heldFor(CAROL), 'not-permitted');
  // another token at a newer position is a change, not "same"
  assert.deepEqual(await w.s.take(BOB, token(0x78), at(1, 9)), { result: 'stored', was: 'token', recheckOwed: true });
});

test('H8 FAIL-CLOSED: a locked row makes every read and take throw its own error; it is never read as "nothing yet" and never written over', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x88), at(1, 1));
  const blob = w.kv.m.get(await keyOf(BOB));
  w.state.locked = true;
  await assert.rejects(w.s.heldFor(BOB), KnowHeldUnreadableError);
  await assert.rejects(w.s.tokenFor(BOB), KnowHeldUnreadableError);
  await assert.rejects(w.s.take(BOB, NONE, at(9, 9)), KnowHeldUnreadableError);
  await assert.rejects(w.s.take(BOB, token(0x89), at(9, 9)), KnowHeldUnreadableError);
  await assert.rejects(w.s.forgetOrder(BOB), KnowHeldUnreadableError);
  await assert.rejects(w.s.recheckDone(BOB, at(1, 1)), KnowHeldUnreadableError);
  assert.equal(w.kv.m.get(await keyOf(BOB)), blob);
  assert.equal(await w.s.heldFor(CAROL), 'nothing-yet'); // a contact with no row is still nothing yet
  w.state.locked = false;
  assert.equal(await w.heldToken(BOB), '88'.repeat(32));
});

test('H9 FAIL-CLOSED: a row moved from another contact, another owner or another family, garbage, and every value that is not exactly a v1 row are unreadable, never repaired', async () => {
  const w = await world();
  const t = 'ab'.repeat(32), pos = { era: 1, seq: '1' };
  const bad: unknown[] = [
    { v: 2, state: 'token', token: t, at: pos, recheck: false }, // only the version is wrong
    { v: 1, state: 'token', token: '00'.repeat(32), at: pos, recheck: false }, // zero bytes are never a token
    { v: 1, state: 'token', token: t.toUpperCase(), at: pos, recheck: false },
    { v: 1, state: 'token', token: t.slice(2), at: pos, recheck: false },
    { v: 1, state: 'token', at: pos, recheck: false },
    { v: 1, state: 'token', token: t, recheck: false },
    { v: 1, state: 'token', token: t, at: pos, recheck: false, extra: 1 },
    { v: 1, state: 'not-permitted', token: t, at: pos, recheck: false }, // a mark never carries bytes
    { v: 1, state: 'not-permitted', token: '00'.repeat(32), at: pos, recheck: false },
    { v: 1, state: 'not-permitted', recheck: false },
    { v: 1, state: 'nothing-yet', at: pos, recheck: false }, // "nothing yet" is the absence of a row, never a row
    { v: 1, state: 'none', at: pos, recheck: false },
    { v: 1, at: pos, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: -1, seq: '1' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1.5, seq: '1' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: '1', seq: '1' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1, seq: 1 }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1, seq: '01' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1, seq: '-1' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1, seq: '' }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1 }, recheck: false },
    { v: 1, state: 'token', token: t, at: { era: 1, seq: '1', more: 0 }, recheck: false },
    { v: 1, state: 'token', token: t, at: [1, '1'], recheck: false },
    { v: 1, state: 'token', token: t, at: undefined, recheck: false },
    // the re-check mark is a boolean and is always there: a row without one is not read as "nothing owed"
    { v: 1, state: 'token', token: t, at: pos },
    { v: 1, state: 'not-permitted', at: pos },
    { v: 1, state: 'token', token: t, at: pos, recheck: 'yes' },
    { v: 1, state: 'token', token: t, at: pos, recheck: 1 },
    { v: 1, state: 'token', token: t, at: pos, recheck: 0 },
    { v: 1, state: 'not-permitted', at: pos, recheck: null },
    [],
    null,
    'token',
  ];
  for (const value of bad) {
    await w.put(BOB, value);
    const blob = w.kv.m.get(await keyOf(BOB));
    await assert.rejects(w.s.heldFor(BOB), KnowHeldUnreadableError, JSON.stringify(value));
    await assert.rejects(w.s.tokenFor(BOB), KnowHeldUnreadableError, JSON.stringify(value));
    await assert.rejects(w.s.take(BOB, token(0x99), at(9, 9)), KnowHeldUnreadableError, JSON.stringify(value));
    await assert.rejects(w.s.forgetOrder(BOB), KnowHeldUnreadableError, JSON.stringify(value));
    await assert.rejects(w.s.recheckDone(BOB, at(1, 1)), KnowHeldUnreadableError, JSON.stringify(value));
    assert.equal(w.kv.m.get(await keyOf(BOB)), blob);
  }
  const good = { v: 1, state: 'token', token: t, at: pos, recheck: false };
  // Carol's row under Bob's key; another owner's row; a row of another family; a blob that is no sealed blob
  for (const aad of [await aadOf(CAROL), await aadOf(BOB, fp(0xf)), `know-run:${OWNER}:${await rowIdOf(BOB)}`]) {
    w.kv.m.set(await keyOf(BOB), await w.sealer.seal(aad, good));
    await assert.rejects(w.s.heldFor(BOB), KnowHeldUnreadableError);
    await assert.rejects(w.s.tokenFor(BOB), KnowHeldUnreadableError);
  }
  w.kv.m.set(await keyOf(BOB), 'not a sealed blob');
  await assert.rejects(w.s.heldFor(BOB), KnowHeldUnreadableError);
  // the v1 shapes do open, with and without a position
  const goods = [good, { ...good, recheck: true }, { ...good, at: null }, { v: 1, state: 'not-permitted', at: pos, recheck: false }, { v: 1, state: 'not-permitted', at: null, recheck: true }];
  for (const value of goods) {
    await w.put(BOB, value);
    assert.equal(await w.s.heldFor(BOB), value.state);
  }
});

test('H10 forget puts one contact back to nothing yet, also when its row no longer opens; the others stay; the next cell is taken at any position', async () => {
  const w = await world();
  await w.s.take(BOB, token(0xa1), at(7, 70));
  await w.s.take(CAROL, token(0xa2), at(1, 1));
  await w.s.forget(BOB);
  assert.equal(await w.s.heldFor(BOB), 'nothing-yet');
  assert.equal(await w.s.tokenFor(BOB), null);
  assert.equal(w.kv.m.has(await keyOf(BOB)), false); // the row is gone, not marked
  assert.equal(await w.heldToken(CAROL), 'a2'.repeat(32));
  await w.s.forget(BOB); // nothing there: nothing happens
  await w.s.forget(DAVE);
  assert.equal(w.kv.m.size, 1);
  // a new link's order starts wherever it starts
  assert.deepEqual(await w.s.take(BOB, token(0xa3), at(0, 0)), { result: 'stored', was: 'nothing-yet', recheckOwed: true });
  // a row that does not open is deleted all the same: what was held must not come back when it opens again
  w.state.locked = true;
  await w.s.forget(BOB);
  w.state.locked = false;
  assert.equal(await w.s.heldFor(BOB), 'nothing-yet');
  await w.put(CAROL, { v: 9 });
  await w.s.forget(CAROL);
  assert.equal(await w.s.heldFor(CAROL), 'nothing-yet');
  assert.equal(w.kv.m.size, 0);
});

test('H11 wipeAll puts everybody back to nothing yet, rows that do not open included; another owner\'s rows and other row families are not touched', async () => {
  const w = await world();
  await w.s.take(BOB, token(0xb1), at(1, 1));
  await w.s.take(CAROL, NONE, at(1, 1));
  await w.put(DAVE, { v: 9 }); // unreadable
  const otherOwner = createSealedKnowHeldStore({ kv: w.kv, sealer: w.sealer, owner: fp(0xf), rowIdOf });
  await otherOwner.take(BOB, token(0xb2), at(1, 1));
  w.kv.m.set(`know_run:${OWNER}:${await rowIdOf(BOB)}`, 'a run row');
  w.kv.m.set(`know_token:${OWNER}`, 'the generation record');
  w.kv.m.set(`know_held:${OWNER}`, 'not a row of this family: no row id');
  assert.equal(w.kv.m.size, 7);
  w.state.locked = true; // the restore step may run before anything opens
  await w.s.wipeAll();
  w.state.locked = false;
  assert.deepEqual([await w.s.heldFor(BOB), await w.s.heldFor(CAROL), await w.s.heldFor(DAVE)], ['nothing-yet', 'nothing-yet', 'nothing-yet']);
  assert.deepEqual([...w.kv.m.keys()].sort(), [`know_held:${OWNER}`, await keyOf(BOB, fp(0xf)), `know_run:${OWNER}:${await rowIdOf(BOB)}`, `know_token:${OWNER}`].sort());
  assert.equal(hex((await otherOwner.tokenFor(BOB))!), 'b2'.repeat(32));
  await w.s.wipeAll(); // nothing left: nothing happens
  assert.equal(w.kv.m.size, 4);
  // a listing that answers more than it was asked does not widen the wipe
  await w.s.take(BOB, token(0xb3), at(1, 1));
  const realKeys = w.kv.keys.bind(w.kv);
  w.kv.keys = async () => realKeys('');
  await w.s.wipeAll();
  assert.equal(await w.s.heldFor(BOB), 'nothing-yet');
  assert.equal(w.kv.m.size, 4);
});

test('H12 forgetOrder keeps what is held and forgets only the position: after the carrier\'s order starts over, the next cell is taken though its position is lower', async () => {
  const w = await world();
  await w.s.take(BOB, token(0xc1), at(5, 50));
  await w.s.forgetOrder(BOB);
  assert.equal(await w.heldToken(BOB), 'c1'.repeat(32));
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: 'c1'.repeat(32), at: null, recheck: true });
  const blob = w.kv.m.get(await keyOf(BOB));
  await w.s.forgetOrder(BOB); // already forgotten: nothing is written
  assert.equal(w.kv.m.get(await keyOf(BOB)), blob);
  assert.deepEqual(await w.s.take(BOB, token(0xc1), at(0, 1)), { result: 'same', was: 'token', recheckOwed: true }); // the same token sent again under the new order
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: 'c1'.repeat(32), at: { era: 0, seq: '1' }, recheck: true });
  assert.deepEqual(await w.s.take(BOB, NONE, at(0, 0)), { result: 'ignored', was: 'token', recheckOwed: true }); // and the order holds again from there
  await w.s.forgetOrder(BOB);
  assert.deepEqual(await w.s.take(BOB, NONE, at(0, 0)), { result: 'stored', was: 'token', recheckOwed: true });
  await w.s.forgetOrder(BOB);
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'not-permitted', at: null, recheck: true });
  await w.s.forgetOrder(DAVE); // no row: nothing happens, no row is made
  assert.equal(w.kv.m.size, 1);
});

test('H13 take refuses 32 zero bytes as a token, a token of another length, an unknown kind, a malformed position and a contact that is not a canonical id; nothing is written', async () => {
  const w = await world();
  await assert.rejects(w.s.take(BOB, { kind: 'token', token: new Uint8Array(32) }, at(1, 1)), /never a token/);
  await assert.rejects(w.s.take(BOB, { kind: 'token', token: rng(31) }, at(1, 1)), /32 bytes/);
  await assert.rejects(w.s.take(BOB, { kind: 'token', token: 'ab'.repeat(32) } as never, at(1, 1)), /32 bytes/);
  await assert.rejects(w.s.take(BOB, { kind: 'token' } as never, at(1, 1)), /32 bytes/);
  for (const cell of [null, undefined, {}, { kind: 'not-permitted' }, { kind: 'nothing-yet' }, { token: rng(32) }]) {
    await assert.rejects(w.s.take(BOB, cell as never, at(1, 1)), /unknown kind/);
  }
  const positions: unknown[] = [null, undefined, {}, { era: 1 }, { era: 1, seq: 1 }, { era: 1, seq: '1' }, { era: -1, seq: BigInt(1) }, { era: 1.5, seq: BigInt(1) }, { era: '1', seq: BigInt(1) }, { era: 1, seq: BigInt(-1) }, { era: Number.NaN, seq: BigInt(1) }];
  for (const p of positions) {
    await assert.rejects(w.s.take(BOB, token(0xd1), p as never), /malformed position/);
    await assert.rejects(w.s.recheckDone(BOB, p as never), /malformed position/);
  }
  for (const c of ['bob', BOB.toUpperCase(), BOB.slice(1), '', 5, null]) {
    await assert.rejects(w.s.take(c as never, NONE, at(1, 1)), /canonical/);
    await assert.rejects(w.s.heldFor(c as never), /canonical/);
    await assert.rejects(w.s.tokenFor(c as never), /canonical/);
    await assert.rejects(w.s.forget(c as never), /canonical/);
    await assert.rejects(w.s.forgetOrder(c as never), /canonical/);
    await assert.rejects(w.s.recheckDone(c as never, at(1, 1)), /canonical/);
  }
  assert.equal(w.kv.m.size, 0);
});

test('H14 every change is one swap on the exact row read: a lost swap decides again on what is there, so a newer cell stored meanwhile is not replaced', async () => {
  const w = await world();
  await w.s.take(BOB, token(0xe1), at(1, 1));
  // while this take is between its read and its swap, a newer cell lands
  const realSwap = w.kv.swap.bind(w.kv);
  let raced = false;
  w.kv.swap = async (k, expected, next) => {
    if (!raced) { raced = true; await w.s.take(BOB, token(0xe3), at(1, 3)); }
    return realSwap(k, expected, next);
  };
  assert.deepEqual(await w.s.take(BOB, token(0xe2), at(1, 2)), { result: 'ignored', was: 'token', recheckOwed: true });
  assert.equal(await w.heldToken(BOB), 'e3'.repeat(32));
  w.kv.swap = realSwap;
  w.kv.loseNext = 1;
  assert.deepEqual(await w.s.take(BOB, NONE, at(1, 4)), { result: 'stored', was: 'token', recheckOwed: true }); // lost once, then stored
  w.kv.loseNext = 1;
  await w.s.forgetOrder(BOB);
  assert.equal((await w.stored(BOB)).at, null);
  w.kv.loseNext = 1;
  await w.s.forget(BOB);
  assert.equal(await w.s.heldFor(BOB), 'nothing-yet');
  await w.s.take(BOB, token(0xe4), at(1, 1));
  w.kv.loseNext = 99;
  await assert.rejects(w.s.take(BOB, token(0xe5), at(1, 2)), /kept changing/);
  await assert.rejects(w.s.forgetOrder(BOB), /kept changing/);
  await assert.rejects(w.s.recheckDone(BOB, at(1, 1)), /kept changing/);
  await assert.rejects(w.s.forget(BOB), /kept changing/);
  await assert.rejects(w.s.wipeAll(), /kept changing/);
  w.kv.loseNext = 0;
  assert.equal(await w.heldToken(BOB), 'e4'.repeat(32));
  // a newer cell lands right after this take read the row, before its swap is built: what was decided on the old read is not written
  let undo = landAfterNextRead(w.kv, () => w.s.take(BOB, token(0xe7), at(2, 7)));
  assert.deepEqual(await w.s.take(BOB, token(0xe6), at(2, 6)), { result: 'ignored', was: 'token', recheckOwed: true });
  undo();
  assert.equal(await w.heldToken(BOB), 'e7'.repeat(32));
  // the same for forgetOrder: it forgets the position of the row that is there now, and keeps that row's state
  undo = landAfterNextRead(w.kv, () => w.s.take(BOB, NONE, at(2, 8)));
  await w.s.forgetOrder(BOB);
  undo();
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'not-permitted', at: null, recheck: true });
});

test('H15 the store refuses an owner that is not a canonical id, a missing dependency and a malformed row id', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  assert.throws(() => createSealedKnowHeldStore({ kv, sealer, owner: 'me', rowIdOf }), /canonical/);
  assert.throws(() => createSealedKnowHeldStore({ kv, sealer, owner: OWNER } as never), /no defaults/);
  assert.throws(() => createSealedKnowHeldStore({ kv, owner: OWNER, rowIdOf } as never), /no defaults/);
  assert.throws(() => createSealedKnowHeldStore({ sealer, owner: OWNER, rowIdOf } as never), /no defaults/);
  for (const id of [BOB.slice(1), BOB.toUpperCase(), undefined]) {
    const s = createSealedKnowHeldStore({ kv, sealer, owner: OWNER, rowIdOf: async () => id as never });
    await assert.rejects(s.heldFor(BOB), /malformed row id/);
    await assert.rejects(s.take(BOB, NONE, at(1, 1)), /malformed row id/);
    await assert.rejects(s.forget(BOB), /malformed row id/);
  }
  assert.equal(kv.m.size, 0);
});

test('H16 a cell read off the wire goes straight in: a token cell is held as that token, a "none" cell as the mark, and a body that reads as null is never taken', async () => {
  const w = await world();
  const t = rng(32);
  await w.s.take(BOB, readTokenCell(buildTokenCell({ kind: 'token', token: t }))!, at(1, 1));
  assert.equal(await w.heldToken(BOB), hex(t));
  await w.s.take(BOB, readTokenCell(buildTokenCell({ kind: 'none' }))!, at(1, 2));
  assert.equal(await w.s.heldFor(BOB), 'not-permitted');
  assert.equal(await w.s.tokenFor(BOB), null);
  await assert.rejects(w.s.take(BOB, readTokenCell(new Uint8Array(32)) as never, at(1, 3)), /unknown kind/);
  assert.equal(await w.s.heldFor(BOB), 'not-permitted');
});

// ── the re-check mark ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('H17 a change of state and its re-check mark are ONE write: every kind of change stores both in a single swap, and a write that does not land stores neither', async () => {
  const w = await world();
  const changes: Array<[KnowCell, KnowCellPosition, string]> = [
    [token(0x11), at(1, 1), 'nothing yet to a token'],
    [NONE, at(1, 2), 'a token to "not permitted"'],
    [token(0x12), at(1, 3), '"not permitted" to a token'],
    [token(0x13), at(1, 4), 'a token to another token'],
  ];
  for (const [cell, p, what] of changes) {
    // the caller did its work for the change before: no mark stands when the next one lands
    assert.deepEqual(await w.s.recheckDone(BOB, at(p.era, Number(p.seq) - 1)), { recheckOwed: false }, what);
    const swaps = w.kv.swaps;
    const taken = await w.s.take(BOB, cell, p);
    assert.equal(taken.result, 'stored', what);
    assert.equal(taken.recheckOwed, true, what);
    assert.equal(w.kv.swaps, swaps + 1, what); // the state and the mark went in together: there is no second write to lose
    assert.equal((await w.stored(BOB)).recheck, true, what);
  }
  assert.deepEqual(await w.s.take(CAROL, NONE, at(0, 0)), { result: 'stored', was: 'nothing-yet', recheckOwed: true }); // nothing yet to "not permitted"
  assert.deepEqual(await w.stored(CAROL), { v: 1, state: 'not-permitted', at: { era: 0, seq: '0' }, recheck: true });
  // a swap that does not land: neither the state nor the mark is there
  w.kv.loseNext = 99;
  await assert.rejects(w.s.take(DAVE, token(0x14), at(1, 1)), /kept changing/);
  w.kv.loseNext = 0;
  assert.equal(await w.s.heldFor(DAVE), 'nothing-yet');
  assert.deepEqual(await w.s.recheckDone(DAVE, at(1, 1)), { recheckOwed: false });
  assert.equal(w.kv.m.has(await keyOf(DAVE)), false);
});

test('H18 a stop between "state stored" and "acted": the same cell handed over again changes nothing in the state and STILL reports the re-check owed, also to a store opened afterwards, until recheckDone', async () => {
  const w = await world();
  for (const [cell, p, held] of [[token(0x21), at(4, 7), 'token'], [NONE, at(4, 8), 'not-permitted']] as const) {
    assert.equal((await w.s.take(BOB, cell, p)).recheckOwed, true);
    // the app stops here: the state is stored, nothing is hidden yet. The carrier hands the same cell over again, to a store opened after the stop.
    const reopened = createSealedKnowHeldStore({ kv: w.kv, sealer: w.sealer, owner: OWNER, rowIdOf });
    const blob = w.kv.m.get(await keyOf(BOB)), swaps = w.kv.swaps;
    for (const s of [reopened, w.s, reopened]) assert.deepEqual(await s.take(BOB, cell, p), { result: 'again', was: held, recheckOwed: true });
    assert.equal(w.kv.m.get(await keyOf(BOB)), blob); // nothing in the row moved
    assert.equal(w.kv.swaps, swaps);
    assert.equal(await reopened.heldFor(BOB), held);
    // the caller acts, then says so: only now is the mark gone, and the next hand-over of that cell owes nothing
    assert.deepEqual(await reopened.recheckDone(BOB, p), { recheckOwed: false });
    assert.equal((await w.stored(BOB)).recheck, false);
    assert.deepEqual(await w.s.take(BOB, cell, p), { result: 'again', was: held, recheckOwed: false });
    assert.equal(await w.s.heldFor(BOB), held); // clearing the mark changed nothing that is held
    assert.deepEqual((await w.stored(BOB)).at, { era: p.era, seq: p.seq.toString() });
  }
});

test('H19 the mark stands for every hand-over, not only the one that stored it: an older cell that arrives late and another cell at the kept position are not taken and still report it', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x31), at(2, 5));
  assert.deepEqual(await w.s.take(BOB, NONE, at(2, 4)), { result: 'ignored', was: 'token', recheckOwed: true });
  assert.deepEqual(await w.s.take(BOB, token(0x32), at(2, 5)), { result: 'ignored', was: 'token', recheckOwed: true });
  await w.s.recheckDone(BOB, at(2, 5));
  assert.deepEqual(await w.s.take(BOB, NONE, at(2, 4)), { result: 'ignored', was: 'token', recheckOwed: false });
  assert.deepEqual(await w.s.take(BOB, token(0x32), at(2, 5)), { result: 'ignored', was: 'token', recheckOwed: false });
  assert.deepEqual(await w.s.take(DAVE, token(0x33), at(0, 0)), { result: 'stored', was: 'nothing-yet', recheckOwed: true }); // another contact's mark is its own
  assert.equal((await w.stored(BOB)).recheck, false);
});

test('H20 a newer cell that says what is already held is no change of state: it sets no mark, and it does not clear one that stands', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x41), at(1, 1));
  await w.s.recheckDone(BOB, at(1, 1));
  assert.deepEqual(await w.s.take(BOB, token(0x41), at(1, 2)), { result: 'same', was: 'token', recheckOwed: false }); // the caller owes nothing for it
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: '41'.repeat(32), at: { era: 1, seq: '2' }, recheck: false });
  await w.s.take(CAROL, NONE, at(1, 1));
  assert.deepEqual(await w.s.take(CAROL, NONE, at(1, 2)), { result: 'same', was: 'not-permitted', recheckOwed: true }); // the mark from (1, 1) was never cleared
  assert.deepEqual(await w.stored(CAROL), { v: 1, state: 'not-permitted', at: { era: 1, seq: '2' }, recheck: true });
  assert.deepEqual(await w.s.recheckDone(CAROL, at(1, 2)), { recheckOwed: false });
  assert.deepEqual(await w.s.take(CAROL, NONE, at(1, 3)), { result: 'same', was: 'not-permitted', recheckOwed: false });
});

test('H21 recheckDone clears only for the position the caller acted on: a newer change that landed meanwhile keeps its own mark, and an older, a newer or another era\'s position clears nothing', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x51), at(3, 5));
  // while the caller is busy hiding for (3, 5), the contact's next change lands
  await w.s.take(BOB, NONE, at(3, 6));
  const blob = w.kv.m.get(await keyOf(BOB)), swaps = w.kv.swaps;
  assert.deepEqual(await w.s.recheckDone(BOB, at(3, 5)), { recheckOwed: true }); // the work done was for the token; the hide for "none" is still owed
  for (const p of [at(3, 7), at(2, 6), at(4, 6), at(0, 0)]) assert.deepEqual(await w.s.recheckDone(BOB, p), { recheckOwed: true }, `${p.era}/${p.seq}`);
  assert.equal(w.kv.m.get(await keyOf(BOB)), blob); // nothing was written
  assert.equal(w.kv.swaps, swaps);
  assert.deepEqual(await w.s.take(BOB, NONE, at(3, 6)), { result: 'again', was: 'not-permitted', recheckOwed: true });
  assert.deepEqual(await w.s.recheckDone(BOB, at(3, 6)), { recheckOwed: false });
  // nothing owed: nothing is written, at any position, and a contact with no row owes nothing and gets no row
  const cleared = w.kv.m.get(await keyOf(BOB)), after = w.kv.swaps;
  assert.deepEqual(await w.s.recheckDone(BOB, at(3, 6)), { recheckOwed: false });
  assert.deepEqual(await w.s.recheckDone(BOB, at(9, 9)), { recheckOwed: false });
  assert.deepEqual(await w.s.recheckDone(DAVE, at(1, 1)), { recheckOwed: false });
  assert.equal(w.kv.m.get(await keyOf(BOB)), cleared);
  assert.equal(w.kv.swaps, after);
  assert.equal(w.kv.m.size, 1);
  // a lost swap reads again and still clears
  await w.s.take(BOB, token(0x52), at(3, 7));
  w.kv.loseNext = 1;
  assert.deepEqual(await w.s.recheckDone(BOB, at(3, 7)), { recheckOwed: false });
  assert.equal((await w.stored(BOB)).recheck, false);
  // the bigint number is compared as a number
  const big = BigInt('18446744073709551616');
  await w.s.take(BOB, NONE, { era: 3, seq: big });
  assert.deepEqual(await w.s.recheckDone(BOB, { era: 3, seq: big - BigInt(1) }), { recheckOwed: true });
  assert.deepEqual(await w.s.recheckDone(BOB, { era: 3, seq: big }), { recheckOwed: false });
  // a newer change lands right after recheckDone read the row, before its swap is built: that change's state and its mark both stand
  await w.s.take(BOB, token(0x53), at(4, 1));
  const undo = landAfterNextRead(w.kv, () => w.s.take(BOB, NONE, at(4, 2)));
  assert.deepEqual(await w.s.recheckDone(BOB, at(4, 1)), { recheckOwed: true });
  undo();
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'not-permitted', at: { era: 4, seq: '2' }, recheck: true });
});

test('H22 the mark outlives a forgotten order and is cleared only by a cell handed over afterwards; forget and wipeAll take it away with the row', async () => {
  const w = await world();
  await w.s.take(BOB, token(0x61), at(5, 50));
  await w.s.forgetOrder(BOB);
  assert.deepEqual(await w.stored(BOB), { v: 1, state: 'token', token: '61'.repeat(32), at: null, recheck: true }); // the position is gone, the mark is not
  // no position is kept, so no position can prove which change the caller acted on: nothing clears
  for (const p of [at(5, 50), at(0, 0), at(0, 1)]) assert.deepEqual(await w.s.recheckDone(BOB, p), { recheckOwed: true }, `${p.era}/${p.seq}`);
  // the contact's cell comes again under the new order: the same state, the mark still reported, and now it can be cleared
  assert.deepEqual(await w.s.take(BOB, token(0x61), at(0, 1)), { result: 'same', was: 'token', recheckOwed: true });
  assert.deepEqual(await w.s.recheckDone(BOB, at(5, 50)), { recheckOwed: true }); // the old order's position is not the kept one
  assert.deepEqual(await w.s.recheckDone(BOB, at(0, 1)), { recheckOwed: false });
  // forgetting the order of a row with no mark leaves it without one
  await w.s.forgetOrder(BOB);
  assert.equal((await w.stored(BOB)).recheck, false);
  // back to nothing yet: the row is gone and its mark with it; the next cell is a change again
  await w.s.take(CAROL, NONE, at(1, 1));
  await w.s.forget(CAROL);
  assert.deepEqual(await w.s.recheckDone(CAROL, at(1, 1)), { recheckOwed: false });
  assert.deepEqual(await w.s.take(CAROL, NONE, at(1, 1)), { result: 'stored', was: 'nothing-yet', recheckOwed: true });
  await w.s.wipeAll();
  assert.deepEqual(await w.s.recheckDone(CAROL, at(1, 1)), { recheckOwed: false });
  assert.deepEqual(await w.s.recheckDone(BOB, at(0, 1)), { recheckOwed: false });
  assert.equal(w.kv.m.size, 0);
});
