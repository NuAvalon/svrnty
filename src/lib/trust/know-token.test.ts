// Run: npx tsx --test src/lib/trust/know-token.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  KNOW_TOKEN_CELL_BYTES,
  KnowGenerationChangedError,
  KnowGenerationOwedError,
  KnowKindChangedError,
  KnowTokenUnreadableError,
  buildTokenCell,
  createSealedKnowTokenStore,
  drawGeneration,
  knowCellFor,
  oweGeneration,
  readTokenCell,
  recordKinds,
  type KnowCell,
  type KnowGeneration,
  type KnowTokenWrite,
} from './know-token';
import type { KnowKV, KnowSealer } from './know-session-store';

const fp = (i: number) => i.toString(16).padStart(64, '0');
const OWNER = fp(0xa), BOB = fp(0xb), CAROL = fp(0xc), DAVE = fp(0xd);
const rng = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const KEY = `know_token:${OWNER}`, AAD = `know-token:${OWNER}`;
const ANSWER = 'answer:bob'; // stands for the caller's own stored answer

type Op = { key: string; expected: string | undefined; next: string | undefined };
/** In memory, for tests only. `swapAll` stands for the caller's one atomic write over several keys; `loseNext` makes that many swaps lose. */
function memKV(): KnowKV & { m: Map<string, string>; swapAll(ops: Op[]): Promise<boolean>; loseNext: number; swaps: number } {
  const m = new Map<string, string>();
  const kv = {
    m,
    loseNext: 0,
    swaps: 0,
    async get(k: string) { return m.get(k); },
    async swap(k: string, expected: string | undefined, next: string | undefined) { return kv.swapAll([{ key: k, expected, next }]); },
    async swapAll(ops: Op[]) {
      kv.swaps++;
      if (kv.loseNext > 0) { kv.loseNext--; return false; }
      if (!ops.every((o) => m.get(o.key) === o.expected)) return false;
      for (const o of ops) if (o.next === undefined) m.delete(o.key); else m.set(o.key, o.next);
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

async function world() {
  const kv = memKV(), { sealer, state } = await aesSealer();
  const open = () => createSealedKnowTokenStore({ kv, sealer, owner: OWNER, rng });
  /** The caller's one atomic write: its changed answer and the owed mark, both or neither. */
  const storeAnswer = async (answer: string, owe: KnowTokenWrite) => kv.swapAll([{ key: ANSWER, expected: kv.m.get(ANSWER), next: answer }, owe]);
  const stored = async () => (await sealer.open(AAD, kv.m.get(KEY)!)) as Record<string, unknown>;
  return { kv, sealer, state, open, storeAnswer, stored };
}

const tokenOf = (cell: Uint8Array): string => {
  const r = readTokenCell(cell);
  assert.ok(r && r.kind === 'token');
  return hex(r.token);
};

// ── the cell ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('C1 a cell is 33 bytes under format byte 0x01: the token, or 32 zero bytes for "none"; both kinds have one length and one format byte', () => {
  const token = rng(32);
  const t = buildTokenCell({ kind: 'token', token }), n = buildTokenCell({ kind: 'none' });
  assert.equal(KNOW_TOKEN_CELL_BYTES, 33);
  assert.equal(t.length, 33);
  assert.equal(n.length, 33);
  assert.equal(t[0], 0x01);
  assert.equal(n[0], 0x01);
  assert.equal(hex(t.subarray(1)), hex(token));
  assert.equal(hex(n.subarray(1)), '00'.repeat(32));
  assert.deepEqual(readTokenCell(t), { kind: 'token', token });
  assert.deepEqual(readTokenCell(n), { kind: 'none' });
});

test('C2 "none" is a mark: a cell of 32 zero bytes is never read as a token, and a read "none" carries no bytes', () => {
  const read = readTokenCell(Uint8Array.from([0x01, ...new Uint8Array(32)]));
  assert.ok(read);
  assert.equal(read.kind, 'none');
  assert.deepEqual(Object.keys(read), ['kind']); // no field that could hold bytes
  const none: Extract<KnowCell, { kind: 'none' }> = { kind: 'none' };
  // @ts-expect-error the type of "none" has no token: there is nothing to hand to a caller that wants bytes
  assert.equal(none.token, undefined);
  // one non-zero bit anywhere makes it a token
  for (const at of [1, 17, 32]) {
    const cell = new Uint8Array(33);
    cell[0] = 0x01;
    cell[at] = 0x80;
    assert.equal(readTokenCell(cell)?.kind, 'token');
  }
});

test('C3 the reader is strict: another length, another format byte or a value that is not bytes reads as null', () => {
  const good = buildTokenCell({ kind: 'token', token: rng(32) });
  assert.equal(readTokenCell(good.subarray(0, 32)), null);
  assert.equal(readTokenCell(Uint8Array.from([...good, 0])), null);
  assert.equal(readTokenCell(new Uint8Array(0)), null);
  for (const format of [0x00, 0x02, 0xff]) assert.equal(readTokenCell(Uint8Array.from([format, ...good.subarray(1)])), null);
  assert.equal(readTokenCell(Uint8Array.from([0x00, ...new Uint8Array(32)])), null); // "none" under another format byte is not "none"
  assert.equal(readTokenCell(hex(good) as never), null);
  assert.equal(readTokenCell([...good] as never), null);
});

test('C4 the builder refuses 32 zero bytes as a token, a token of another length and an unknown kind', () => {
  assert.throws(() => buildTokenCell({ kind: 'token', token: new Uint8Array(32) }), /never all zero/);
  assert.throws(() => buildTokenCell({ kind: 'token', token: rng(31) }), /32 bytes/);
  assert.throws(() => buildTokenCell({ kind: 'token', token: rng(33) }), /32 bytes/);
  assert.throws(() => buildTokenCell({ kind: 'token' } as never), /32 bytes/);
  assert.throws(() => buildTokenCell({ kind: 'both', token: rng(32) } as never), /unknown kind/);
});

// ── the generation, pure ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('G1 a draw of 32 zero bytes is drawn again; a source that only returns zero bytes or the wrong length stops the draw', () => {
  const draws = [new Uint8Array(32), new Uint8Array(32), Uint8Array.from({ length: 32 }, (_, i) => i + 1)];
  let calls = 0;
  const g = drawGeneration(null, () => draws[calls++]);
  assert.equal(calls, 3);
  assert.equal(hex(g.token), hex(draws[2]));
  assert.deepEqual({ state: g.state, serial: g.serial }, { state: 'drawn', serial: 1 });
  assert.throws(() => drawGeneration(null, (n) => new Uint8Array(n)), /keeps returning zero bytes/);
  assert.throws(() => drawGeneration(null, () => rng(16)), /did not return 32 bytes/);
  assert.throws(() => drawGeneration(null, () => 'x'.repeat(32) as never), /did not return 32 bytes/);
});

test('G2 the serial counts generations: absent draws 1, each draw is the serial after the one before, and owing does not count', () => {
  const g1 = drawGeneration(null, rng);
  const owed = oweGeneration(g1);
  const g2 = drawGeneration(owed, rng);
  assert.deepEqual([g1.serial, owed.serial, g2.serial], [1, 1, 2]);
  assert.deepEqual(oweGeneration(null), { state: 'owed', serial: 0 });
  assert.deepEqual(oweGeneration(owed), owed);
  assert.equal(drawGeneration(oweGeneration(null), rng).serial, 1);
  assert.notEqual(hex(g1.token), hex(g2.token));
  assert.throws(() => drawGeneration({ state: 'owed', serial: Number.MAX_SAFE_INTEGER }, rng), /out of range/);
});

test('G3 an owed generation holds no token: the old one is gone from the record, and no cell can be built from it', () => {
  const g1 = drawGeneration(null, rng);
  const owed = oweGeneration(g1);
  assert.deepEqual(Object.keys(owed).sort(), ['serial', 'state']);
  assert.ok(!JSON.stringify(owed).includes(hex(g1.token)));
  assert.ok(!('given' in owed)); // the kinds given under the old token are gone with it
  assert.throws(() => knowCellFor(owed as never, BOB), KnowGenerationOwedError);
  assert.throws(() => knowCellFor(null as never, BOB), KnowGenerationOwedError);
  assert.throws(() => recordKinds(owed as never, [{ contact: BOB, kind: 'none' }]), KnowGenerationOwedError);
  assert.throws(() => recordKinds(null as never, []), KnowGenerationOwedError);
});

test('G4 the cell for a contact is a pure function of the generation record: byte-equal on every build, the token only where "token" is recorded, and no cell where nothing is', () => {
  const g = recordKinds(drawGeneration(null, rng), [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }]);
  const first = knowCellFor(g, BOB);
  for (let i = 0; i < 5; i++) assert.equal(hex(knowCellFor(g, BOB)), hex(first));
  assert.equal(tokenOf(first), hex(g.token));
  assert.equal(hex(knowCellFor(g, CAROL)), `01${'00'.repeat(32)}`);
  // no recorded kind, no cell: there is no default kind, and a kind handed in where a contact belongs is not a contact
  for (const who of [DAVE, undefined, 'token', 'none', '']) assert.throws(() => knowCellFor(g, who as never), /no kind is recorded/);
  assert.throws(() => knowCellFor(drawGeneration(null, rng), BOB), /no kind is recorded/); // a fresh generation has decided for nobody
});

test('G5 a contact\'s kind is decided once per generation: the first is recorded, the same again changes nothing, the other is refused and the batch with it records nothing', () => {
  const g0 = drawGeneration(null, rng);
  assert.equal(g0.given.size, 0);
  const g1 = recordKinds(g0, [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }]);
  assert.deepEqual([...g1.given], [[BOB, 'token'], [CAROL, 'none']]);
  assert.equal(g0.given.size, 0); // the generation handed in is not written on
  assert.equal(hex(g1.token), hex(g0.token)); // recording a kind never touches the token
  assert.equal(g1.serial, g0.serial);
  assert.equal(recordKinds(g1, [{ contact: CAROL, kind: 'none' }, { contact: BOB, kind: 'token' }]), g1); // nothing new: the very same record, nothing to store
  assert.equal(recordKinds(g1, []), g1);
  assert.throws(() => recordKinds(g1, [{ contact: BOB, kind: 'none' }]), KnowKindChangedError);
  assert.throws(() => recordKinds(g1, [{ contact: CAROL, kind: 'token' }]), KnowKindChangedError);
  assert.throws(() => recordKinds(g1, [{ contact: DAVE, kind: 'token' }, { contact: BOB, kind: 'none' }]), KnowKindChangedError);
  assert.throws(() => recordKinds(g1, [{ contact: DAVE, kind: 'token' }, { contact: DAVE, kind: 'none' }]), KnowKindChangedError); // inside one batch too
  assert.deepEqual([...g1.given.keys()], [BOB, CAROL]); // the refused batches left Dave undecided
  for (const kind of [undefined, true, 'on', 'TOKEN', '']) assert.throws(() => recordKinds(g1, [{ contact: DAVE, kind: kind as never }]), /unknown kind/);
  for (const contact of ['bob', BOB.toUpperCase(), 5, null]) assert.throws(() => recordKinds(g1, [{ contact: contact as never, kind: 'none' }]), /canonical/);
  assert.throws(() => recordKinds(g1, [null as never]), /canonical/);
  // the kinds are gone with their generation: the next one decides afresh
  const g2 = drawGeneration(oweGeneration(g1), rng);
  assert.equal(g2.given.size, 0);
  assert.deepEqual([...recordKinds(g2, [{ contact: BOB, kind: 'none' }]).given], [[BOB, 'none']]);
});

// ── the sealed store ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('T1 nothing stored: no cell is built until the first draw; the draw stores one sealed record under the owner\'s key and the token is not in the blob', async () => {
  const w = await world(), s = w.open();
  await assert.rejects(s.cells(1, [{ contact: BOB, kind: 'token' }]), KnowGenerationOwedError);
  await assert.rejects(s.cells(1, [{ contact: BOB, kind: 'none' }]), KnowGenerationOwedError);
  assert.equal(w.kv.m.size, 0);
  assert.deepEqual(await s.drawIfOwed(), { serial: 1, drew: true, issueOwed: true });
  assert.deepEqual([...w.kv.m.keys()], [KEY]);
  assert.deepEqual((await w.stored()).given, {}); // a fresh generation has decided for nobody
  const [cell] = await s.cells(1, [{ contact: BOB, kind: 'token' }]);
  const token = tokenOf(cell);
  assert.deepEqual(await w.stored(), { v: 1, serial: 1, token, given: { [BOB]: 'token' }, issued: false });
  assert.deepEqual([...w.kv.m.keys()], [KEY]); // still the one record
  const blob = w.kv.m.get(KEY)!;
  assert.ok(!blob.includes(token) && !Buffer.from(blob, 'base64').toString('latin1').includes(token));
  assert.ok(!Buffer.from(blob, 'base64').toString('hex').includes(token));
});

test('T2 a drawn generation is not drawn again: every start after the first leaves the record and the token as they are', async () => {
  const w = await world(), s = w.open();
  await s.drawIfOwed();
  const [cell] = await s.cells(1, [{ contact: BOB, kind: 'token' }]);
  const blob = w.kv.m.get(KEY);
  for (let i = 0; i < 3; i++) assert.deepEqual(await w.open().drawIfOwed(), { serial: 1, drew: false, issueOwed: true });
  assert.equal(w.kv.m.get(KEY), blob);
  assert.equal(hex((await w.open().cells(1, [{ contact: BOB, kind: 'token' }]))[0]), hex(cell));
});

test('T3 inside one generation the cell built for one contact is byte-equal every time: again, in a batch, after a restart; every permitted contact holds the same token; no build draws', async () => {
  const w = await world();
  let draws = 0;
  const counting = (n: number) => { draws++; return rng(n); };
  const open = () => createSealedKnowTokenStore({ kv: w.kv, sealer: w.sealer, owner: OWNER, rng: counting });
  const s = open();
  const { serial } = await s.drawIfOwed();
  const [first] = await s.cells(serial, [{ contact: BOB, kind: 'token' }]);
  const blob = w.kv.m.get(KEY), swaps = w.kv.swaps;
  for (let i = 0; i < 4; i++) assert.equal(hex((await s.cells(serial, [{ contact: BOB, kind: 'token' }]))[0]), hex(first));
  assert.equal(hex((await open().cells(serial, [{ contact: BOB, kind: 'token' }]))[0]), hex(first)); // after a restart
  assert.equal(w.kv.m.get(KEY), blob); // a build that repeats a recorded kind writes nothing
  assert.equal(w.kv.swaps, swaps);
  const batch = await s.cells(serial, [{ contact: CAROL, kind: 'none' }, { contact: BOB, kind: 'token' }, { contact: DAVE, kind: 'token' }]);
  assert.deepEqual(batch.map(hex), [`01${'00'.repeat(32)}`, hex(first), hex(first)]); // the order asked; one token for everyone permitted
  assert.equal(w.kv.swaps, swaps + 1); // Carol's and Dave's kinds went into the record in one write
  assert.deepEqual(await w.stored(), { v: 1, serial, token: tokenOf(first), given: { [BOB]: 'token', [CAROL]: 'none', [DAVE]: 'token' }, issued: false });
  assert.deepEqual((await open().cells(serial, [{ contact: DAVE, kind: 'token' }, { contact: CAROL, kind: 'none' }, { contact: BOB, kind: 'token' }])).map(hex),
    [hex(first), `01${'00'.repeat(32)}`, hex(first)]);
  assert.equal(w.kv.swaps, swaps + 1);
  assert.deepEqual(await s.cells(serial, []), []);
  assert.equal(draws, 1); // the one draw of the generation: no send path draws
});

test('T4 a stop between the owed mark and the draw: nothing is issued, by any store over that record, until the draw has happened; then only the new token is', async () => {
  const w = await world(), before = w.open();
  const { serial } = await before.drawIfOwed();
  const oldToken = tokenOf((await before.cells(serial, [{ contact: BOB, kind: 'token' }]))[0]);
  // the owner hides from Bob: the answer and the owed mark are ONE write
  assert.equal(await w.storeAnswer('private', await before.oweOp()), true);
  assert.deepEqual(await w.stored(), { v: 1, serial: 1, owed: true }); // the old token is gone from the record
  // the app stops here; a fresh start that has not drawn yet issues nothing, and neither does the object from before the stop
  for (const s of [w.open(), before]) {
    for (const kind of ['token', 'none'] as const) {
      await assert.rejects(s.cells(serial, [{ contact: BOB, kind }]), KnowGenerationOwedError);
      await assert.rejects(s.cells(serial + 1, [{ contact: CAROL, kind }]), KnowGenerationOwedError);
    }
  }
  const after = w.open();
  assert.deepEqual(await after.drawIfOwed(), { serial: 2, drew: true, issueOwed: true });
  await assert.rejects(after.cells(serial, [{ contact: CAROL, kind: 'token' }]), KnowGenerationChangedError); // the old serial is no longer served
  const cells = await after.cells(2, [{ contact: BOB, kind: 'none' }, { contact: CAROL, kind: 'token' }]);
  assert.deepEqual(readTokenCell(cells[0]), { kind: 'none' });
  const newToken = tokenOf(cells[1]);
  assert.notEqual(newToken, oldToken);
  // the mark is cleared in the write that stores the new token; the kinds are those of the new generation only
  assert.deepEqual(await w.stored(), { v: 1, serial: 2, token: newToken, given: { [BOB]: 'none', [CAROL]: 'token' }, issued: false });
});

test('T5 the owed mark and the answer are one write: when the record moved since oweOp was read, neither is stored', async () => {
  const w = await world(), s = w.open();
  await s.drawIfOwed();
  await w.storeAnswer('visible', await s.oweOp());
  const stale = await s.oweOp(); // read while owed
  await s.drawIfOwed(); // the record moves: generation 2
  const blob = w.kv.m.get(KEY);
  assert.equal(await w.storeAnswer('private', stale), false);
  assert.equal(w.kv.m.get(ANSWER), 'visible');
  assert.equal(w.kv.m.get(KEY), blob);
  assert.deepEqual(await s.drawIfOwed(), { serial: 2, drew: false, issueOwed: true }); // generation 2 stands: nothing is owed
  // read again, decide again: now both land
  assert.equal(await w.storeAnswer('private', await s.oweOp()), true);
  assert.equal(w.kv.m.get(ANSWER), 'private');
  await assert.rejects(s.cells(2, [{ contact: BOB, kind: 'none' }]), KnowGenerationOwedError);
});

test('T6 owing twice before a draw is one owed generation; owing with nothing stored counts from 0', async () => {
  const w = await world(), s = w.open();
  const first = await s.oweOp();
  assert.equal(first.key, KEY);
  assert.equal(first.expected, undefined);
  assert.equal(await w.storeAnswer('private', first), true);
  assert.deepEqual(await w.stored(), { v: 1, serial: 0, owed: true });
  const again = await s.oweOp();
  assert.equal(again.next, again.expected); // already owed: the write only checks that it still is
  assert.equal(await w.storeAnswer('visible', again), true);
  assert.deepEqual(await s.drawIfOwed(), { serial: 1, drew: true, issueOwed: true });
  assert.deepEqual(await s.drawIfOwed(), { serial: 1, drew: false, issueOwed: true });
});

test('T7 a kind read under one generation is never put beside another generation\'s token: cells names its serial and refuses any other', async () => {
  const w = await world(), s = w.open();
  const g1 = await s.drawIfOwed();
  // the caller read "Bob: token" under generation 1; then Bob is hidden and generation 2 is drawn before the caller builds
  await w.storeAnswer('private', await s.oweOp());
  await s.drawIfOwed();
  await assert.rejects(s.cells(g1.serial, [{ contact: BOB, kind: 'token' }]), KnowGenerationChangedError);
  await assert.rejects(s.cells(3, [{ contact: BOB, kind: 'none' }]), KnowGenerationChangedError);
  await assert.rejects(s.cells(undefined as never, [{ contact: BOB, kind: 'none' }]), KnowGenerationChangedError);
  assert.equal((await s.cells(2, [{ contact: BOB, kind: 'none' }])).length, 1);
});

test('T8 a contact\'s kind does not change inside one generation: the other kind is refused, also after a restart; the batch with it builds nothing and records nothing; a new generation starts clean', async () => {
  const w = await world(), s = w.open();
  const { serial } = await s.drawIfOwed();
  await s.cells(serial, [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }]);
  // the same object, and a store opened after a restart: the kind is the record's, not a memory of this session
  for (const store of [s, w.open()]) {
    await assert.rejects(store.cells(serial, [{ contact: BOB, kind: 'none' }]), KnowKindChangedError);
    await assert.rejects(store.cells(serial, [{ contact: CAROL, kind: 'token' }]), KnowKindChangedError);
    await assert.rejects(store.cells(serial, [{ contact: DAVE, kind: 'token' }, { contact: DAVE, kind: 'none' }]), KnowKindChangedError); // inside one batch too
    await assert.rejects(store.cells(serial, [{ contact: fp(0xe), kind: 'token' }, { contact: BOB, kind: 'none' }]), KnowKindChangedError);
  }
  // the refused batches recorded nothing: Dave's and the other contact's first real cell may be either kind
  assert.deepEqual(Object.keys((await w.stored()).given as object), [BOB, CAROL]);
  assert.equal((await s.cells(serial, [{ contact: DAVE, kind: 'none' }])).length, 1);
  assert.equal((await w.open().cells(serial, [{ contact: fp(0xe), kind: 'none' }])).length, 1);
  await assert.rejects(w.open().cells(serial, [{ contact: DAVE, kind: 'token' }]), KnowKindChangedError); // and from then on that kind stands
  // the same kinds again are fine
  assert.equal((await s.cells(serial, [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }])).length, 2);
  // a change of the stored answer owes a new generation; there the kinds are decided afresh
  await w.storeAnswer('private', await s.oweOp());
  const next = await s.drawIfOwed();
  assert.equal((await s.cells(next.serial, [{ contact: BOB, kind: 'none' }, { contact: CAROL, kind: 'token' }])).length, 2);
  assert.deepEqual((await w.stored()).given, { [BOB]: 'none', [CAROL]: 'token' });
});

test('T9 cells refuses a contact that is not a canonical id and a kind that is neither "token" nor "none"; nothing but "token" gives the token', async () => {
  const w = await world(), s = w.open();
  const { serial } = await s.drawIfOwed();
  await assert.rejects(s.cells(serial, [{ contact: 'bob', kind: 'none' }]), /canonical/);
  await assert.rejects(s.cells(serial, [{ contact: BOB.toUpperCase(), kind: 'none' }]), /canonical/);
  await assert.rejects(s.cells(serial, [null as never]), /canonical/);
  for (const kind of [undefined, true, 'visible', 1]) await assert.rejects(s.cells(serial, [{ contact: BOB, kind: kind as never }]), /unknown kind/);
  assert.equal((await s.cells(serial, [{ contact: BOB, kind: 'none' }])).length, 1); // the refused asks recorded nothing for Bob
});

test('T10 FAIL-CLOSED: a locked record makes every call throw its own error; it is never read as "no token" and never written over', async () => {
  const w = await world(), s = w.open();
  const { serial } = await s.drawIfOwed();
  const blob = w.kv.m.get(KEY);
  w.state.locked = true;
  await assert.rejects(s.drawIfOwed(), KnowTokenUnreadableError);
  await assert.rejects(s.cells(serial, [{ contact: BOB, kind: 'token' }]), KnowTokenUnreadableError);
  await assert.rejects(s.cells(serial, [{ contact: BOB, kind: 'none' }]), KnowTokenUnreadableError);
  await assert.rejects(s.oweOp(), KnowTokenUnreadableError);
  assert.equal(w.kv.m.get(KEY), blob);
  assert.equal(w.kv.m.size, 1);
  w.state.locked = false;
  assert.deepEqual(await s.drawIfOwed(), { serial, drew: false, issueOwed: true }); // it opens again: the same generation, not a new one
});

test('T11 FAIL-CLOSED: a record sealed for another owner, garbage, and every value that is not exactly a v1 record are unreadable, never repaired', async () => {
  const w = await world(), s = w.open();
  const token = 'ab'.repeat(32);
  const given = { [BOB]: 'token', [CAROL]: 'none' };
  const bad: unknown[] = [
    { v: 2, serial: 1, token, given, issued: false }, // only the version is wrong
    { v: 1, serial: 1, token: '00'.repeat(32), given, issued: false }, // a zero token is never a token
    { v: 1, serial: 1, token: token.toUpperCase(), given, issued: false },
    { v: 1, serial: 1, token: token.slice(2), given, issued: false },
    { v: 1, serial: 1, token, given, issued: false, owed: true }, // a token beside the mark
    { v: 1, serial: 1, token, given, issued: false, owed: false },
    { v: 1, serial: 1, token, given, issued: false, extra: 1 },
    { v: 1, serial: 0, token, given, issued: false }, // a drawn generation is at least the first
    { v: 1, serial: 1.5, token, given, issued: false },
    { v: 1, serial: '1', token, given, issued: false },
    { v: 1, token, given, issued: false },
    { serial: 1, token, given, issued: false },
    // the kinds are always there and are nothing but "token" or "none" under a canonical id
    { v: 1, serial: 1, token, issued: false },
    { v: 1, serial: 1, token, given: null, issued: false },
    { v: 1, serial: 1, token, given: [], issued: false },
    { v: 1, serial: 1, token, given: [[BOB, 'token']], issued: false },
    { v: 1, serial: 1, token, given: 'none', issued: false },
    { v: 1, serial: 1, token, given: { bob: 'token' }, issued: false },
    { v: 1, serial: 1, token, given: { [BOB.toUpperCase()]: 'token' }, issued: false },
    { v: 1, serial: 1, token, given: { [BOB]: 'visible' }, issued: false },
    { v: 1, serial: 1, token, given: { [BOB]: true }, issued: false },
    { v: 1, serial: 1, token, given: { [BOB]: 'token', [CAROL]: null }, issued: false },
    { v: 1, serial: 1, given, issued: false },
    // a drawn record says whether it was issued: true or false, never missing or anything else; the owed shape never says it
    { v: 1, serial: 1, token, given: {} },
    { v: 1, serial: 1, token, given: {}, issued: 'yes' },
    { v: 1, serial: 1, token, given: {}, issued: null },
    { v: 1, serial: 1, token, given: {}, issued: 0 },
    { v: 1, serial: 1, owed: true, issued: false },
    // the owed shape holds the serial and the mark, nothing else
    { v: 1, serial: -1, owed: true },
    { v: 1, serial: 1, owed: false },
    { v: 1, serial: 1, owed: 'yes' },
    { v: 1, serial: 1, owed: true, given: {} },
    { v: 1, serial: 1, owed: true, token },
    { v: 1, serial: 1 },
    [1, 1, token],
    null,
    'token',
  ];
  for (const value of bad) {
    const blob = await w.sealer.seal(AAD, value);
    w.kv.m.set(KEY, blob);
    await assert.rejects(s.drawIfOwed(), KnowTokenUnreadableError, JSON.stringify(value));
    await assert.rejects(s.cells(1, [{ contact: BOB, kind: 'none' }]), KnowTokenUnreadableError, JSON.stringify(value));
    await assert.rejects(s.oweOp(), KnowTokenUnreadableError, JSON.stringify(value));
    assert.equal(w.kv.m.get(KEY), blob);
  }
  // sealed for another owner, or for another row family, then moved under this key
  for (const aad of [`know-token:${fp(0xf)}`, `know-run:${OWNER}`]) {
    w.kv.m.set(KEY, await w.sealer.seal(aad, { v: 1, serial: 1, token, given: {}, issued: false }));
    await assert.rejects(s.drawIfOwed(), KnowTokenUnreadableError);
    await assert.rejects(s.cells(1, [{ contact: BOB, kind: 'token' }]), KnowTokenUnreadableError);
  }
  w.kv.m.set(KEY, 'not a sealed blob');
  await assert.rejects(s.drawIfOwed(), KnowTokenUnreadableError);
  assert.equal(w.kv.m.get(KEY), 'not a sealed blob');
  // the two v1 shapes do open, and the kinds in a stored record are the ones that stand
  w.kv.m.set(KEY, await w.sealer.seal(AAD, { v: 1, serial: 7, token, given: {}, issued: false }));
  assert.equal(tokenOf((await s.cells(7, [{ contact: BOB, kind: 'token' }]))[0]), token);
  w.kv.m.set(KEY, await w.sealer.seal(AAD, { v: 1, serial: 7, token, given: { [BOB]: 'none' }, issued: false }));
  await assert.rejects(s.cells(7, [{ contact: BOB, kind: 'token' }]), KnowKindChangedError);
  assert.deepEqual(readTokenCell((await s.cells(7, [{ contact: BOB, kind: 'none' }]))[0]), { kind: 'none' });
  w.kv.m.set(KEY, await w.sealer.seal(AAD, { v: 1, serial: 7, owed: true }));
  assert.deepEqual(await s.drawIfOwed(), { serial: 8, drew: true, issueOwed: true });
});

test('T12 the draw is one swap on the exact record read: a lost swap reads again, and a draw that already happened elsewhere is not repeated', async () => {
  const w = await world(), s = w.open(), other = w.open();
  w.kv.loseNext = 1;
  assert.deepEqual(await s.drawIfOwed(), { serial: 1, drew: true, issueOwed: true }); // lost once, then drew
  await w.storeAnswer('private', await s.oweOp());
  // another tab draws generation 2 between this one's read and its swap
  const realSwap = w.kv.swapAll.bind(w.kv);
  let raced = false;
  w.kv.swapAll = async (ops) => {
    if (!raced) { raced = true; await other.drawIfOwed(); }
    return realSwap(ops);
  };
  assert.deepEqual(await s.drawIfOwed(), { serial: 2, drew: false, issueOwed: true }); // the other draw stands; no third generation
  assert.equal((await w.stored()).serial, 2);
  w.kv.swapAll = realSwap;
  await w.storeAnswer('visible', await s.oweOp());
  // the other tab draws right after this one read the owed record, before its swap is built: the generation drawn on the old read is not written
  const undo = landAfterNextRead(w.kv, () => other.drawIfOwed());
  assert.deepEqual(await s.drawIfOwed(), { serial: 3, drew: false, issueOwed: true });
  undo();
  assert.equal((await w.stored()).serial, 3);
  await w.storeAnswer('private', await s.oweOp());
  w.kv.loseNext = 99;
  await assert.rejects(s.drawIfOwed(), /kept changing/);
});

test('T13 the store refuses an owner that is not a canonical id and a missing dependency: there are no defaults', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  assert.throws(() => createSealedKnowTokenStore({ kv, sealer, owner: 'me', rng }), /canonical/);
  assert.throws(() => createSealedKnowTokenStore({ kv, sealer, owner: OWNER } as never), /no defaults/);
  assert.throws(() => createSealedKnowTokenStore({ kv, owner: OWNER, rng } as never), /no defaults/);
  assert.throws(() => createSealedKnowTokenStore({ sealer, owner: OWNER, rng } as never), /no defaults/);
});

test('T14 a zero draw never becomes the stored token: the store draws again and the record holds the next draw', async () => {
  const kv = memKV(), { sealer } = await aesSealer();
  const draws = [new Uint8Array(32), Uint8Array.from({ length: 32 }, () => 7)];
  let calls = 0;
  const s = createSealedKnowTokenStore({ kv, sealer, owner: OWNER, rng: () => draws[calls++] });
  await s.drawIfOwed();
  assert.equal(calls, 2);
  assert.equal(tokenOf((await s.cells(1, [{ contact: BOB, kind: 'token' }]))[0]), '07'.repeat(32));
  const stuck = createSealedKnowTokenStore({ kv: memKV(), sealer, owner: OWNER, rng: (n) => new Uint8Array(n) });
  await assert.rejects(stuck.drawIfOwed(), /keeps returning zero bytes/);
});

test('T15 the generation type keeps the token out of an owed record', () => {
  const owed: KnowGeneration = oweGeneration(null);
  // @ts-expect-error only a drawn generation has a token
  assert.equal(owed.token, undefined);
});

test('T16 a kind is recorded BEFORE its cell is handed out, in one swap on the exact record read: a lost swap reads again; of two differing decisions made at once one stands; a write that never lands hands out nothing', async () => {
  const w = await world(), s = w.open(), other = w.open();
  const { serial } = await s.drawIfOwed();
  w.kv.loseNext = 1;
  const [cell] = await s.cells(serial, [{ contact: BOB, kind: 'token' }]); // lost once, then recorded
  assert.deepEqual(await w.stored(), { v: 1, serial, token: tokenOf(cell), given: { [BOB]: 'token' }, issued: false });
  // another tab decides "none" for Carol between this one's read and its swap: this one's "token" is refused, not built
  const realSwap = w.kv.swapAll.bind(w.kv);
  let raced = false;
  w.kv.swapAll = async (ops) => {
    if (!raced) { raced = true; await other.cells(serial, [{ contact: CAROL, kind: 'none' }]); }
    return realSwap(ops);
  };
  await assert.rejects(s.cells(serial, [{ contact: CAROL, kind: 'token' }]), KnowKindChangedError);
  assert.deepEqual((await w.stored()).given, { [BOB]: 'token', [CAROL]: 'none' });
  // the same decision made twice at once is one decision
  raced = false;
  w.kv.swapAll = async (ops) => {
    if (!raced) { raced = true; await other.cells(serial, [{ contact: DAVE, kind: 'token' }]); }
    return realSwap(ops);
  };
  assert.equal(hex((await s.cells(serial, [{ contact: DAVE, kind: 'token' }]))[0]), hex(cell));
  // a generation becomes owed between the read and the swap: no cell, and the kind is not recorded anywhere
  raced = false;
  w.kv.swapAll = async (ops) => {
    if (!raced) { raced = true; await w.storeAnswer('private', await other.oweOp()); }
    return realSwap(ops);
  };
  await assert.rejects(s.cells(serial, [{ contact: fp(0xe), kind: 'token' }]), KnowGenerationOwedError);
  assert.deepEqual(await w.stored(), { v: 1, serial, owed: true });
  w.kv.swapAll = realSwap;
  // a record whose write never lands: the cell is not handed out
  const next = await s.drawIfOwed();
  w.kv.loseNext = 99;
  await assert.rejects(s.cells(next.serial, [{ contact: BOB, kind: 'token' }]), /kept changing/);
  w.kv.loseNext = 0;
  assert.deepEqual((await w.stored()).given, {});
  // the other tab records "none" for Carol right after this one read the record, before its swap is built: "token" decided on the old read is not written
  const undo = landAfterNextRead(w.kv, () => other.cells(next.serial, [{ contact: CAROL, kind: 'none' }]));
  await assert.rejects(s.cells(next.serial, [{ contact: CAROL, kind: 'token' }]), KnowKindChangedError);
  undo();
  assert.deepEqual((await w.stored()).given, { [CAROL]: 'none' });
});

test('T17 a kind decided before a stop stands after it: a start that reads the other answer for that contact builds no cell until a new generation is drawn', async () => {
  const w = await world();
  const { serial } = await w.open().drawIfOwed();
  const [before] = await w.open().cells(serial, [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }]);
  // the app stops. Something changed what the caller reads for Bob and for Carol WITHOUT owing a generation.
  const after = w.open();
  assert.deepEqual(await after.drawIfOwed(), { serial, drew: false, issueOwed: true });
  await assert.rejects(after.cells(serial, [{ contact: BOB, kind: 'none' }]), KnowKindChangedError); // Bob is not told "none" under a token he holds
  await assert.rejects(after.cells(serial, [{ contact: CAROL, kind: 'token' }]), KnowKindChangedError); // Carol is not handed the live token
  assert.equal(hex((await after.cells(serial, [{ contact: BOB, kind: 'token' }]))[0]), hex(before)); // the recorded kind still builds the same bytes
  // the way out is the rule itself: the change owes a generation, and under the new one both kinds are decided afresh
  await w.storeAnswer('swapped', await after.oweOp());
  const next = await w.open().drawIfOwed();
  const cells = await w.open().cells(next.serial, [{ contact: BOB, kind: 'none' }, { contact: CAROL, kind: 'token' }]);
  assert.deepEqual(readTokenCell(cells[0]), { kind: 'none' });
  assert.notEqual(tokenOf(cells[1]), tokenOf(before));
});

test('T-ISSUED a generation drawn and never handed off is still owed to everyone after a stop: the next start says so, the cells are the same bytes, and only markIssued under that serial ends it', async () => {
  const w = await world();
  const s = w.open();
  const { serial } = await s.drawIfOwed();
  const [cell] = await s.cells(serial, [{ contact: BOB, kind: 'token' }, { contact: CAROL, kind: 'none' }]);
  // The app stops here: the cells never reached the carrier. A new start over the same record sees the hand-off still owed.
  const again = w.open();
  assert.deepEqual(await again.drawIfOwed(), { serial, drew: false, issueOwed: true });
  assert.equal(hex((await again.cells(serial, [{ contact: BOB, kind: 'token' }]))[0]), hex(cell), 'issued again, byte-equal');
  // Marked under another serial: refused, and nothing moves.
  const blob = w.kv.m.get(KEY);
  await assert.rejects(again.markIssued(serial + 1), KnowGenerationChangedError);
  assert.equal(w.kv.m.get(KEY), blob);
  // Marked under this serial: no longer owed, at this start or the next; marking twice changes nothing.
  await again.markIssued(serial);
  assert.equal((await w.stored()).issued, true);
  const marked = w.kv.m.get(KEY);
  await again.markIssued(serial);
  assert.equal(w.kv.m.get(KEY), marked);
  assert.deepEqual(await w.open().drawIfOwed(), { serial, drew: false, issueOwed: false });
  // A changed answer owes a new generation whatever issued said: drawn, it is owed to everyone again.
  const op = await again.oweOp();
  assert.equal(await w.kv.swapAll([{ key: ANSWER, expected: undefined, next: 'changed' }, { key: op.key, expected: op.expected, next: op.next }]), true);
  await assert.rejects(again.markIssued(serial), KnowGenerationOwedError);
  assert.deepEqual(await again.drawIfOwed(), { serial: serial + 1, drew: true, issueOwed: true });
  assert.equal((await w.stored()).issued, false);
});
