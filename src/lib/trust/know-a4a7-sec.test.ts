// A4 + A7, the security read's probes: an owed table that answers an ASK still goes as a hide, and a new pair key sends the
// Trust field again as a break (the field letter may have died with the old key). The world() fixture is the same as know-a4a7.test.ts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { CarrierKeySets, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { myKnowSlot } from './know-slot';
import { KNOW_LETTER_FIELD_BYTES, readKnowLetter } from './know-letter';
import { createSealedKnowViewerStore, knowViewerLeave, knowViewerSendRows, type KnowViewerLeaveDeps } from './know-viewer-store';
import type { KnowViewerRow } from './know-viewer-plan';
import { createKnowSender, type KnowBookEntry, type KnowSenderDeps } from './know-wiring';

const me = 'ab'.repeat(32), V = '10'.repeat(32), A = '2a'.repeat(32), B = '3b'.repeat(32);
const keyOf = (peer: string) => new Uint8Array(createHash('sha256').update('K' + peer).digest());
const rowIdOf = async (viewer: string) => createHmac('sha256', 'fixture').update(viewer).digest('hex');
const entry = (peer: string, over: Partial<KnowBookEntry> = {}): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible', ...over });
const slotFor = (contact: string) => myKnowSlot({ K: keyOf(contact), myFp: me, peerFp: contact, viewerFp: V });

/** Whether any 32 bytes of the letter's body are that contact's slot (a FULL's places or a SMALL's entries). */
const carries = (out: CarrierOutgoing, contact: string) => Buffer.from(out.body).includes(Buffer.from(slotFor(contact)));

async function world() {
  const rows = new Map<string, string>();
  const secret = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const enc = (s: string) => new TextEncoder().encode(s);
  const sealer = {
    async seal(aad: string, value: unknown) {
      const iv = randomBytes(12);
      const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(aad) }, secret, enc(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(c)]).toString('base64');
    },
    async open(aad: string, blob: string) {
      const b = Buffer.from(blob, 'base64');
      return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc(aad) }, secret, b.subarray(12))));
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
  const deps: KnowViewerLeaveDeps = {
    owner: me, rowIdOf, keys: (p) => kv.keys(p), sealer, unlocked: () => true,
    get: async (key) => (rows.has(key) ? { value: rows.get(key) } : undefined),
  };
  type Pins = { key: string; row: { value: unknown } | null }[];
  type Writes = { key: string; blob: string | undefined }[];
  const commit = (pins: Pins, writes: Writes): boolean => {
    if (!pins.every((p) => (p.row === null ? !rows.has(p.key) : rows.get(p.key) === p.row.value))) return false;
    for (const w of writes) { if (w.blob === undefined) rows.delete(w.key); else rows.set(w.key, w.blob); }
    return true;
  };
  async function sendRows(viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>) {
    for (let i = 0; i < 8; i++) {
      const s = await knowViewerSendRows(deps, viewer, decide);
      if (commit(s.pins, s.writes) && !s.wiped) return s.row;
    }
    throw new Error('a send kept losing');
  }
  const book = new Map<string, KnowBookEntry>([[V, entry(V)], [A, entry(A)], [B, entry(B)]]);
  /** What a Remove or a Block commits: the counter and the person's own viewer row, and the person out of the book. */
  async function remove(person: string) {
    const l = await knowViewerLeave(deps, person);
    const pins = [...l.pins, ...(l.count ? [{ key: l.count.key, row: l.count.row }] : [])];
    const writes = [...l.writes, ...(l.count ? [{ key: l.count.key, blob: l.count.blob }] : [])];
    assert.ok(commit(pins, writes));
    book.delete(person);
  }
  const sets = new Map<string, CarrierKeySets | null>();
  const sent: CarrierOutgoing[] = [];
  const state = { sendFails: false, field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false };
  const clock = { now: 5_000_000 };
  let n = 0;
  const sd: KnowSenderDeps = {
    me,
    carrier: { async send(out) { if (state.sendFails) throw new Error('stopped'); sent.push(out); return { seq: BigInt(sent.length) }; } },
    book: async () => [...book.values()],
    keySets: async (peer) => (sets.has(peer) ? sets.get(peer)! : { current: { key: keyOf(peer), passId: 'p' }, others: [] }),
    sendRows,
    readRow: async (viewer) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; },
    clear: (viewer, id) => viewers.clear(viewer, id),
    trustField: async () => ({ field: state.field, isBreak: state.isBreak }),
    random: {
      bytes: (len) => new Uint8Array(createHash('sha512').update(`r${++n}`).digest().subarray(0, len)),
      index: (k) => createHash('sha256').update(`i${++n}`).digest().readUInt32BE(0) % k,
    },
    now: () => clock.now,
  };
  return { sender: createKnowSender(sd), book, sets, sent, state, clock, remove, viewers };
}


const k2 = () => ({ current: { key: new Uint8Array(createHash('sha256').update('K2' + V).digest()), passId: 'p2' }, others: [] });
const F = (n: number) => new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(n);
const fieldOf = (o: CarrierOutgoing): number | null => { if (o.kind === 'bulk') return null; const r = readKnowLetter(o.body); return r.state === 'read' ? r.field[0] : -1; };

/** B's hide waits; A is hidden too, so the waiting hide is dropped and a FULL is owed; A is shown again. */
async function owedHide() {
  const w = await world();
  await w.sender.run(V);
  const first = w.sent.length;
  w.state.sendFails = true;
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V));
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V));
  w.book.set(A, entry(A));
  w.state.sendFails = false;
  return { w, first };
}
test('P1 control: an owed FULL that carries a hide goes as a hide', async () => {
  const { w, first } = await owedHide();
  await w.sender.run(V);
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full && !carries(full, B));
  assert.equal(full.breakKind, true);
});
test('P1: the same owed FULL when the viewer ASKED meanwhile goes as a hide too', async () => {
  const { w, first } = await owedHide();
  await w.sender.run(V, { ask: true });
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full && !carries(full, B));
  assert.equal(full.breakKind, true);
});
async function relinkWithHide(ask: boolean) {
  const w = await world();
  await w.sender.run(V);
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await w.sender.run(V); // the hide is with the carrier, unacked; the new key drops it there
  const first = w.sent.length;
  w.sets.set(V, k2());
  await w.sender.run(V, ask ? { ask: true } : undefined);
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full && !carries(full, B));
  return full.breakKind;
}
test('P2 control: after a new key the FULL that replaces a lost hide goes as a hide', async () => { assert.equal(await relinkWithHide(false), true); });
test('P2: the same when the viewer asks after linking anew', async () => { assert.equal(await relinkWithHide(true), true); });

/** The Trust field changes 1 -> 2; its letter is stored but never left (stop) or is with the carrier unacked (taken). */
async function lostField(how: 'stop' | 'taken', relink: boolean) {
  const w = await world();
  w.state.field = F(1);
  await w.sender.run(V);
  const first = w.sent.length;
  w.state.field = F(2); w.state.isBreak = true;
  if (how === 'stop') { w.state.sendFails = true; await assert.rejects(w.sender.run(V)); w.state.sendFails = false; } else await w.sender.run(V);
  const from = how === 'stop' ? first : w.sent.length;
  if (relink) w.sets.set(V, k2());
  await w.sender.run(V);
  await w.sender.run(V);
  return w.sent.slice(from).map(fieldOf);
}
test('P3 control: a field letter a stop left behind goes at the next run (same key)', async () => { assert.ok((await lostField('stop', false)).includes(2)); });
test('P3: the same after a new key: the field still reaches the viewer', async () => { const f = await lostField('stop', true); assert.ok(f.includes(2), 'letters after the new key carry the fields ' + JSON.stringify(f)); });
test('P4: a field letter the carrier dropped with the old key is sent again', async () => { const f = await lostField('taken', true); assert.ok(f.includes(2), 'letters after the new key carry the fields ' + JSON.stringify(f)); });

test('P5: removed (not hidden) while a table waits AND a new key: nobody removed leaves', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V));
  await w.remove(A);
  w.sets.set(V, k2());
  w.state.sendFails = false;
  await w.sender.run(V);
  assert.ok(w.sent.length > 0);
  assert.ok(w.sent.every((o) => !carries(o, A)));
  const n = w.sent.length;
  await w.sender.run(V);
  assert.equal(w.sent.length, n, 'and then it is quiet');
});
test('P6: the key goes away and comes back the same: no second table', async () => {
  const w = await world();
  await w.sender.run(V);
  const n = w.sent.length;
  w.sets.set(V, null); await w.sender.run(V);
  w.sets.delete(V); await w.sender.run(V);
  assert.equal(w.sent.length, n);
});
test('P7: V itself is hidden while a table waits: only padding leaves', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V));
  w.book.set(V, entry(V, { visibility: 'hidden' }));
  w.state.sendFails = false;
  await w.sender.run(V);
  assert.ok(w.sent.length > 0 && w.sent.every((o) => !carries(o, A) && !carries(o, B)));
});
