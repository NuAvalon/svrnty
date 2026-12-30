// A4 + A7 joined: the real sender on the real carrier over a new pair key, plan first or carrier first, the hide used or lost:
// nothing with the hidden contact arrives and exactly one table does. The world() fixture is the same as know-a4a7.test.ts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { CarrierKeySets, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { A as KA, B as KB, K2, PAIR, setKeys, world as carrierWorld } from '@/lib/carrier/update-carrier-test-kit';
import { myKnowSlot } from './know-slot';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { createSealedKnowViewerStore, knowViewerLeave, knowViewerSendRows, type KnowViewerLeaveDeps } from './know-viewer-store';
import type { KnowViewerRow } from './know-viewer-plan';
import { createKnowSender, type KnowBookEntry, type KnowSenderDeps } from './know-wiring';
import { KNOW_FEATURE, KNOW_FULL_FEATURE } from './know-wiring';

const me = KA, V = KB, A = '2a'.repeat(32), B = '3b'.repeat(32);
const keyOf = (peer: string) => new Uint8Array(createHash('sha256').update('K' + peer).digest());
const rowIdOf = async (viewer: string) => createHmac('sha256', 'fixture').update(viewer).digest('hex');
const entry = (peer: string, over: Partial<KnowBookEntry> = {}): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible', ...over });
const slotFor = (contact: string) => myKnowSlot({ K: keyOf(contact), myFp: me, peerFp: contact, viewerFp: V });

/** Whether any 32 bytes of the letter's body are that contact's slot (a FULL's places or a SMALL's entries). */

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
  const real: { c?: import('@/lib/carrier/update-carrier').UpdateCarrier } = {};
  const sd: KnowSenderDeps = {
    me,
    carrier: { async send(out) { if (state.sendFails) throw new Error('stopped'); sent.push(out); return real.c!.send(out); } },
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
  return { real, sender: createKnowSender(sd), book, sets, sent, state, clock, remove, viewers };
}



type Got = { feature: string; body: Uint8Array };
const has = (g: Got, c: string) => Buffer.from(g.body).includes(Buffer.from(slotFor(c)));
/** The real sender on the real carrier. The viewer used a table with A and B, then B's hide; our phone never saw the acks. Then a new pair key. */
async function joined(dies: string[] | undefined, order: 'plan-first' | 'carrier-first', tookHide: boolean) {
  const cw = carrierWorld();
  const t = { now: 1_000_000 };
  const a = cw.phone(KA, () => t.now, undefined, true, false, dies);
  const b = cw.phone(KB, () => t.now);
  const got: Got[] = [];
  for (const f of [KNOW_FEATURE, KNOW_FULL_FEATURE]) b.onDeliver(f, async (m) => { got.push({ feature: f, body: m.body.slice() }); });
  const w = await world();
  w.real.c = a;
  const cur = (k: Uint8Array) => ({ current: { key: k, passId: 'p' }, others: [] });
  w.sets.set(V, cur(PAIR));
  await w.sender.run(V);
  await cw.fetch(KB, KA, t.now);
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await w.sender.run(V);
  if (tookHide) await cw.fetch(KB, KA, t.now); else cw.boxes.set(KB, []);
  const before = got.length;
  await b.tick(t.now);
  cw.boxes.set(KA, []);
  setKeys(cw, KA, KB, K2, PAIR);
  w.sets.set(V, cur(K2));
  const round = async () => { t.now += 61_000; await a.tick(t.now); await cw.fetch(KB, KA, t.now); await b.tick(t.now); await cw.fetch(KA, KB, t.now); };
  if (order === 'carrier-first') for (let i = 0; i < 3; i++) await round();
  await w.sender.run(V);
  for (let i = 0; i < 8; i++) await round();
  return { before, after: got.slice(before) };
}
const DIES = [KNOW_FEATURE, KNOW_FULL_FEATURE];
for (const order of ['plan-first', 'carrier-first'] as const) for (const took of [true, false]) {
  test(`J ${order} hide ${took ? 'used' : 'lost'}: after the new key nothing with B comes, and a whole table does`, async () => {
    const r = await joined(DIES, order, took);
    assert.equal(r.before, took ? 2 : 1, 'control: what the viewer used before the new key');
    assert.ok(r.after.some((g) => g.feature === KNOW_FULL_FEATURE), 'a whole table arrives');
    assert.deepEqual(r.after.map((g) => has(g, B)), r.after.map(() => false), 'no letter after the new key holds B');
    assert.equal(r.after.filter((g) => g.feature === KNOW_FULL_FEATURE).length, 1, 'one table only');
  });
}
test('J control: without diesWithSet the old table with B comes again', async () => {
  const r = await joined(undefined, 'carrier-first', true);
  assert.ok(r.after.some((g) => has(g, B)));
});
