// A4 + A7: a contact removed or hidden while letters wait is in no letter that leaves afterwards; no usable key = nothing leaves;
// a new pair key for the viewer = a whole table. The world() below and PROBE F3a / F3b are the r2 reader's probes, brought in whole.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { CarrierKeySets, CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { A as KA, B as KB, K2, PAIR, send as kitSend, setKeys, world as carrierWorld } from '@/lib/carrier/update-carrier-test-kit';
import { readFileSync } from 'node:fs';
import { myKnowSlot } from './know-slot';
import { KNOW_DIGEST_PERIOD_MS } from './know-tables';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { createSealedKnowViewerStore, knowViewerLeave, knowViewerSendRows, type KnowViewerLeaveDeps } from './know-viewer-store';
import type { KnowViewerRow } from './know-viewer-plan';
import { createKnowSender, type KnowBookEntry, type KnowSenderDeps } from './know-wiring';
import { createKnowFiller } from './know-filler';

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
  const state: { sendFails: boolean; hook?: (peer: string) => Promise<void> } = { sendFails: false };
  const clock = { now: 5_000_000 };
  let n = 0;
  const sd: KnowSenderDeps = {
    me,
    carrier: { async send(out) { if (state.sendFails) throw new Error('stopped'); sent.push(out); return { seq: BigInt(sent.length) }; } },
    book: async () => [...book.values()],
    keySets: async (peer) => { if (state.hook) await state.hook(peer); return sets.has(peer) ? sets.get(peer)! : { current: { key: keyOf(peer), passId: 'p' }, others: [] }; },
    sendRows,
    readRow: async (viewer) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; },
    clear: (viewer, id) => viewers.clear(viewer, id),
    trustField: async () => ({ field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false }),
    random: {
      bytes: (len) => new Uint8Array(createHash('sha512').update(`r${++n}`).digest().subarray(0, len)),
      index: (k) => createHash('sha256').update(`i${++n}`).digest().readUInt32BE(0) % k,
    },
    now: () => clock.now,
  };
  return { sender: createKnowSender(sd), book, sets, sent, state, clock, remove, viewers };
}

const C = '4c'.repeat(32);
for (const lose of [false, true]) test(`ATH 1 ${lose ? 'the first try finds no key and its commit loses' : 'CONTROL: the commit loses, the key was there'}: what the second try stored leaves, or the run says it waits`, async () => {
  const w = await world();
  w.book.set(C, entry(C));
  let first = true;
  let reads = 0;
  w.state.hook = async (peer) => {
    if (peer !== V) return;
    reads++;
    if (first) { first = false; if (lose) w.sets.set(V, null); await w.remove(C); } else w.sets.delete(V); // a Remove of somebody else moves the counter: this try loses
  };
  const end = await w.sender.run(V);
  assert.ok(reads >= 2, 'CONTROL: the decision ran again');
  const row = await w.viewers.read(V);
  const waits = row.state === 'read' ? row.row.pending.length : 0;
  assert.ok(w.sent.length === 1 || end.waiting, `sent ${w.sent.length}, stored and waiting ${waits}, the run says waiting=${end.waiting}`);
});
for (const ask of [false, true]) test(`ATH 2 ${ask ? 'an ASK beside the owed table' : 'CONTROL: no ask'}: the owed table that carries B's hide goes as a hide`, async () => {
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
  await w.sender.run(V, { ask });
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full && !carries(full, B), 'CONTROL: a whole table without B went');
  assert.equal(full!.breakKind, true, 'as a hide');
});
for (const ask of [false, true]) test(`ATH 3 ${ask ? 'they ask right after the relink' : 'CONTROL: no ask'}: a hide of B waited, a new key, the whole table goes as a hide`, async () => {
  const w = await world();
  await w.sender.run(V);
  const first = w.sent.length;
  w.state.sendFails = true;
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V));
  w.state.sendFails = false;
  w.sets.set(V, { current: { key: new Uint8Array(createHash('sha256').update('K2' + V).digest()), passId: 'p2' }, others: [] });
  await w.sender.run(V, { ask });
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full && !carries(full, B), 'CONTROL: a whole table without B went');
  assert.equal(full!.breakKind, true, 'as a hide');
});

test('PROBE F3a: a contact REMOVED while a table waits is in no letter that leaves afterwards', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V)); // the table with A is stored, nothing has left the phone
  assert.equal(w.sent.length, 0);
  await w.remove(A); // committed: from here on A must not be offered to anybody
  w.state.sendFails = false;
  await w.sender.run(V); // what the 'gone' event or the unlock repair does
  assert.ok(w.sent.length > 0, 'control: something left');
  assert.deepEqual(w.sent.map((o) => carries(o, A)), w.sent.map(() => false), 'a letter that left after the Remove still carries the removed contact');
});

test('PROBE F3b: a contact HIDDEN while a table waits is in no letter that leaves afterwards', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V));
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  w.state.sendFails = false;
  await w.sender.run(V);
  assert.deepEqual(w.sent.map((o) => carries(o, A)), w.sent.map(() => false), 'a letter that left after the hide still carries the hidden contact');
});

test('A4 NO KEY: an unsettled viewer gets nothing while a table with a just-hidden contact waits; settled again, a whole table without them', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V)); // a table with A is stored, nothing has left
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  w.sets.set(V, null); // the hold is unsettled: Know's key list says nothing usable, the carrier's plain list could still send
  w.state.sendFails = false;
  await w.sender.run(V);
  assert.equal(w.sent.length, 0, 'nothing leaves without a usable key');
  w.sets.delete(V);
  await w.sender.run(V);
  assert.ok(w.sent.some((o) => o.kind === 'bulk'), 'settled again: a whole table goes');
  assert.deepEqual(w.sent.map((o) => carries(o, A)), w.sent.map(() => false), 'and it does not carry the hidden contact');
});

test('A7 KEY READ FAILS ONCE: the row is kept and no whole table follows', async () => {
  const w = await world();
  await w.sender.run(V);
  const before = await w.viewers.read(V);
  assert.equal(before.state, 'read', 'control: a row was stored');
  const sent = w.sent.length;
  w.sets.set(V, { get current(): never { throw new Error('key read failed'); }, others: [] } as unknown as CarrierKeySets);
  await w.sender.run(V).catch(() => undefined);
  w.sets.delete(V);
  await w.sender.run(V);
  assert.equal(w.sent.length, sent, 'no letter: a failed key read is never "another key"');
  const after = await w.viewers.read(V);
  assert.ok(after.state === 'read' && before.state === 'read' && Buffer.from(after.row.padKey).equals(Buffer.from(before.row.padKey)), 'the same row');
});

test('A7 NEW KEY: a viewer under another pair key gets the Trust field again as a break, then a whole table; the same key again gets nothing', async () => {
  const w = await world();
  await w.sender.run(V);
  const sent = w.sent.length;
  await w.sender.run(V);
  assert.equal(w.sent.length, sent, 'control: the same key, nothing changed, nothing goes');
  w.sets.set(V, { current: { key: new Uint8Array(createHash('sha256').update('K2' + V).digest()), passId: 'p2' }, others: [] });
  await w.sender.run(V);
  // RULE CHANGED (security read): a field letter may have died with the old key, so the field goes again first, as a break.
  assert.equal(w.sent.length, sent + 2, 'two letters after the new key');
  assert.ok(w.sent[sent].kind === 'letter' && w.sent[sent].breakKind, 'first the Trust field, as a break');
  assert.equal(w.sent[sent + 1].kind, 'bulk', 'then a whole table');
});

test('F3 DROPPED TO NOTHING, A STOP BETWEEN: only a table waited, the contact is hidden, the new table stops too; it goes later without them', async () => {
  const w = await world();
  w.state.sendFails = true;
  await assert.rejects(w.sender.run(V)); // a table with A waits
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // the plan drops it and builds a new table at once; that one stops as well
  const row = await w.viewers.read(V);
  assert.ok(row.state === 'read' && row.row.pending.length === 1 && row.row.pending[0].carrierClass === 'bulk', 'a new table waits');
  w.state.sendFails = false;
  await w.sender.run(V);
  assert.equal(w.sent.length, 1);
  assert.ok(w.sent[0].kind === 'bulk' && !carries(w.sent[0], A), 'the table that leaves holds no hidden contact');
});

test('F2 + F3 FIELD LEFT: a waiting hide of B is dropped because A is hidden too; A is shown again; the field-only letter goes, then a whole table AS A HIDE', async () => {
  const w = await world();
  await w.sender.run(V); // the first table, with A and B, has left
  const first = w.sent.length;
  w.state.sendFails = true;
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // a SMALL that hides B waits
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // A hidden too: the waiting SMALL goes, a field-only letter stays, a FULL is owed
  const mid = await w.viewers.read(V);
  assert.ok(mid.state === 'read' && mid.row.fullOwed, 'the row says a FULL is owed across the stop');
  w.book.set(A, entry(A)); // A shown again before anything left
  w.state.sendFails = false;
  await w.sender.run(V);
  const after = w.sent.slice(first);
  assert.ok(after.length >= 2 && after[0].kind === 'letter', 'the field-only letter first');
  const full = after.find((o) => o.kind === 'bulk');
  assert.ok(full && full.breakKind, 'then a whole table, sent as a hide: it carries B\'s hide');
  assert.ok(!carries(full!, B), 'without B');
});

const due = { since: 0, now: 2 * KNOW_DIGEST_PERIOD_MS + 1 }; // a whole period has passed for every offset
const isDigest = (o: CarrierOutgoing) => o.kind === 'letter' && o.body[0] === 4;

test('F1 NO DIGEST WHILE A FULL IS OWED: a due viewer whose waiting letter was dropped gets the whole table, no two-week check', async () => {
  const c = await world(); // CONTROL: nothing owed, the same window gives the check letter
  await c.sender.run(V);
  const c0 = c.sent.length;
  await c.sender.run(V, { digest: due });
  assert.ok(c.sent.slice(c0).some(isDigest), 'control: a due viewer with nothing owed gets the two-week check');
  const w = await world();
  await w.sender.run(V); // the first table, with A and B, has left
  const first = w.sent.length;
  w.state.sendFails = true;
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // a SMALL that hides B waits
  w.book.set(A, entry(A, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // A hidden too: the waiting SMALL goes, a FULL is owed
  w.state.sendFails = false;
  await w.sender.run(V, { digest: due });
  const after = w.sent.slice(first);
  assert.ok(after.some((o) => o.kind === 'bulk'), 'the owed whole table goes');
  assert.ok(!after.some(isDigest), 'no two-week check rides on a table the viewer may never have had');
});

// r3 probe P7, at the carrier: a letter the viewer has used must not come again behind its hide after a new pair key.
async function p7(dies?: string[]) {
  const w = carrierWorld();
  const t = { now: 1_000_000 };
  const a = w.phone(KA, () => t.now, undefined, true, false, dies);
  const b = w.phone(KB, () => t.now);
  await kitSend(a, KB, 'show');
  await kitSend(a, KB, 'hide', true);
  await w.fetch(KB, KA, t.now);
  assert.deepEqual(w.delivered.get(KB)!.map((m) => m.body), ['show', 'hide'], 'CONTROL: the viewer has used both');
  await b.tick(t.now);
  w.boxes.set(KA, []); // the relay keeps the viewer's ack
  setKeys(w, KA, KB, K2, PAIR); // the two link anew
  for (let i = 0; i < 12; i++) {
    t.now += 61_000;
    await a.tick(t.now);
    await w.fetch(KB, KA, t.now);
    await b.tick(t.now);
    await w.fetch(KA, KB, t.now);
  }
  return w.delivered.get(KB)!.slice(2).map((m) => m.body);
}

test('P7 / F5 A NEW PAIR KEY: letters whose tag dies with the key set do not come again behind a hide; without it they do (the mechanism)', async () => {
  assert.equal((await p7(['line'])).includes('show'), false, 'a used letter does not come again after the new key');
  assert.equal((await p7()).includes('show'), true, 'CONTROL: without diesWithSet the old letter is moved and comes again');
});

test('A7 HOST: both of Know\'s tags die with their key set', () => {
  const src = readFileSync('src/lib/trust/carrier-host.ts', 'utf8');
  const m = /diesWithSet:\s*\[([^\]]*)\]/.exec(src);
  assert.ok(m, 'the host passes diesWithSet');
  assert.deepEqual(m![1].split(',').map((x) => x.trim()).sort(), ['KNOW_FEATURE', 'KNOW_FULL_FEATURE']);
});

test('A7 LINKED NUDGE: after a relink with a hide not yet acked, the \'linked\' nudge alone brings a whole table without the hidden contact', async () => {
  const w = await world();
  await w.sender.run(V); // the first table, with A and B, has left
  const first = w.sent.length;
  w.state.sendFails = true;
  w.book.set(B, entry(B, { visibility: 'hidden' }));
  await assert.rejects(w.sender.run(V)); // the hide of B waits, unacked
  w.state.sendFails = false;
  w.sets.set(V, { current: { key: new Uint8Array(createHash('sha256').update('K2' + V).digest()), passId: 'p2' }, others: [] }); // the two link anew
  assert.equal(w.sent.length, first, 'CONTROL: nothing has left since the first table');
  const filler = createKnowFiller({
    sender: w.sender,
    receiver: { async openKnowRow() { return 'open'; }, async forgetKnowPeer() {}, async askForEmptyKnowRows() {} },
    unlocked: () => true,
    viewers: async () => [V],
    latched: async () => false,
    forgetRow: async () => {},
    pause: async () => {},
  });
  await filler.nudge({ kind: 'linked', contact: V });
  const full = w.sent.slice(first).find((o) => o.kind === 'bulk');
  assert.ok(full, 'the linked nudge brings a whole table under the new key');
  assert.ok(!carries(full!, B), 'without the hidden contact');
});
