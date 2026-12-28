import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes, randomInt } from 'node:crypto';
import { CLASS_BODY_SIZE } from '@/lib/carrier/body-frame';
import { RETRY_MS } from '@/lib/carrier/update-carrier';
import { HOUR_MS, STORE, isBulk, makeWorld, type MakeProtocol, type RigPhone, type WorldOptions } from '@/lib/carrier/carrier-relay-test-kit';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { decodeKnowTable } from './know-tables';
import { createSealedKnowTableStore, KnowTableError, type KnowTableStore } from './know-table-store';
import { createKnowTies } from './know-ties';
import { createSealedKnowViewerStore, knowViewerSendRows, type KnowViewerLeaveDeps, type KnowViewerStore } from './know-viewer-store';
import type { KnowViewerRow } from './know-viewer-plan';
import { KNOW_FEATURE, KNOW_FULL_FEATURE, createKnowAskBudget, createKnowWiring, type KnowBookEntry, type KnowReceiver, type KnowSender } from './know-wiring';

// Three phones over the relay rig, each with a real carrier and the Know wiring on it (sender and receiver halves, sealed rows in memory).
// A, B and C are linked in pairs. Each shows its two contacts to the other one, so every phone can light exactly one tie: the other two.
// Run: npx tsx --test src/lib/trust/know-wiring-over-relay.test.ts            (again with CARRIER_STORE=sealed)
const A = 'a1'.repeat(32), B = 'b2'.repeat(32), C = 'c3'.repeat(32);

interface Side {
  know: {
    book: Map<string, KnowBookEntry>;
    receiver: KnowReceiver;
    sender: KnowSender;
    ties: ReturnType<typeof createKnowTies>;
    tables: KnowTableStore;
    viewers: KnowViewerStore;
    /** The Trust field this phone sends, and the first byte of every field it was handed with its sender. */
    fieldOut: Uint8Array;
    fields: Array<[string, number]>;
    /** Countdown: the k-th coming store of a received table fails once as a storage fault (0 = none); `fired` counts it. */
    faults: { take: number };
    fired: { takeThrown: number };
    /** What the receiver did to its rows, in order: `take <sender> <position> <result>` and `drop <sender> <position> <result>`. */
    events: string[];
  };
}
type Phone = RigPhone<Side>;

// Tables are compared by length and digest: a failed deep compare of two large byte arrays can stall the runner.
const digest = (b: Uint8Array | null) => (b === null ? 'none' : `${b.length}:${createHash('sha256').update(b).digest('hex')}`);
const entry = (peer: string, over: Partial<KnowBookEntry> = {}): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible', ...over });

function sealedRows(owner: string) {
  const rows = new Map<string, string>();
  const secret = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const encode = (s: string) => new TextEncoder().encode(s);
  const sealer = {
    async seal(aad: string, value: unknown) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, await secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad: string, blob: string) {
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad) }, await secret, bytes.subarray(12));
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
    async keys(prefix = '') { return [...rows.keys()].filter((k) => k.startsWith(prefix)); },
  };
  const rowIdOf = async (contact: string) => createHmac('sha256', `fixture:${owner}`).update(contact).digest('hex');
  return { rows, sealer, kv, rowIdOf };
}

function three(o: WorldOptions = {}) {
  // The rig's own protocol slot is not used: Know registers its two handlers on each phone's carrier itself.
  const make: MakeProtocol<Side> = (p, ports) => {
    const received = sealedRows(p.me), own = sealedRows(p.me);
    const stored = createSealedKnowTableStore({ owner: p.me, kv: received.kv, sealer: received.sealer, rowIdOf: received.rowIdOf, unlocked: () => true });
    const viewers = createSealedKnowViewerStore({ owner: p.me, rowIdOf: own.rowIdOf, kv: own.kv, sealer: own.sealer });
    const leave: KnowViewerLeaveDeps = {
      owner: p.me, rowIdOf: own.rowIdOf, keys: (prefix) => own.kv.keys(prefix), sealer: own.sealer, unlocked: () => true,
      get: async (key) => (own.rows.has(key) ? { value: own.rows.get(key) } : undefined),
    };
    // The store's commit, in memory: every pin must still hold, then every write lands.
    async function sendRows(viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>): Promise<KnowViewerRow | null> {
      for (let i = 0; i < 8; i++) {
        const s = await knowViewerSendRows(leave, viewer, decide);
        if (!s.pins.every((pin) => (pin.row === null ? !own.rows.has(pin.key) : own.rows.get(pin.key) === pin.row.value))) continue;
        for (const w of s.writes) { if (w.blob === undefined) own.rows.delete(w.key); else own.rows.set(w.key, w.blob); }
        if (!s.wiped) return s.row;
      }
      throw new Error('a send kept losing');
    }
    const faults = { take: 0 }, fired = { takeThrown: 0 };
    const events: string[] = [];
    const who = (fp: string) => fp.slice(0, 2);
    const tables: KnowTableStore = {
      ...stored,
      async take(contact, table, at) {
        if (faults.take > 0 && --faults.take === 0) {
          fired.takeThrown += 1;
          p.retryAt = ports.now() + RETRY_MS; // the carrier hands the letter over again then; the rig's idle jump has to know
          events.push(`take ${who(contact)} ${at.era}.${at.seq} threw`);
          throw new KnowTableError('storage');
        }
        const r = await stored.take(contact, table, at);
        events.push(`take ${who(contact)} ${at.era}.${at.seq} ${r}`);
        return r;
      },
      async drop(contact, at) {
        const r = await stored.drop(contact, at);
        events.push(`drop ${who(contact)} ${at.era}.${at.seq} ${r}`);
        return r;
      },
    };
    const book = new Map<string, KnowBookEntry>();
    const ties = createKnowTies();
    const fields: Array<[string, number]> = [];
    const side = { book, ties, tables, viewers, fieldOut: new Uint8Array(KNOW_LETTER_FIELD_BYTES), fields, faults, fired, events } as Side['know'];
    let refs = 0;
    const { receiver, sender } = createKnowWiring({
      me: p.me,
      carrier: p.carrier,
      tables,
      ties,
      latched: async (peer) => book.get(peer)?.latched ?? true,
      onTrustField: async (peer, f) => { fields.push([peer, f[0]]); },
      budget: createKnowAskBudget(),
      now: ports.now,
      newRef: () => `ask-${++refs}`,
      book: async () => [...book.values()],
      keySets: async (peer) => w.keys.get(`${p.me}>${peer}`) ?? null,
      sendRows,
      readRow: async (viewer) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; },
      clear: (viewer, batchId) => viewers.clear(viewer, batchId),
      trustField: async () => ({ field: side.fieldOut, isBreak: false }),
      random: { bytes: (n) => new Uint8Array(randomBytes(n)), index: (k) => randomInt(k) },
      forgetRow: (viewer) => viewers.forget(viewer),
    });
    side.receiver = receiver;
    side.sender = sender;
    p.know = side;
    return { receive: async () => 'unused', peerRestored: async () => 'unused', phoneAcked: async () => undefined };
  };
  const w = makeWorld<Side>({ ...o, feature: 'rig-idle', features: [KNOW_FEATURE, KNOW_FULL_FEATURE], make });
  const [a, b, c] = [A, B, C].map((me) => w.phone(me, {} as Side));
  return { w, a, b, c };
}

/** Linked in pairs, the carriers' first contact done, every phone's book and received rows as linking leaves them. Nothing of Know sent yet. */
async function linked(o: WorldOptions = {}) {
  const x = three(o);
  const { w, a, b, c } = x;
  const pairs: Array<[Phone, Phone]> = [[a, b], [a, c], [b, c]];
  for (const [p, q] of pairs) {
    w.link(p, q);
    await w.meet(p, q);
    p.know.book.set(q.me, entry(q.me));
    q.know.book.set(p.me, entry(p.me));
    assert.equal(await p.know.receiver.openKnowRow(q.me), 'open');
    assert.equal(await q.know.receiver.openKnowRow(p.me), 'open');
  }
  const m = await w.phase('first contact', async () => (await Promise.all(pairs.map(([p, q]) => w.epochsSet(p, q)))).every(Boolean));
  assert.ok(m.reached && m.clean, m.left);
  return { ...x, pairs };
}

const runAll = async (p: Phone) => { for (const peer of p.linked) await p.know.sender.run(peer); };
const tiesOf = (p: Phone) => p.know.ties.ties();
const others = (p: Phone) => [[A, B, C].filter((x) => x !== p.me)];
const allLit = (phones: Phone[]) => phones.every((p) => JSON.stringify(tiesOf(p)) === JSON.stringify(others(p)));

/** Every phone has sent its tables and holds the one tie it can see. */
async function lit() {
  const x = await linked();
  const { w, a, b, c } = x;
  const m = await w.phase('every table arrives', () => allLit([a, b, c]), 2 * HOUR_MS, async () => { for (const p of [a, b, c]) await runAll(p); });
  assert.ok(m.reached && m.clean, m.left);
  return { ...x, first: m };
}

/** Whether the table `viewer` holds from `from` shows `from`'s slot for `contact` at any place. */
async function holds(viewer: Phone, from: Phone, contact: string, w: ReturnType<typeof three>['w']): Promise<boolean> {
  const table = await viewer.know.tables.tableOf(from.me);
  if (!table) return false;
  const slot = myKnowSlot({ K: w.keys.get(`${from.me}>${contact}`)!.current!.key, myFp: from.me, peerFp: contact, viewerFp: viewer.me });
  const { places } = decodeKnowTable(table);
  for (let o = 0; o < places.length; o += KNOW_SLOT_BYTES) if (Buffer.compare(places.subarray(o, o + KNOW_SLOT_BYTES), slot) === 0) return true;
  return false;
}

/** The sealed lengths of the letter-class cells the relay stored from `from` on: an ASK, a SMALL and a field-only letter must share one. */
const letterLengths = (w: ReturnType<typeof three>['w'], from = 0) =>
  [...new Set(w.relay.log.slice(from).map((p) => p.sealed.length).filter((n) => n >= CLASS_BODY_SIZE.letter && n < CLASS_BODY_SIZE.bulk))];
let oneLetterLength: number | null = null;
function sameLetterLength(lengths: number[], what: string) {
  assert.equal(lengths.length, 1, `${what}: letter-class cells of one sealed length, got ${lengths.join(', ')}`);
  oneLetterLength ??= lengths[0];
  assert.equal(lengths[0], oneLetterLength, `${what}: the same sealed length as every other small Know letter`);
}

test(`three phones, each shows its two contacts to the other: every phone lights the one tie it can see, and nobody asks [${STORE}]`, async () => {
  const { w, a, b, c, first } = await lit();
  assert.deepEqual([tiesOf(a), tiesOf(b), tiesOf(c)], [[[B, C]], [[A, C]], [[A, B]]]);
  assert.ok(first.bulk >= 6, 'six tables went, each as a bulk cell');
  for (const p of [a, b, c]) assert.equal(p.know.receiver.asksDropped(), 0);
  assert.equal(await w.unsettled(), '');
});

test(`a hide: the tie goes dark on the viewer's phone and on the hidden contact's, stays on the owner's, and comes back when shown again [${STORE}]`, async (t) => {
  const { w, a, b, c } = await lit();
  const log0 = w.relay.log.length;
  a.know.book.set(B, entry(B, { visibility: 'hidden' }));
  const hide = await w.phase('the hide arrives', () => tiesOf(c).length === 0 && tiesOf(b).length === 0, 2 * HOUR_MS, () => runAll(a));
  assert.ok(hide.reached && hide.clean, hide.left);
  t.diagnostic(`the hide reached both phones after ${hide.msToGoal} ms of the rig's time (${hide.roundsToGoal} rounds)`);
  assert.deepEqual(tiesOf(a), [[B, C]], 'what the others show the owner is not touched');
  assert.equal(await holds(c, a, B, w), false);
  assert.notEqual(await c.know.tables.tableOf(A), null, 'the viewer still holds a table, without that slot');
  assert.notEqual(await b.know.tables.tableOf(A), null, 'the hidden contact holds a table of padding, not nothing');
  assert.equal(await holds(b, a, C, w), false);
  sameLetterLength(letterLengths(w, log0), 'the hide');
  a.know.book.set(B, entry(B));
  const back = await w.phase('shown again', () => allLit([a, b, c]), 2 * HOUR_MS, () => runAll(a));
  assert.ok(back.reached && back.clean, back.left);
});

test(`a Remove: the remover keeps no row and no tie of the removed one, a later letter from them makes no row and no ask, and the third phone's tie goes dark [${STORE}]`, async () => {
  const { w, a, b, c } = await lit();
  // C removes A: latched first, then the received row and the own row go, then C's tables are planned again.
  c.know.book.set(A, entry(A, { latched: true }));
  await c.know.receiver.forgetKnowPeer(A);
  await c.know.viewers.forget(A);
  const gone = await w.phase('the Remove is planned', () => tiesOf(b).length === 0, 2 * HOUR_MS, () => runAll(c));
  assert.ok(gone.reached && gone.clean, gone.left);
  assert.deepEqual(tiesOf(c), []);
  assert.equal(await c.know.tables.rowOf(A), null);
  // A does not know yet and hides B from C: the letter arrives at a phone that has latched its sender.
  const log0 = w.relay.log.length;
  a.know.book.set(B, entry(B, { visibility: 'hidden' }));
  const late = await w.phase('a letter from the removed one', async () => (await w.unsettled()) === '', 2 * HOUR_MS, async () => { await a.know.sender.run(C); });
  assert.ok(late.reached, late.left);
  assert.ok(w.relay.log.length > log0, 'the letter went');
  assert.equal(await c.know.tables.rowOf(A), null, 'no row comes back');
  assert.deepEqual(tiesOf(c), []);
  assert.equal(w.relay.log.slice(log0).filter((p) => p.from === A && p.to === C && isBulk(p.sealed)).length, 0, 'C asked for nothing: no table came from A');
});

test(`an empty row asks: with nothing sent yet, the viewer's ASKs bring both tables and the tie lights [${STORE}]`, async () => {
  const { w, a, b, c } = await linked();
  const log0 = w.relay.log.length;
  const m = await w.phase('ask and answer', () => JSON.stringify(tiesOf(c)) === JSON.stringify([[A, B]]), 2 * HOUR_MS, () => c.know.receiver.askForEmptyKnowRows([A, B]));
  assert.ok(m.reached && m.clean, m.left);
  assert.ok(await holds(c, a, B, w) && (await holds(c, b, A, w)));
  assert.equal(w.relay.log.slice(log0).filter((p) => p.to === C && isBulk(p.sealed)).length, 2, 'one table from each, and no more');
  sameLetterLength(letterLengths(w, log0), 'the ASK');
  assert.deepEqual([tiesOf(a), tiesOf(b)], [[], []], 'nobody else was sent anything');
});

test(`the relay loses one table cell after saying "stored": the carrier sends it again when the relay's hold time is over, not sooner, and every tie lights with no ask [${STORE}]`, async () => {
  // Nothing tells the sender a stored cell was lost, and a table is not a break letter: it goes again only when the hold time ends.
  const holdMs = 2 * HOUR_MS;
  const { w, a, b, c } = await linked({ holdMs });
  w.relay.rules.drop = (p) => p.from === A && p.to === C && isBulk(p.sealed);
  const log0 = w.relay.log.length;
  const m = await w.phase('every table arrives, one lost once', () => allLit([a, b, c]), 3 * holdMs, async () => { for (const p of [a, b, c]) await runAll(p); });
  assert.equal(w.relay.count.lost, 1, 'the fault fired');
  assert.ok(m.reached && m.clean, m.left);
  assert.ok(m.msToGoal! >= holdMs, `the lost table came again after the hold time (${m.msToGoal} ms)`);
  assert.equal(letterLengths(w, log0).length, 0, 'no small Know letter went: nobody asked');
});

test(`a table and the hide after it, the table's store failing once: the hide is handed over first, the late table is not used, and the tie is dark until and after the ASK's table [${STORE}]`, async (t) => {
  const { w, a, b, c } = await linked();
  const before = await w.phase("B's tables arrive", async () => (await c.know.tables.tableOf(B)) !== null, 2 * HOUR_MS, () => runAll(b));
  assert.ok(before.reached && before.clean, before.left);
  c.know.faults.take = 1;
  let everLit = false;
  const m = await w.phase('table, hide, ask, table', async () => {
    everLit ||= tiesOf(c).length > 0;
    return c.know.fired.takeThrown === 1 && (await c.know.tables.tableOf(A)) !== null;
  }, 4 * HOUR_MS, async () => {
    await a.know.sender.run(C); // the table that shows B
    a.know.book.set(B, entry(B, { visibility: 'hidden' }));
    await a.know.sender.run(C); // the hide, numbered after it
  });
  const forA = c.know.events.filter((e) => e.includes(' a1 '));
  t.diagnostic(`C's rows for A, in order: ${forA.join(' | ')}`);
  // The order itself is the proof: the table's store fails, the hide (numbered after it) is handed over first and drops the row WITH its
  // position, the table handed over again is older than that position and never reaches the store, and only the ASK's table is stored.
  // (The tie being dark at the end proves nothing here: the ASK's table arrives either way.)
  assert.deepEqual(forA.map((e) => e.split(' ').filter((_, i) => i !== 2).join(' ')), ['take a1 threw', 'drop a1 dropped', 'take a1 stored']);
  const at = (e: string) => e.split(' ')[2].split('.').map(Number);
  const [failed, dropped, asked] = forA.map(at);
  assert.ok(dropped[0] === failed[0] && dropped[1] > failed[1], 'the hide was numbered after the table that failed');
  assert.ok(asked[0] > dropped[0] || (asked[0] === dropped[0] && asked[1] > dropped[1]), 'the table that was stored is a newer one');
  assert.equal(c.know.fired.takeThrown, 1, 'the fault fired');
  assert.ok(m.reached && m.clean, m.left);
  assert.equal(everLit, false, 'the tie A - B was never lit on the way');
  assert.deepEqual(tiesOf(c), []);
  assert.equal(await holds(c, a, B, w), false, 'the table C holds from A is the one made after the hide');
});

test(`a Trust field alone: it arrives in a letter of the same sealed length, and no table changes [${STORE}]`, async () => {
  const { w, a, c } = await lit();
  const table = digest(await c.know.tables.tableOf(A));
  const log0 = w.relay.log.length;
  a.know.fieldOut = new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(9);
  const m = await w.phase('the field arrives', () => c.know.fields.some(([peer, f]) => peer === A && f === 9), 2 * HOUR_MS, async () => { await a.know.sender.run(C); });
  assert.ok(m.reached && m.clean, m.left);
  assert.equal(digest(await c.know.tables.tableOf(A)), table);
  assert.equal(w.relay.log.slice(log0).filter((p) => isBulk(p.sealed)).length, 0, 'no table went');
  sameLetterLength(letterLengths(w, log0), 'the field-only letter');
});
