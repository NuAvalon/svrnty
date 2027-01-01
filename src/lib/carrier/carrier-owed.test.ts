// src/lib/carrier/carrier-owed.test.ts
// What a row OWES after it takes a contact's epoch, and what the carrier never does with a break counter.
//  - The carrier never judges a body by its break counter: every used update reaches its handler with the counter it was sealed at. A
//    counter that cannot be read (gOf throws) seals nothing for that contact, and no cell ever leaves with a made-up counter.
//  - The break counter of a marker that is TAKEN on the current key set is owed in the row by the take's one write. The hook is asked
//    after that write, and until it has RETURNED nothing waiting in the row is sealed (my own marker still goes). A throw, a hook that
//    passes its bound, or a stop right after the write leaves it owed: it is asked again at a later visit.
//  - A relink flag another key set raised ends only by a take on the current set: owed in the row by that take's write until the
//    flag's own write has landed. An update, an ack, a cell handed over again or a visit ends nothing.
// Every phone's stores are watched: each take that is written, each hook call and each seal lands in ONE list per phone, so a test
// reads the order straight off it.
// Run: npx --no-install tsx --test src/lib/carrier/carrier-owed.test.ts   (and again with CARRIER_STORE=sealed in front)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hexToBytes } from '@noble/hashes/utils.js';
import { MAX_SEALS_PER_KEY, decodeInner, deriveRestoreKey, deriveUpdateKey, openBlob, pairKeyId, sealKeyId } from './update-seal';
import {
  RETRY_MS,
  carrierRowId,
  createUpdateCarrier,
  dueOf,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeps,
  type CarrierDeviceStore,
  type CarrierIncoming,
  type CarrierKeySets,
  type CarrierOutgoing,
  type CarrierStore,
  type PeerState,
  type ReceiveResult,
  type SlotContext,
  type UpdateCarrier,
} from './update-carrier';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { SEALED } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

const PAIR = new Uint8Array(32).fill(7);
const K2 = new Uint8Array(32).fill(9);
/** Every pair key a test here uses. */
const KEYS = [PAIR, K2];
const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const C = 'c3'.repeat(32);
const ROW_OF = (peer: string, key: Uint8Array = PAIR) => carrierRowId(peer, pairKeyId(key));
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const out = (peer: string, text: string): CarrierOutgoing => ({ peer, kind: 'update', feature: 'know', body: enc(text) });

interface Cell {
  n: number;
  from: string;
  to: string;
  sealed: Uint8Array;
}

interface Phone {
  me: string;
  /** The contact `send` goes to unless a test names another. */
  peer: string;
  c: UpdateCarrier;
  store: CarrierStore;
  device: CarrierDeviceStore;
  opt: PhoneOptions;
  /** Every update handed to a feature, in order. */
  got: { feature: string; seq: bigint; g: number; cut: boolean; text: string }[];
  /**
   * In order, across restarts: 'take:<counter owed, or ->:<end, or ->' when a write stores a newly taken epoch (what that same write
   * owes: the marker's break counter, a relink flag's end); 'g:asked:<counter>' and 'g:returned' around the counter hook;
   * 'slot:<kind>' for the slot hook; 'seal:marker' and 'seal:cell' (an update or an ack) the moment a seal is counted.
   */
  events: string[];
  /** The contact epoch last seen stored per row: a write that changes it is a take. */
  epochs: Map<string, string>;
  /** This phone's break counter (gOf). */
  g: number;
  /** Whether a higher break counter told by the carrier is taken over (a phone that lost its own). */
  adopt: boolean;
  /** Contacts whose break counter cannot be read right now: gOf throws for them. */
  noG: Set<string>;
  /** How often gOf was asked; from the read with this number on it throws for everyone (null = never). */
  gReads: number;
  gFailsFrom: number | null;
  relinks: number;
  restored: number;
  acked: string[];
  /** The running carrier STOPS (every later store call and upload fails) once a row write this accepts has landed. */
  stopWhen: ((row: string, st: PeerState) => boolean) | null;
}

interface PhoneOptions {
  /** Reuse another phone's stores and records: the same phone, started again. */
  over?: Phone;
  g?: number;
  adopt?: boolean;
  keys?: CarrierDeps['keys'];
  /** What the counter hook does (the rig records the call and the return around it); it returns at once by default. */
  onPeerG?: (peer: string, g: number) => Promise<void>;
  /** No counter hook wired at all. */
  noCounterHook?: boolean;
  hookWaitMs?: number;
  /** Options a wiring might still pass that the carrier no longer has. */
  extra?: Record<string, unknown>;
}

/** Lets pending work run until the condition holds. The patience is real time, not a number of rounds: a round takes no time, so on a busy machine 5,000 of them were over before the encryption was. */
async function until(cond: () => boolean | Promise<boolean>): Promise<void> {
  const end = performance.now() + 40_000;
  while (performance.now() < end) {
    if (await cond()) return;
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.fail('the condition never held');
}

const isSeal = (e: string) => e.startsWith('seal:');
const isAsk = (e: string) => e.startsWith('g:asked:');

function world() {
  const t = { now: 2_000_000_000, mono: 0 };
  /** Everything ever deposited, in order: the relay keeps it all. */
  const wire: Cell[] = [];
  /** Cells a test handed over itself: the pump does not hand them over again. */
  const handed = new Set<Cell>();
  let cursor = 0;
  const phones = new Map<string, Phone>();

  function makePhone(me: string, peer: string, opt: PhoneOptions = {}): Phone {
    // CARRIER_STORE=sealed runs this whole file over the sealed store (carrier-store.ts), each phone under its own owner key.
    const sealed = !opt.over && SEALED ? sealedSide(ownerOf(`${me}:${phones.size}:${wire.length}`)) : null;
    const store: CarrierStore = opt.over?.store ?? (sealed ? serialized(sealed.store) : memoryCarrierStore());
    const device: CarrierDeviceStore = opt.over?.device ?? (sealed ? serialized(sealed.device) : memoryDeviceStore());
    const p: Phone = opt.over ?? {
      me, peer, c: undefined as unknown as UpdateCarrier, store, device, opt, got: [], events: [], epochs: new Map(), g: opt.g ?? 0, adopt: !!opt.adopt,
      noG: new Set(), gReads: 0, gFailsFrom: null, relinks: 0, restored: 0, acked: [], stopWhen: null,
    };
    p.opt = opt;
    // This start's own switch: a stopped carrier reaches neither its stores nor the relay again (the app is gone); the next start has its own.
    const stopped = { v: false };
    const watched = <T extends object>(obj: T, seen: (method: string, args: unknown[]) => void): T =>
      new Proxy(obj, {
        get(target, prop) {
          const v: unknown = Reflect.get(target, prop);
          if (prop === 'dueIndex' && typeof v === 'object' && v !== null) return watched(v, () => undefined);
          if (typeof v !== 'function') return v;
          return async (...args: unknown[]) => {
            if (stopped.v) throw new Error('stopped');
            const result: unknown = await (v as (...a: unknown[]) => unknown).apply(target, args);
            seen(String(prop), args);
            return result;
          };
        },
      });
    const written = (row: string, st: PeerState) => {
      if (st.recvEpoch !== null && st.recvEpoch !== p.epochs.get(row)) {
        p.epochs.set(row, st.recvEpoch);
        p.events.push(`take:${st.gOwed ?? '-'}:${st.relinkEndOwed ? 'end' : '-'}`);
      }
      if (p.stopWhen?.(row, st)) stopped.v = true;
    };
    // A seal is counted on the device before any blob exists: the count's key tells a marker (the restore key) from an update or an ack.
    const markerCounts = new Set(KEYS.flatMap((key) => [A, B, C].filter((x) => x !== me).map((x) => sealKeyId(deriveRestoreKey(key, me, x)))));
    const deps: CarrierDeps = {
      me,
      keys: opt.keys ?? (async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] })),
      transport: { storedSize: testStoredSize,
        async depositBatch(cells) {
          if (stopped.v) throw new Error('stopped');
          for (const x of cells) wire.push({ n: wire.length, from: me, to: x.peer, sealed: x.sealed });
          return cells.map((x) => ({ peer: x.peer, mailboxAck: true }));
        },
      },
      store: watched(store, (method, args) => {
        if (method === 'putRow') written(args[0] as string, args[1] as PeerState);
        if (method === 'putRows') for (const x of args[0] as { row: string; state: PeerState }[]) written(x.row, x.state);
      }),
      device: watched(device, (method, args) => {
        if (method === 'set') p.events.push(markerCounts.has(args[0] as string) ? 'seal:marker' : 'seal:cell');
      }),
      gOf: async (to) => {
        p.gReads += 1;
        if (p.noG.has(to) || (p.gFailsFrom !== null && p.gReads >= p.gFailsFrom)) throw new Error('the break counter cannot be read');
        return p.g;
      },
      now: () => t.now,
      mono: () => t.mono,
      onSlot: async (ctx: SlotContext) => {
        p.events.push(`slot:${ctx.kind}`);
      },
      ...(opt.noCounterHook
        ? {}
        : {
            onPeerG: async (from: string, g: number) => {
              p.events.push(`g:asked:${g}`);
              if (opt.onPeerG) await opt.onPeerG(from, g);
              if (p.adopt && g > p.g) p.g = g;
              p.events.push('g:returned');
            },
          }),
      ...(opt.hookWaitMs !== undefined ? { hookWaitMs: opt.hookWaitMs } : {}),
    };
    p.c = createUpdateCarrier(opt.extra ? ({ ...deps, ...opt.extra } as CarrierDeps) : deps);
    for (const feature of ['know', 'trust']) {
      p.c.onDeliver(feature, async (m: CarrierIncoming) => {
        p.got.push({ feature, seq: m.seq, g: m.g, cut: m.cut, text: dec(m.body) });
      });
    }
    p.c.onRelinkNeeded(async () => {
      p.relinks += 1;
    });
    p.c.onPeerRestored(async () => {
      p.restored += 1;
    });
    p.c.onPhoneAcked(async (_peer, ref) => {
      p.acked.push(ref);
    });
    phones.set(me, p);
    return p;
  }

  const give = (cell: Cell): Promise<ReceiveResult> => {
    handed.add(cell);
    return phones.get(cell.to)!.c.receive(cell.from, cell.sealed, t.now);
  };

  /**
   * Ticks every phone and delivers every cell not yet handed over, in order, until nothing moves. `withhold` keeps a cell back (the relay
   * still has it): the cells kept back are returned.
   */
  async function pump(withhold: (cell: Cell) => boolean = () => false): Promise<Cell[]> {
    const kept: Cell[] = [];
    for (let quiet = 0, round = 0; quiet < 3 && round < 60; round++) {
      t.now += 1_000;
      t.mono += 1_000;
      for (const p of phones.values()) await p.c.tick(t.now);
      let moved = false;
      while (cursor < wire.length) {
        const cell = wire[cursor++];
        if (handed.has(cell)) continue;
        moved = true;
        if (withhold(cell)) kept.push(cell);
        else await give(cell);
      }
      quiet = moved ? 0 : quiet + 1;
    }
    return kept;
  }

  /** Hands cells the relay kept to their recipient (again), in the given order. */
  async function replay(cells: readonly Cell[]): Promise<ReceiveResult[]> {
    const results: ReceiveResult[] = [];
    for (const cell of cells) results.push(await give(cell));
    return results;
  }

  /** Keys kept, rows gone: a new phone for this identity, which announces itself to its contact. */
  async function restore(old: Phone, opt: PhoneOptions = {}): Promise<Phone> {
    const p = makePhone(old.me, old.peer, opt);
    await p.c.announce(old.peer, t.now);
    return p;
  }

  /** The same phone started again over its stored rows (a stop and a start), wired as before unless `opt` says otherwise. */
  function reopen(p: Phone, opt: PhoneOptions = {}): Phone {
    p.stopWhen = null;
    return makePhone(p.me, p.peer, { ...p.opt, ...opt, over: p });
  }

  /**
   * What a deposited cell is, opened with its sender's own keys: a marker, an update or an ack, the key set it travels under and the
   * break counter sealed into it. Null for a cell of a phone whose rows are gone.
   */
  async function read(cell: Cell): Promise<{ kind: 'marker' | 'update' | 'ack'; g: number; key: Uint8Array } | null> {
    for (const key of KEYS) {
      const m = await openBlob(deriveRestoreKey(key, cell.from, cell.to), cell.sealed);
      const marker = m && decodeInner(m);
      if (marker) return { kind: 'marker', g: marker.g, key };
      const st = await phones.get(cell.from)!.store.getRow(ROW_OF(cell.to, key));
      if (!st?.myEpoch) continue;
      const pt = await openBlob(deriveUpdateKey(key, cell.from, cell.to, hexToBytes(st.myEpoch)), cell.sealed);
      const inner = pt && decodeInner(pt);
      if (inner) return { kind: inner.type === 'ack' ? 'ack' : 'update', g: inner.g, key };
    }
    return null;
  }
  const kinds = async (cells: readonly Cell[]) => Promise.all(cells.map(async (cell) => (await read(cell))?.kind ?? 'unreadable'));

  const send = (p: Phone, text: string, extra: Partial<CarrierOutgoing> = {}) => p.c.send({ ...out(p.peer, text), ...extra });
  const from = (id: string, since = 0) => wire.filter((x) => x.from === id && x.n >= since);
  const row = async (p: Phone, key: Uint8Array = PAIR) => (await p.store.getRow(ROW_OF(p.peer, key)))!;
  const texts = (p: Phone) => p.got.map((x) => x.text);

  return { t, wire, phones, makePhone, give, pump, replay, restore, reopen, read, kinds, send, from, row, texts };
}

type World = ReturnType<typeof world>;

// ── the carrier never judges a body by its break counter ────────────────────────────────────────────────────────────────────

test('O1 NO JUDGING: an update sealed below the receiver\'s break counter reaches its handler with the counter it was sealed at, whatever its tag, cut or not; an old judging option a wiring still passes changes nothing', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 3, extra: { gJudged: ['know', 'trust'] } });
  const b = w.makePhone(B, A, { g: 3 });
  await w.send(b, 'linked');
  await w.pump();
  a.g = 9; // this phone's own counter moved on: a break the contact has not heard of
  await w.send(b, 'sealed before your break');
  await w.send(b, 'another tag', { feature: 'trust' });
  await w.send(b, 'a cut', { cut: true });
  await w.pump();
  assert.deepEqual(
    a.got.map((x) => [x.text, x.feature, x.g, x.cut]),
    [['linked', 'know', 3, false], ['sealed before your break', 'know', 3, false], ['another tag', 'trust', 3, false], ['a cut', 'know', 3, true]],
    'each body is delivered, with its own counter: what a counter means is the feature\'s rule',
  );
  assert.equal(a.g, 9, 'and the carrier moved nothing');
});

test('O2 NO JUDGING when the counter moves mid-way: an update held past a gap, from before a break that an earlier number then tells of, is still delivered after it, with its own counter', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 3, adopt: true });
  const b = w.makePhone(B, A, { g: 3 });
  await w.send(b, 'linked');
  await w.pump();
  const mark = w.wire.length;
  b.g = 5;
  await w.send(b, 'the break'); // number n, at break counter 5
  b.g = 4;
  await w.send(b, 'from before it'); // number n + 1, stamped at 4
  const [first, second] = w.from(B, mark);
  assert.equal(await w.give(second), 'held');
  assert.equal(await w.give(first), 'delivered');
  await w.pump();
  assert.equal(a.g, 5, 'the earlier number told of the break');
  assert.deepEqual(a.got.slice(-2).map((x) => [x.text, x.g]), [['the break', 5], ['from before it', 4]], 'the later one is handed over all the same: the feature decides, not the carrier');
});

// ── a break counter that cannot be read ─────────────────────────────────────────────────────────────────────────────────────

test('O3 a break counter that CANNOT BE READ seals nothing for that contact: send and sendBatch fail and record nothing, sendEach skips that contact as failed and the others go', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 4 });
  const b = w.makePhone(B, A, { g: 6 });
  const c = w.makePhone(C, A, { g: 6 });
  await w.send(a, 'to b');
  await w.send(a, 'to c', { peer: C });
  await w.pump();
  assert.deepEqual([w.texts(b), w.texts(c)], [['to b'], ['to c']]);
  const rows = async () => [await a.store.getRow(ROW_OF(B)), await a.store.getRow(ROW_OF(C))];
  const before = await rows();
  const mark = w.wire.length;
  a.noG.add(B);
  const at = a.events.length;
  await assert.rejects(w.send(a, 'never sealed'), /cannot be read/);
  assert.deepEqual(a.events.slice(at), [], 'not one seal was counted for it');
  await assert.rejects(a.c.sendBatch([out(C, 'fails with the batch'), out(B, 'never sealed')]), /cannot be read/);
  assert.deepEqual(await rows(), before, 'nothing is recorded, for either contact');
  assert.equal(w.wire.length, mark, 'and nothing left');
  const answers = await a.c.sendEach([out(B, 'skipped'), out(C, 'goes')]);
  assert.deepEqual(answers.map((x) => ('skipped' in x ? x.skipped : 'sent')), ['failed', 'sent']);
  assert.deepEqual((await rows())[0], before[0], 'the skipped contact\'s row is as it was');
  assert.deepEqual(w.wire.slice(mark).map((x) => x.to), [C], 'one cell left: the other contact\'s');
  a.noG.clear();
  await w.send(a, 'now it can be read');
  await w.pump();
  assert.deepEqual([w.texts(b), w.texts(c)], [['to b', 'now it can be read'], ['to c', 'goes']]);
  assert.ok([...b.got, ...c.got].every((x) => x.g === 4), 'every update carries the true counter');
});

test('O4 IN A TICK a row whose break counter cannot be read deposits nothing and the other rows still go; its ack stays owed and leaves with the true counter once it can be read', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 4 });
  const b = w.makePhone(B, A, { g: 6 });
  const c = w.makePhone(C, A, { g: 6 });
  await w.send(a, 'to b');
  await w.send(a, 'to c', { peer: C });
  await w.pump();
  let mark = w.wire.length;
  await w.send(b, 'from b');
  await w.send(c, 'from c');
  for (const cell of w.wire.slice(mark)) assert.equal(await w.give(cell), 'delivered'); // this phone now owes each of them an ack
  mark = w.wire.length;
  a.noG.add(B);
  await a.c.tick((w.t.now += 1_000)).catch(() => undefined); // whether the tick also reports the failed read is not pinned here
  assert.deepEqual(w.wire.slice(mark).map((x) => x.to), [C], 'the row that could not read its counter deposits nothing; the row visited after it still goes');
  assert.deepEqual(await w.kinds(w.wire.slice(mark)), ['ack']);
  assert.notEqual((await w.row(a)).ackOwedAt, null, 'the ack is still owed');
  a.noG.clear();
  await a.c.tick((w.t.now += 1_000));
  const late = w.wire.slice(mark).filter((x) => x.to === B);
  assert.deepEqual(await Promise.all(late.map((x) => w.read(x))), [{ kind: 'ack', g: 4, key: PAIR }], 'the ack leaves once, with the true counter');
  await w.pump();
  assert.ok(b.events.filter(isAsk).every((e) => e === 'g:asked:4'), `no made-up counter was ever told: ${b.events}`);
});

test('O5 NO MADE-UP COUNTER: a hello, an update that waited and is stamped when it first leaves, and an ack each wait until the counter can be read, and then carry the true one', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 4 });
  const b = w.makePhone(B, A, { g: 6 });
  // A hello carries the counter too.
  a.noG.add(B);
  await assert.rejects(w.send(a, 'never recorded'), /cannot be read/);
  await a.c.tick((w.t.now += 1_000)).catch(() => undefined);
  assert.deepEqual([a.events, w.wire.length, await a.store.getRow(ROW_OF(B))], [[], 0, undefined], 'no hello was sealed, nothing is stored');
  a.noG.clear();
  await w.send(a, 'hello side');
  assert.equal(await w.give(w.from(A)[0]), 'pending'); // the contact answers the hello
  await w.send(b, 'answer side'); // waits: this phone has taken nothing yet
  assert.equal(await w.give(w.from(B)[0]), 'marker'); // the hello side takes the answer: its marker with the proof and its update leave
  const [proof, update] = w.from(A).slice(1);
  // The answering side takes, and what waited would be stamped and sealed in that pass: its counter cannot be read.
  b.noG.add(A);
  const at = b.events.length;
  const sent = w.from(B).length;
  assert.equal(await w.give(proof), 'marker');
  assert.equal(await w.give(update), 'delivered'); // receiving needs no counter of mine; the ack it owes does
  await b.c.tick((w.t.now += 1_000)).catch(() => undefined);
  assert.deepEqual(b.events.slice(at).filter(isSeal), [], 'neither the waiting update nor the ack was sealed');
  assert.equal(w.from(B).length, sent);
  b.noG.clear();
  await w.pump();
  assert.deepEqual([a.got.map((x) => [x.text, x.g]), b.got.map((x) => [x.text, x.g])], [[['answer side', 6]], [['hello side', 4]]]);
  for (const cell of w.wire) assert.equal((await w.read(cell))?.g, cell.from === A ? 4 : 6, `cell ${cell.n} carries its sender's true counter`);
  assert.ok(a.events.filter(isAsk).every((e) => e === 'g:asked:6') && b.events.filter(isAsk).every((e) => e === 'g:asked:4'), 'and no hook was ever told another');
});

test('O15 a break counter that stops being readable PART-WAY through a row\'s visit loses no ack: the ack sealed just before is deposited, or is still owed', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 4 });
  const b = w.makePhone(B, A, { g: 6 });
  const { seq } = await w.send(a, 'hello side');
  assert.equal(await w.give(w.from(A)[0]), 'pending');
  await w.send(b, 'answer side'); // waits: it is stamped when it first leaves
  assert.equal(await w.give(w.from(B)[0]), 'marker');
  const [proof, update] = w.from(A).slice(1);
  b.noG.add(A);
  assert.equal(await w.give(proof), 'marker'); // the take's own pass cannot stamp what waited
  assert.equal(await w.give(update), 'delivered'); // and now this row owes an ack too
  b.noG.clear();
  // The next visit reads the counter for the ack, and then no more (the session locked, say) when it comes to stamp the update.
  b.gFailsFrom = b.gReads + 2;
  await b.c.tick((w.t.now += 1_000)).catch(() => undefined);
  b.gFailsFrom = null;
  await w.pump();
  assert.deepEqual(w.texts(a), ['answer side'], 'the update that waited arrives once the counter can be read');
  assert.equal(await a.c.hop(B, seq), 'phone-acked', 'and the ack was not lost with the visit that failed');
});

// ── a taken marker's break counter is owed in the row ───────────────────────────────────────────────────────────────────────

/** A and B have talked at break counter `g`; then B's phone is restored (its counter went with its rows) and has announced itself. */
async function restoredContact(g: number, opt: PhoneOptions = {}) {
  const w = world();
  const a = w.makePhone(A, B, { g });
  const b = w.makePhone(B, A, { g });
  await w.send(a, 'a1');
  await w.send(b, 'b1');
  await w.pump();
  const b2 = await w.restore(b, { g: 0, adopt: true, ...opt });
  const hello = w.from(B).at(-1)!;
  await w.send(b2, 'recorded before the take'); // waits in the row: this phone holds no contact epoch yet
  return { w, a, b2, hello };
}

/** The contact answers the restored phone's hello: the cell that the restored phone will TAKE (it echoes its epoch). */
async function answerTo(w: World, hello: Cell): Promise<Cell> {
  const mark = w.wire.length;
  assert.equal(await w.give(hello), 'pending');
  const [answer] = w.from(A, mark);
  return answer;
}

test('O6 THE TAKE\'S ONE WRITE on the current set stores the marker\'s break counter as owed; the hook is asked after that write, and nothing waiting is sealed before it has returned', async () => {
  const { w, a, b2 } = await restoredContact(3);
  await w.send(b2, 'a block', { breakKind: true, ref: 'blk' });
  await w.pump();
  const ev = b2.events;
  const take = ev.indexOf('take:3:end');
  assert.ok(take >= 0, `the write that stores the taken epoch stores the counter it owes: ${ev}`);
  assert.ok(!ev.slice(0, take).some(isAsk), 'the hook is not asked before that write');
  const returned = ev.indexOf('g:returned', take);
  assert.deepEqual(ev.slice(take, returned + 1), ['take:3:end', 'g:asked:3', 'g:returned'], 'asked after the write, with the marker\'s counter, before anything else');
  assert.ok(!ev.slice(0, returned).includes('seal:cell'), 'hook returned, THEN sealed: not one update or ack before it');
  assert.ok(ev.slice(returned).filter((e) => e === 'seal:cell').length >= 3, 'and then the two waiting updates and the ack');
  assert.equal(b2.g, 3, 'told by the marker it took');
  assert.deepEqual(a.got.slice(-2).map((x) => [x.text, x.g]), [['recorded before the take', 3], ['a block', 3]], 'what waited is stamped after the hook: it leaves at the counter the hook was told');
  assert.deepEqual(b2.acked, ['blk']);
  assert.equal((await w.row(b2)).gOwed, undefined, 'nothing is owed any more');
});

test('O7 with NO counter hook wired a take owes no counter: nothing is held back, and what waited leaves in the pass that took', async () => {
  const { w, a, b2, hello } = await restoredContact(3, { noCounterHook: true });
  const answer = await answerTo(w, hello);
  const at = b2.events.length;
  assert.equal(await w.give(answer), 'marker');
  assert.deepEqual(b2.events.slice(at), ['take:-:end', 'seal:marker', 'seal:cell'], 'no counter is owed; my marker and the waiting update leave at once');
  await w.pump();
  assert.equal(a.got.at(-1)!.text, 'recorded before the take');
});

test('O8 A STOP RIGHT AFTER THE TAKE\'S WRITE: the row still owes the counter and nothing waiting was sealed; a second carrier over the same stores asks the hook, and only then the waiting update and the ack leave', async () => {
  for (const g of [3, 0]) { // a counter of zero is owed like any other
    const { w, a, b2, hello } = await restoredContact(g);
    const answer = await answerTo(w, hello);
    // The phone stops the moment the take's write has landed: nothing after that write happens on this start.
    b2.stopWhen = (row, st) => row === ROW_OF(A) && st.recvEpoch !== null;
    const at = b2.events.length;
    const sent = w.wire.length;
    await assert.rejects(w.give(answer), /stopped/);
    assert.deepEqual(b2.events.slice(at), [`take:${g}:end`], 'the take is stored with the counter it owes; the hook was not asked and nothing was sealed');
    assert.equal(w.wire.length, sent, 'nothing left');
    const stored = await w.row(b2);
    assert.equal(stored.gOwed, g);
    assert.deepEqual(stored.out.map((e) => [e.seq, e.waited ?? false]), [['marker', false], ['1', true]], 'the update still waits, unsealed');
    assert.equal(await b2.device.get(sealKeyId(deriveUpdateKey(PAIR, B, A, hexToBytes(stored.myEpoch!)))), BigInt(0), 'not one cell was ever sealed under this row\'s sending key');
    // The next start: a second carrier over the SAME stores.
    const b3 = w.reopen(b2);
    const from = b3.events.length;
    await b3.c.tick((w.t.now += 1_000));
    const ev = b3.events.slice(from);
    assert.deepEqual(ev.filter(isAsk), [`g:asked:${g}`], 'the second carrier asks the hook, once, with the counter the row owes');
    const returned = ev.indexOf('g:returned');
    assert.ok(returned > ev.indexOf(`g:asked:${g}`), `the hook returned: ${ev}`);
    assert.deepEqual(ev.slice(0, returned).filter(isSeal), ['seal:marker'], 'before it returned only my own marker was sealed');
    assert.deepEqual(ev.slice(returned + 1), ['seal:cell', 'seal:cell'], 'hook returned, THEN sealed: the ack and the waiting update');
    assert.deepEqual((await w.kinds(w.wire.slice(sent))).sort(), ['ack', 'marker', 'update']);
    assert.equal((await w.row(b3)).gOwed, undefined);
    await w.pump();
    assert.deepEqual(a.got.slice(-1).map((x) => [x.text, x.g]), [['recorded before the take', g]]);
  }
});

test('O9 a hook that THROWS, or PASSES ITS BOUND, leaves the counter owed: my marker goes, no update, no ack and no new send is sealed, and the hook is asked again only after the retry wait', { timeout: 60_000 }, async () => {
  for (const fault of ['throws', 'passes its bound'] as const) {
    let calls = 0;
    const { w, a, b2, hello } = await restoredContact(3, {
      hookWaitMs: 25,
      onPeerG: async () => {
        calls += 1;
        if (calls > 1) return;
        if (fault === 'throws') throw new Error('feature broken');
        await new Promise<void>(() => undefined);
      },
    });
    const answer = await answerTo(w, hello);
    const at = b2.events.length;
    assert.equal(await w.give(answer), 'marker');
    const t0 = w.t.now;
    const owed = ['take:3:end', 'g:asked:3', 'seal:marker'];
    assert.deepEqual(b2.events.slice(at), owed, `${fault}: the hook did not return; my marker still goes, nothing else is sealed`);
    assert.equal((await w.row(b2)).gOwed, 3, 'still owed in the row');
    assert.equal(b2.c.deliveryFaults().hooks, 1, 'counted');
    // What is sent meanwhile is recorded and waits too: a send, and a batch.
    await w.send(b2, 'sent while the counter is owed');
    assert.deepEqual(await b2.c.sendEach([out(A, 'a batch while the counter is owed')]), [{ peer: A, seq: BigInt(3), waits: true }]);
    // Visits before the wait is over: the hook is not asked, and nothing waiting is sealed.
    await b2.c.tick((w.t.now = t0 + 1_000));
    await b2.c.tick((w.t.now = t0 + RETRY_MS - 1));
    assert.deepEqual(b2.events.slice(at), owed, `${fault}: not asked again before the wait is over, and still nothing sealed`);
    assert.deepEqual(await w.kinds(w.from(B, answer.n)), ['marker']);
    await b2.c.tick((w.t.now = t0 + RETRY_MS));
    assert.deepEqual(
      b2.events.slice(at + owed.length),
      ['g:asked:3', 'g:returned', 'seal:cell', 'seal:cell', 'seal:cell', 'seal:cell'],
      `${fault}: asked again; once it has returned the ack and the three waiting updates are sealed`,
    );
    assert.equal((await w.row(b2)).gOwed, undefined);
    await w.pump();
    assert.deepEqual(a.got.slice(-3).map((x) => [x.text, x.g]), [['recorded before the take', 3], ['sent while the counter is owed', 3], ['a batch while the counter is owed', 3]]);
  }
});

test('O10 PUBLIC CALLS WHILE THE RUNNER IS BUSY in the hook: a send, a batch and a tick return once their rows are stored and seal nothing waiting; what waited leaves only after the hook has returned', { timeout: 15_000 }, async () => {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  try {
    const { w, a, b2, hello } = await restoredContact(3, { hookWaitMs: 20_000, onPeerG: () => gate });
    const answer = await answerTo(w, hello);
    const at = b2.events.length;
    const taking = w.give(answer);
    await until(() => b2.events.includes('g:asked:3'));
    const { seq } = await w.send(b2, 'sent while the hook runs');
    assert.deepEqual(await b2.c.sendEach([out(A, 'a batch while the hook runs')]), [{ peer: A, seq: BigInt(3), waits: true }]);
    await b2.c.tick((w.t.now += 1_000));
    assert.deepEqual(b2.events.slice(at), ['take:3:end', 'g:asked:3', 'seal:marker'], 'the calls returned; only my marker was sealed while the hook was still running');
    assert.equal(await b2.c.hop(A, seq), 'queued');
    assert.deepEqual((await w.row(b2)).out.filter((e) => !e.marker).map((e) => e.waited), [true, true, true], 'each update is recorded, and waits unsealed');
    release();
    assert.equal(await taking, 'marker');
    const ev = b2.events.slice(at + 3);
    assert.equal(ev[0], 'g:returned');
    assert.ok(ev.length >= 3 && ev.slice(1).every((e) => e === 'seal:cell'), `hook returned, THEN sealed, by the runner: ${ev}`);
    await b2.c.tick((w.t.now += RETRY_MS)); // whatever has not left yet is due by now
    await w.pump();
    assert.deepEqual(
      a.got.slice(-3).map((x) => [x.text, x.g]),
      [['recorded before the take', 3], ['sent while the hook runs', 3], ['a batch while the hook runs', 3]],
      'in order, each stamped at the counter the hook was told',
    );
  } finally {
    release();
  }
});

test('O11 a key set that is NO LONGER CURRENT owes no counter: once the pair has linked again the hook is not asked for the old set, nothing stays owed, and the old set\'s ack goes', async () => {
  const w = world();
  const keys: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  let calls = 0;
  const a = w.makePhone(A, B, {
    g: 3,
    keys: async () => keys,
    onPeerG: async () => {
      calls += 1;
      throw new Error('feature broken');
    },
  });
  w.makePhone(B, A, { g: 3 });
  await w.send(a, 'a1');
  assert.equal(await w.give(w.from(A)[0]), 'pending');
  const t0 = w.t.now;
  assert.equal(await w.give(w.from(B)[0]), 'marker'); // taken on the current set: the counter is owed, and the hook throws
  assert.deepEqual([calls, (await w.row(a)).gOwed], [1, 3]);
  // The pair links again before the hook is asked a second time: the set that counter came on is now the one this phone is leaving.
  keys.current = { key: K2, passId: 'p2' };
  keys.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  await a.c.keysChanged(B);
  const mark = w.wire.length;
  await a.c.tick((w.t.now = t0 + RETRY_MS));
  assert.equal(calls, 1, 'the hook is not asked for a set that is no longer current');
  assert.equal((await w.row(a)).gOwed, undefined, 'and that set owes nothing any more');
  const leaving = [];
  for (const cell of w.wire.slice(mark)) {
    const r = await w.read(cell);
    if (r?.key === PAIR) leaving.push(r.kind);
  }
  assert.deepEqual(leaving, ['ack'], 'the ack that waited behind the counter leaves on the old set');
});

test('O12 a second take while the hook is still running for the first: the first return does not settle the later take\'s counter; the hook is asked for it too before anything waiting is sealed', { timeout: 15_000 }, async () => {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  try {
    const w = world();
    const a = w.makePhone(A, B, {
      g: 1,
      hookWaitMs: 20_000,
      onPeerG: async (_peer, g) => {
        if (g === 3) await gate; // the counter of the first restore's marker
      },
    });
    const b = w.makePhone(B, A, { g: 1 });
    await w.send(a, 'a1');
    await w.pump();
    // The contact restores, at break counter 3: its marker with the proof is taken, and the hook does not return yet.
    const b2 = await w.restore(b, { g: 3 });
    let mark = w.wire.length;
    assert.equal(await w.give(w.from(B).at(-1)!), 'pending');
    for (const cell of w.from(A, mark)) await w.give(cell);
    const [proof3] = w.from(B, mark);
    const at = a.events.length;
    const taking = w.give(proof3);
    await until(() => a.events.includes('g:asked:3'));
    await w.send(a, 'waits behind the counter');
    // It restores once more, at break counter 5, while that hook is still running: a tick answers its hello, and its proof is taken.
    const b3 = await w.restore(b2, { g: 5 });
    mark = w.wire.length;
    assert.equal(await w.give(w.from(B).at(-1)!), 'pending');
    await a.c.tick((w.t.now += 1_000));
    for (const cell of w.from(A, mark)) await w.give(cell);
    const [proof5] = w.from(B, mark);
    assert.equal(await w.give(proof5), 'marker');
    assert.equal((await w.row(a)).gOwed, 5, 'the later take owes its own counter');
    assert.ok(!a.events.slice(at).includes('seal:cell'), `nothing waiting was sealed meanwhile: ${a.events.slice(at)}`);
    release();
    await taking;
    const ev = a.events.slice(at);
    const asked5 = ev.indexOf('g:asked:5');
    assert.ok(asked5 > ev.indexOf('g:returned'), `asked for the later counter after the first call returned: ${ev}`);
    assert.equal(ev[asked5 + 1], 'g:returned');
    assert.ok(!ev.slice(0, asked5 + 2).includes('seal:cell'), `no update or ack was sealed before the later counter was told: ${ev}`);
    assert.ok(ev.slice(asked5 + 2).includes('seal:cell'), `and then what waited is sealed: ${ev}`);
    assert.equal((await w.row(a)).gOwed, undefined);
    await w.pump();
    assert.equal(b3.got.at(-1)!.text, 'waits behind the counter');
  } finally {
    release();
  }
});

test('O13 a row that owes a taken marker\'s counter, or a relink flag\'s end, is due at once for every role, a counter of zero included; an ended row owes nothing', () => {
  const taken: PeerState = {
    nextSeq: '1', myEpoch: 'a1'.repeat(16), rowSecret: '5c'.repeat(16), opened: true, recvEpoch: '07'.repeat(16), takes: 1, era: 1,
    out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false,
  };
  for (const role of [undefined, 'current', 'leaving', 'waiting'] as const) {
    assert.equal(dueOf(taken, role), Infinity, 'a row that owes nothing is not due');
    assert.equal(dueOf({ ...taken, gOwed: 0 }, role), 0);
    assert.equal(dueOf({ ...taken, gOwed: 7 }, role), 0);
    assert.equal(dueOf({ ...taken, relinkEndOwed: true }, role), 0);
    assert.equal(dueOf({ ...taken, gOwed: 7, relinkEndOwed: true, ended: true }, role), Infinity);
  }
});

test('O14 an update recorded while the counter hook was still running leaves as soon as the hook has returned: it does not wait out a retry time first', { timeout: 15_000 }, async () => {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  try {
    const { w, b2, hello } = await restoredContact(3, { hookWaitMs: 20_000, onPeerG: () => gate });
    const answer = await answerTo(w, hello);
    const taking = w.give(answer);
    await until(() => b2.events.includes('g:asked:3'));
    await w.send(b2, 'a block sent while the hook runs', { breakKind: true });
    release();
    assert.equal(await taking, 'marker');
    await b2.c.tick((w.t.now += 1_000));
    assert.deepEqual((await w.kinds(w.from(B, answer.n))).sort(), ['ack', 'marker', 'update', 'update'], 'both updates have left a second after the hook returned');
  } finally {
    release();
  }
});

// ── a relink flag ends only by a take on the current set ────────────────────────────────────────────────────────────────────

/**
 * A pass exchange has happened: the new set is current on both phones, the first one leaving, and updates flow both ways. A phone of the
 * contact restored from a backup with the first key only is answered; the relay keeps what it sends next (its marker with the proof), and
 * the contact's own phone goes on. Then the relay hands the kept proof over: the row of the set this phone is leaving takes it, and the relink flag is raised for that pair.
 */
async function strandedPair() {
  const w = world();
  const ka: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const kb: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const a = w.makePhone(A, B, { g: 2, keys: async () => ka });
  const b = w.makePhone(B, A, { g: 2, keys: async () => kb });
  await w.send(a, 'a0');
  await w.pump();
  for (const k of [ka, kb]) {
    k.current = { key: K2, passId: 'p2' };
    k.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  }
  await a.c.keysChanged(B);
  await b.c.keysChanged(A);
  await w.send(a, 'on the new set');
  await w.send(b, 'back on the new set');
  await w.pump();
  const mark = w.wire.length;
  await w.restore(b, { g: 2 }); // the first key only
  const hello = w.from(B, mark)[0];
  const kept = await w.pump((cell) => cell.from === B && cell.n > hello.n);
  assert.ok(kept.length >= 1, 'the relay holds the proof');
  const b2 = w.reopen(b);
  assert.deepEqual([w.texts(b2).at(-1), w.texts(a).at(-1)], ['on the new set', 'back on the new set']);
  assert.equal(await a.c.linkState(B), 'ok');
  const at = a.events.length;
  await w.replay(kept);
  await w.pump();
  assert.deepEqual([a.relinks, await a.c.linkState(B), await a.store.getRelink(B)], [1, 'relink', 'p1'], 'the flag is raised, once, for the pass the contact is stranded on');
  assert.deepEqual(a.events.slice(at).filter((e) => e.startsWith('take:') || isAsk(e)), ['take:-:-'], 'a take on a LEAVING set owes no counter and no flag\'s end, and tells no hook');
  return { w, a, b2, kb };
}

test('O20 a relink flag another key set raised does NOT end by a fresh update, an ack, cells handed over again or a visit on the current set; a TAKE on the current set ends it', async () => {
  const { w, a, b2, kb } = await strandedPair();
  const stands = async (why: string) => assert.deepEqual([await a.c.linkState(B), await a.store.getRelink(B), a.relinks], ['relink', 'p1', 1], why);
  const mark = w.wire.length;
  await w.send(b2, 'still here');
  await w.pump();
  assert.equal(w.texts(a).at(-1), 'still here');
  await stands('a fresh update on the current set ends nothing: it may be late, or handed over again');
  await w.send(a, 'are you there', { ref: 'q' });
  await w.pump();
  assert.deepEqual(a.acked.slice(-1), ['q']);
  await stands('nor does an ack');
  await w.replay(w.from(B, mark));
  await w.pump();
  await stands('nor do cells handed over again, nor any number of visits');
  // The contact's phone is restored once more, this time holding the current set: its marker with the proof is TAKEN there.
  const at = a.events.length;
  const b3 = await w.restore(b2, { g: 2, keys: async () => kb });
  await w.pump();
  assert.ok(a.events.slice(at).includes('take:2:end'), `the take's own write owes the flag's end: ${a.events.slice(at)}`);
  assert.deepEqual([await a.c.linkState(B), await a.store.getRelink(B), a.relinks], ['ok', null, 1], 'a take is a round trip under the current key: the flag ends');
  assert.equal((await w.row(a, K2)).relinkEndOwed, undefined, 'settled: nothing stays owed');
  assert.equal(a.restored, 1);
  await w.send(b3, 'linked again');
  await w.pump();
  assert.equal(w.texts(a).at(-1), 'linked again');
});

test('O21 the flag\'s END IS OWED in the row by the take\'s write: while the flag cannot be read or written it stands and stays owed, visit after visit; the first visit after that ends it, also on a second carrier after a stop', async () => {
  for (const failing of ['write', 'read', 'stop'] as const) {
    const { w, a, b2, kb } = await strandedPair();
    const mark = w.wire.length;
    const b3 = await w.restore(b2, { g: 2, keys: async () => kb });
    assert.equal(await w.give(w.from(B, mark)[0]), 'pending'); // the hello is answered with a challenge
    for (const cell of w.from(A, mark)) await w.give(cell); // the restored phone takes: its marker with the proof leaves
    const [proof] = w.from(B, mark).slice(1);
    const real = { get: a.store.getRelink.bind(a.store), set: a.store.setRelink.bind(a.store) };
    let broken = true;
    if (failing === 'write') {
      a.store.setRelink = async (peer, passId) => {
        if (broken) throw new Error('disk');
        return real.set(peer, passId);
      };
    }
    if (failing === 'read') {
      a.store.getRelink = async (peer) => {
        if (broken) throw new Error('disk');
        return real.get(peer);
      };
    }
    const taken = (await b3.store.getRow(ROW_OF(A, K2)))!.myEpoch;
    if (failing === 'stop') a.stopWhen = (row, st) => row === ROW_OF(B, K2) && st.recvEpoch === taken;
    if (failing === 'stop') await assert.rejects(w.give(proof), /stopped/);
    else assert.equal(await w.give(proof), 'marker');
    const state = async () => [await real.get(B), (await w.row(a, K2)).relinkEndOwed, (await w.row(a, K2)).recvEpoch === taken];
    assert.deepEqual(await state(), ['p1', true, true], `${failing}: the take is stored, the flag stands and its end is owed in the row`);
    let a2 = a;
    if (failing === 'stop') a2 = w.reopen(a);
    else {
      for (let i = 0; i < 3; i++) await a.c.tick((w.t.now += 1_000));
      assert.deepEqual(await state(), ['p1', true, true], `${failing}: visits that cannot decide leave it standing and owed`);
      broken = false;
    }
    assert.equal(await a2.c.linkState(B), 'relink');
    await a2.c.tick((w.t.now += 1_000));
    assert.deepEqual(await state(), [null, undefined, true], `${failing}: the row's next visit ends the flag, and nothing stays owed`);
    assert.deepEqual([await a2.c.linkState(B), a.relinks], ['ok', 1]);
  }
});

test('O22 A NEW PASS EXCHANGE: once its set is proved, the new set\'s hello handed over again ends nothing; the first contact\'s TAKE on that set ends the flag', async () => {
  const w = world();
  const ka: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const kb: CarrierKeySets = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const a = w.makePhone(A, B, { keys: async () => ka });
  const b = w.makePhone(B, A, { keys: async () => kb });
  await w.send(a, 'a0');
  await w.pump();
  // A new pass exchange: the new set is current on both phones, the first one leaving.
  for (const k of [ka, kb]) {
    k.current = { key: K2, passId: 'p2' };
    k.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  }
  await a.c.keysChanged(B);
  let mark = w.wire.length;
  await w.restore(b); // a phone from a backup that holds the first set only
  const hello = w.from(B, mark)[0];
  const proofOnOld = await w.pump((cell) => cell.from === B && cell.n > hello.n); // the relay keeps its marker with the proof
  const b2 = w.reopen(b);
  await b2.c.keysChanged(A);
  mark = w.wire.length;
  await b2.c.tick((w.t.now += 1_000)); // the new set's row says hello
  const [helloOnNew] = w.from(B, mark);
  assert.deepEqual(await w.read(helloOnNew), { kind: 'marker', g: 0, key: K2 });
  assert.equal(await w.give(helloOnNew), 'pending'); // it proves the new set to this phone; nothing is taken
  const heldBack = await w.pump((cell) => cell.from === B); // the relay keeps everything else the contact sends
  // The relay hands the kept proof over: the leaving set's row takes it and the flag is raised.
  await w.replay(proofOnOld);
  heldBack.push(...(await w.pump((cell) => cell.from === B)));
  const onNew = await w.row(a, K2);
  assert.deepEqual([onNew.proved, onNew.recvEpoch], [true, null], 'the new set is proved, and has taken nothing');
  const stands = async (why: string) => assert.deepEqual([await a.c.linkState(B), await a.store.getRelink(B), a.relinks], ['relink', 'p1', 1], why);
  await stands('raised by the take on the leaving set');
  assert.equal(await w.give(helloOnNew), 'pending');
  await a.c.tick((w.t.now += 1_000));
  await stands('the new set\'s hello handed over again proves nothing fresh');
  // The relay lets the rest through: the contact's marker on the new set echoes this phone's epoch there, and is taken.
  const at = a.events.length;
  await w.replay(heldBack);
  await w.pump();
  assert.ok(a.events.slice(at).includes('take:0:end'), `taken on the current set: ${a.events.slice(at)}`);
  assert.equal((await w.row(a, K2)).recvEpoch, (await b2.store.getRow(ROW_OF(A, K2)))!.myEpoch);
  assert.deepEqual([await a.c.linkState(B), await a.store.getRelink(B), a.relinks], ['ok', null, 1], 'the take on the current set ends the flag');
  assert.equal((await w.row(a, K2)).relinkEndOwed, undefined);
});

test('O23 a flag the CURRENT set raised itself (its key can seal nothing more) does not end by a take on that same set: only another pass exchange repairs that pair', async () => {
  const w = world();
  const a = w.makePhone(A, B, { g: 2 });
  const b = w.makePhone(B, A, { g: 2 });
  await w.send(a, 'a1');
  await w.pump();
  await a.device.set(sealKeyId(deriveUpdateKey(PAIR, A, B, hexToBytes((await w.row(a)).myEpoch!))), MAX_SEALS_PER_KEY);
  await assert.rejects(w.send(a, 'over the limit'));
  const flagged = async () => [await a.c.linkState(B), await a.store.getRelink(B), a.relinks];
  assert.deepEqual(await flagged(), ['relink', 'p1', 1], 'flagged for the pass of the set that can seal nothing more');
  // The contact restores: its hello is answered (a marker travels under its own key) and its proof is taken on this same set.
  const b2 = await w.restore(b, { g: 2 });
  const mark = w.wire.length;
  const at = a.events.length;
  assert.equal(await w.give(w.from(B).at(-1)!), 'pending');
  for (const cell of w.from(A, mark)) await w.give(cell);
  for (const cell of w.from(B, mark)) await w.give(cell);
  assert.ok(a.events.slice(at).includes('take:2:end'), `taken on the current set: ${a.events.slice(at)}`);
  assert.equal((await w.row(a)).recvEpoch, (await w.row(b2)).myEpoch);
  assert.deepEqual(await flagged(), ['relink', 'p1', 1], 'the flag names this very set: a take on it ends nothing');
  assert.equal((await w.row(a)).relinkEndOwed, undefined, 'and nothing stays owed');
  await w.pump();
  assert.deepEqual(await flagged(), ['relink', 'p1', 1], 'nor is it raised a second time');
});
