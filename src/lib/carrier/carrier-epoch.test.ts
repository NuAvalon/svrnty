// How a contact's EPOCH is taken: only by a marker that returns the challenge this phone issues for it now, or, while this phone holds no
// epoch for the contact at all, by one that echoes this phone's own epoch. Two phones and a relay that keeps every cell it ever carried,
// withholds what the test says, and hands old cells back in any order. Nothing a relay kept may take an epoch, deliver an update again,
// acknowledge anything, or lock the contact's live epoch out.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { frameBody, unframeBody } from './body-frame';
import {
  MAX_SEALS_PER_KEY,
  SLOT_BYTES,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  openBlob,
  pairKeyId,
  sealCounted,
  sealKeyId,
} from './update-seal';
import {
  ANSWERS_PER_EPOCH_PER_DAY,
  BREAK_ACK_TIMEOUT_MS,
  CarrierRowUnreadableError,
  MAX_ACKED_OWED,
  MAX_BATCHES_PER_ROW,
  MAX_INBOX_PER_ROW,
  TAKES_PER_DAY,
  carrierRowId,
  createUpdateCarrier,
  memoryCarrierStore,
  memoryDeviceStore,
  type CarrierDeps,
  type CarrierIncoming,
  type CarrierOutgoing,
  type CarrierRepairPorts,
  type PeerState,
  type ReceiveResult,
  type SlotContext,
  type UpdateCarrier,
} from './update-carrier';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { SEALED } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

const PAIR = new Uint8Array(32).fill(7);
const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const ROW_OF = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

interface Cell {
  n: number;
  from: string;
  to: string;
  sealed: Uint8Array;
}

interface Phone {
  me: string;
  peer: string;
  c: UpdateCarrier;
  store: ReturnType<typeof memoryCarrierStore>;
  device: ReturnType<typeof memoryDeviceStore>;
  /** Every update handed to the feature, in order. */
  got: { era: number; seq: bigint; text: string; g: number }[];
  /** onPeerRestored reports. */
  restored: number;
  /** Slot and break-counter hand-ups, in order ('slot:update', 'slot:ack', 'g'). */
  hooks: string[];
  /** Phone acks reported by ref. */
  acked: string[];
  /** Every slotFor call's kind, in order. */
  slotAsks: string[];
  /** This phone's break counter for the pair (gOf). */
  g: number;
  /** Whether a higher break counter told by the carrier is taken over (a phone that lost its own). */
  adopt: boolean;
  /** onSetProved reports (pass ids). */
  proved: string[];
  /** onRelinkNeeded reports. */
  relinks: number;
}

interface PhoneOptions {
  /** Reuse another phone's stores and records: the same phone, started again. */
  over?: Phone;
  /** No onPeerRestored subscriber (a start before the features are wired). */
  noRestoreHandler?: boolean;
  slotFor?: CarrierDeps['slotFor'];
  g?: number;
  adopt?: boolean;
  keys?: CarrierDeps['keys'];
  /** Extra fields a relay puts in its deposit reply for one cell (the cell's recipient is given). */
  reply?: (to: string) => Record<string, unknown>;
  /** Called at the start of every upload with its recipients, in order; what it throws fails that upload (nothing of it is stored). */
  upload?: (to: string[]) => void;
  hourlyBudgetBytes?: number;
  /** No handler for the 'know' tag yet (a start before the feature is wired). */
  noKnowHandler?: boolean;
  /** The tags this app version handles (CarrierDeps.features). */
  features?: string[];
  hookWaitMs?: number;
  onSlot?: CarrierDeps['onSlot'];
  onPeerG?: CarrierDeps['onPeerG'];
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

function world() {
  const t = { now: 2_000_000_000, mono: 0 };
  /** Everything ever deposited, in order: the relay keeps it all. */
  const wire: Cell[] = [];
  let cursor = 0;
  const phones = new Map<string, Phone>();

  function makePhone(me: string, peer: string, restoredAt: number | null, opt: PhoneOptions = {}): Phone {
    // CARRIER_STORE=sealed runs this whole file over the sealed store (carrier-store.ts), each phone under its own owner key.
    const sealed = !opt.over && SEALED ? sealedSide(ownerOf(`${me}:${phones.size}:${wire.length}`)) : null;
    const store = opt.over?.store ?? (sealed ? (serialized(sealed.store) as unknown as ReturnType<typeof memoryCarrierStore>) : memoryCarrierStore());
    const device = opt.over?.device ?? (sealed ? (serialized(sealed.device) as unknown as ReturnType<typeof memoryDeviceStore>) : memoryDeviceStore());
    const p = (opt.over ?? { me, peer, store, device, got: [], restored: 0, hooks: [], acked: [], slotAsks: [], g: opt.g ?? 0, adopt: !!opt.adopt, proved: [], relinks: 0 }) as unknown as Phone;
    const repairs: CarrierRepairPorts = {
      canaryOpens: async () => true,
      resetRow: async () => 'absent',
      resetsAt: async () => [],
      noteReset: async () => undefined,
      rebaseResets: async () => undefined,
      restoredAt: async () => restoredAt,
    };
    p.c = createUpdateCarrier({
      me,
      keys: opt.keys ?? (async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] })),
      transport: { storedSize: testStoredSize,
        async depositBatch(cells) {
          opt.upload?.(cells.map((x) => x.peer));
          for (const x of cells) wire.push({ n: wire.length, from: me, to: x.peer, sealed: x.sealed });
          return cells.map((x) => ({ peer: x.peer, mailboxAck: true, ...(opt.reply ? opt.reply(x.peer) : {}) }));
        },
      },
      store,
      device,
      repairs,
      gOf: async () => p.g,
      now: () => t.now,
      mono: () => t.mono,
      onSetProved: async (_peer, passId) => {
        p.proved.push(passId);
      },
      onSlot:
        opt.onSlot ??
        (async (ctx: SlotContext) => {
          p.hooks.push(`slot:${ctx.kind}`);
        }),
      onPeerG:
        opt.onPeerG ??
        (async (_peer, g) => {
          p.hooks.push('g');
          if (p.adopt && g > p.g) p.g = g;
        }),
      ...(opt.features ? { features: opt.features } : {}),
      ...(opt.hookWaitMs !== undefined ? { hookWaitMs: opt.hookWaitMs } : {}),
      ...(opt.hourlyBudgetBytes !== undefined ? { hourlyBudgetBytes: opt.hourlyBudgetBytes } : {}),
      ...(opt.slotFor
        ? {
            slotFor: async (ctx) => {
              p.slotAsks.push(ctx.kind);
              return opt.slotFor!(ctx);
            },
          }
        : {}),
    });
    if (!opt.noKnowHandler) {
      p.c.onDeliver('know', async (m: CarrierIncoming) => {
        p.got.push({ era: m.era, seq: m.seq, text: dec(m.body), g: m.g });
      });
    }
    p.c.onRelinkNeeded(async () => {
      p.relinks += 1;
    });
    if (!opt.noRestoreHandler) {
      p.c.onPeerRestored(async () => {
        p.restored += 1;
      });
    }
    p.c.onPhoneAcked(async (_peer, ref) => {
      p.acked.push(ref);
    });
    phones.set(me, p);
    return p;
  }

  const give = (cell: Cell): Promise<ReceiveResult> => phones.get(cell.to)!.c.receive(cell.from, cell.sealed, t.now);

  /**
   * Ticks both phones and delivers every cell not yet handed over, in order, until nothing moves. `withhold` keeps a cell back (the relay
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
        moved = true;
        if (withhold(cell)) kept.push(cell);
        else await give(cell);
      }
      quiet = moved ? 0 : quiet + 1;
    }
    return kept;
  }

  /** Hands cells the relay kept to their recipient again, in the given order. */
  async function replay(cells: readonly Cell[]): Promise<ReceiveResult[]> {
    const out: ReceiveResult[] = [];
    for (const cell of cells) out.push(await give(cell));
    return out;
  }

  /** Keys kept, rows gone: a new phone for this identity, which announces itself. */
  async function restore(me: string, opt: PhoneOptions = {}): Promise<Phone> {
    const old = phones.get(me)!;
    const p = makePhone(me, old.peer, t.now, opt);
    await p.c.announce(old.peer, t.now);
    return p;
  }

  const send = (p: Phone, text: string, extra: { ref?: string; breakKind?: boolean } = {}) =>
    p.c.send({ peer: p.peer, kind: 'update', feature: 'know', body: enc(text), ...extra });
  const from = (id: string, since = 0) => wire.filter((x) => x.from === id && x.n >= since);
  const row = async (p: Phone) => (await p.store.getRow(ROW_OF(p.peer)))!;
  const texts = (p: Phone) => p.got.map((g) => g.text);

  /** The same phone started again over its stored rows (a stop and a start). */
  const reopen = (p: Phone, opt: PhoneOptions = {}) => makePhone(p.me, p.peer, null, { ...opt, over: p });

  return { t, wire, phones, a: makePhone(A, B, null), b: makePhone(B, A, null), pump, replay, restore, reopen, makePhone, send, from, row, texts, give };
}

/** A deterministic shuffle, so a failing order can be run again. */
function shuffled<T>(items: readonly T[], seed: number): T[] {
  const out = [...items];
  let s = seed >>> 0;
  for (let i = out.length - 1; i > 0; i--) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const j = s % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// ── a first contact ──────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E1 FIRST CONTACT: an update to a contact whose epoch I hold none of waits behind my hello (one cell leaves), then arrives once and is phone-acked', async () => {
  const w = world();
  const { seq } = await w.send(w.a, 'one', { ref: 'r1' });
  assert.equal(w.from(A).length, 1, 'only the hello leaves: the contact could not open an update yet');
  assert.equal(await w.a.c.hop(B, seq), 'queued');
  await w.pump();
  assert.deepEqual(w.texts(w.b), ['one']);
  assert.equal(await w.a.c.hop(B, seq), 'phone-acked');
  assert.deepEqual(w.a.acked, ['r1']);
  assert.equal(w.a.restored + w.b.restored, 0, 'a first contact is nobody\'s restore');
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(w.b)).myEpoch);
  assert.equal((await w.row(w.b)).recvEpoch, (await w.row(w.a)).myEpoch);
});

test('E2 FIRST CONTACT from both sides at once: both hellos cross, each takes the other once, every update arrives once', async () => {
  const w = world();
  await w.send(w.a, 'from a');
  await w.send(w.b, 'from b');
  await w.pump();
  assert.deepEqual([w.texts(w.a), w.texts(w.b)], [['from b'], ['from a']]);
  assert.equal(w.a.restored + w.b.restored, 0);
});

test('E3 the side that ANSWERS a hello sends only its answer until it has taken the contact\'s epoch; then what waited leaves in that pass, in order', async () => {
  const w = world();
  await w.send(w.a, 'hello side');
  await w.replay(w.from(A)); // b sees the hello and answers
  const before = w.from(B).length;
  await w.send(w.b, 'answer side 1');
  await w.send(w.b, 'answer side 2');
  assert.equal(w.from(B).length, before, 'nothing leaves: b has taken no epoch, so nothing fresh from a has reached it');
  const m1 = w.wire.length;
  for (const cell of w.from(B)) await w.give(cell); // a takes b's answer: its proof marker and its update go out
  const m2 = w.wire.length;
  for (const cell of w.from(A, m1)) await w.give(cell); // b takes a's epoch
  assert.ok(w.from(B, m2).length >= 2, 'what waited leaves in the pass that took the epoch');
  await w.pump();
  assert.deepEqual(w.texts(w.a), ['answer side 1', 'answer side 2']);
  assert.deepEqual(w.texts(w.b), ['hello side']);
});

// ── a restore ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E4 A RESTORE: the restored phone is taken again by a fresh challenge; it is reported once; what was not phone-acked arrives; nothing arrives twice', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  await w.send(w.b, 'b1'); // acked by the phone that is about to be lost
  await w.pump();
  await w.send(w.b, 'b2 unacked'); // deposited; the phone it was for is lost before it is handed over
  const a2 = await w.restore(A);
  await w.send(a2, 'a2 after restore');
  await w.pump();
  assert.equal(w.b.restored, 1, 'the contact is told once');
  assert.equal(a2.restored, 0, 'my own fresh start is not the contact\'s restore');
  assert.deepEqual(w.texts(w.b), ['a1', 'a2 after restore']);
  assert.ok(w.texts(a2).includes('b2 unacked'), 'what the lost phone never acked is sent again');
  assert.equal(w.texts(a2).filter((x) => x === 'b2 unacked').length, 1);
  assert.ok(!w.texts(a2).includes('b1'), 'what the lost phone acked is the features\' to resend, not the carrier\'s');
  assert.ok(w.b.got[1].era > w.b.got[0].era, 'the order handed to features moves on at the take');
});

test('E5 BOTH restore at once: each answers the other\'s hello and takes it; updates flow both ways; neither holds a dead epoch', async () => {
  const w = world();
  await w.send(w.a, 'old');
  await w.pump();
  const a2 = await w.restore(A);
  const b2 = await w.restore(B);
  await w.send(a2, 'a new');
  await w.send(b2, 'b new');
  await w.pump();
  assert.deepEqual([w.texts(a2), w.texts(b2)], [['b new'], ['a new']]);
  assert.equal((await w.row(a2)).recvEpoch, (await w.row(b2)).myEpoch);
  assert.equal((await w.row(b2)).recvEpoch, (await w.row(a2)).myEpoch);
});

// ── what a relay kept ────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E6 after MY restore, every cell the contact ever sent my lost phone, handed back before anything fresh, takes nothing and delivers nothing; the live contact is then taken', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.send(w.b, 'b1');
  await w.pump();
  await w.send(w.b, 'b2');
  await w.pump();
  const old = w.from(B);
  const a2 = await w.restore(A);
  const results = await w.replay(old);
  assert.ok(results.every((r) => r === 'refused' || r === 'pending'), `nothing old is taken: ${results.join(',')}`);
  assert.equal(results.filter((r) => r === 'pending').length, 1, 'only its hello is a candidate; markers it made for my lost epoch are refused outright and cost no answer');
  assert.deepEqual(w.texts(a2), []);
  assert.equal((await w.row(a2)).recvEpoch, null);
  assert.equal(await a2.c.linkState(B), 'reconnecting', 'a replay alone never reads as linked again');
  await w.send(w.b, 'b3 fresh');
  await w.pump();
  assert.ok(w.texts(a2).includes('b3 fresh'));
  assert.equal((await w.row(a2)).recvEpoch, (await w.row(w.b)).myEpoch, 'the live epoch is taken, not locked out');
  assert.equal(await a2.c.linkState(B), 'ok');
});

test('E7 after MY restore, acks the contact made for my lost epoch acknowledge nothing, even once I hold its (unchanged) epoch again: my update stays unacked until its phone acks it', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  await w.send(w.a, 'a2');
  await w.pump();
  const old = w.from(B); // its markers, and its acks of my lost phone's updates 1 and 2
  const a2 = await w.restore(A);
  const { seq } = await w.send(a2, 'a block', { breakKind: true, ref: 'blk' });
  // The handshake completes (b's answer reaches me, my proof and my update reach b), but everything b sends after its answer is kept back.
  const mark = w.wire.length;
  let answered = false;
  const kept = await w.pump((cell) => {
    if (cell.from !== B || cell.n < mark) return false;
    if (!answered) return !(answered = true);
    return true;
  });
  assert.equal((await w.row(a2)).recvEpoch, (await w.row(w.b)).myEpoch, 'I hold its epoch again: its old acks now open');
  assert.deepEqual(w.texts(w.b).slice(-1), ['a block'], 'b has the update; its ack is kept back');
  for (const seed of [1, 2]) {
    const results = await w.replay(shuffled(old, seed));
    assert.ok(!results.includes('ack') && !results.includes('marker'), results.join(','));
  }
  assert.notEqual(await a2.c.hop(B, seq), 'phone-acked');
  assert.deepEqual(a2.acked, []);
  assert.ok((await w.row(a2)).out.some((e) => e.marker), 'my marker is still waiting for an ack too');
  await w.replay(kept);
  assert.equal(await a2.c.hop(B, seq), 'phone-acked');
  assert.deepEqual(a2.acked, ['blk']);
});

test('E8 a contact that restored MANY times: every cell of every replaced epoch, handed back in any order, takes nothing; the live epoch keeps working', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  let b = w.b;
  for (let i = 1; i <= 20; i++) {
    w.t.now += 86_400_000; // a day apart: answers and restore reports are capped per day
    w.t.mono += 86_400_000;
    const mark = w.wire.length;
    b = await w.restore(B);
    await w.send(b, `b era ${i}`);
    await w.pump();
    assert.equal(w.texts(b).length, 0);
    assert.ok(w.from(B, mark).length > 0);
  }
  const live = (await w.row(b)).myEpoch;
  const eraBefore = (await w.row(w.a)).era;
  const seen = w.texts(w.a).length;
  assert.equal(w.a.restored, 20, 'each real restore was reported');
  // Everything b ever sent, the live epoch's cells included: an old one must take nothing, a live one is a duplicate.
  for (const seed of [1, 2, 3]) {
    const results = await w.replay(shuffled(w.from(B), seed));
    assert.ok(!results.includes('marker') && !results.includes('delivered'), `seed ${seed}: ${results.join(',')}`);
  }
  assert.equal((await w.row(w.a)).recvEpoch, live);
  assert.equal((await w.row(w.a)).era, eraBefore, 'no take happened');
  assert.equal(w.texts(w.a).length, seen, 'nothing was delivered again');
  await w.send(b, 'still here');
  await w.pump();
  assert.equal(w.texts(w.a).at(-1), 'still here');
});

test('E9 ANSWERED, NEVER PROVED, HANDED BACK LATER: a restore whose proof the relay kept is not taken after a second restore was; its updates never arrive over the newer ones', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.send(w.b, 'visible');
  await w.pump();
  // First restore of b: its hello reaches a, a's answer reaches it, and everything it sends after that is kept back.
  const x = await w.restore(B);
  const xFrom = w.wire.length;
  let helloSeen = false;
  const keptX = await w.pump((cell) => {
    if (cell.from !== B) return false;
    if (!helloSeen) {
      helloSeen = true; // its first cell (the hello) goes through
      return false;
    }
    return true;
  });
  await w.send(x, 'visible again (era x)');
  keptX.push(...(await w.pump((cell) => cell.from === B)));
  assert.ok(keptX.length >= 2, 'the relay holds the proof and what followed it');
  assert.equal(w.a.restored, 0, 'an answered hello is not a restore');
  assert.notEqual((await w.row(w.a)).recvEpoch, (await w.row(x)).myEpoch);
  // Second restore of b: taken, and life goes on.
  const y = await w.restore(B);
  await w.send(y, 'private');
  await w.pump();
  assert.equal(w.a.restored, 1);
  assert.equal(w.texts(w.a).at(-1), 'private');
  const live = (await w.row(y)).myEpoch;
  const era = (await w.row(w.a)).era;
  // The relay hands back x's hello, then everything it kept, in order and then shuffled.
  const xHello = w.from(B, xFrom).slice(0, 1);
  for (const cells of [[...xHello, ...keptX], shuffled([...xHello, ...keptX], 5), shuffled([...xHello, ...keptX], 6)]) {
    const results = await w.replay(cells);
    assert.ok(!results.includes('marker') && !results.includes('delivered') && !results.includes('ack'), results.join(','));
    await w.a.c.tick((w.t.now += 1_000));
  }
  assert.equal((await w.row(w.a)).recvEpoch, live, 'the replaced epoch is never taken');
  assert.equal((await w.row(w.a)).era, era);
  assert.equal(w.a.restored, 1);
  assert.ok(!w.texts(w.a).includes('visible again (era x)'));
  await w.send(y, 'still private');
  await w.pump();
  assert.equal(w.texts(w.a).at(-1), 'still private', 'the live epoch is not locked out');
});

test('E10 a proof is good for ONE take: the same proof marker handed back after it was used, and after a later take, changes nothing', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  const b2 = await w.restore(B);
  await w.pump();
  const b2Cells = w.from(B, mark);
  const era = (await w.row(w.a)).era;
  assert.deepEqual((await w.replay(b2Cells)).filter((r) => r === 'marker'), [], 'used once already');
  assert.equal((await w.row(w.a)).era, era);
  const b3 = await w.restore(B);
  await w.pump();
  await w.replay(shuffled(b2Cells, 9));
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(b3)).myEpoch);
  assert.equal((await w.row(b2)).myEpoch === (await w.row(b3)).myEpoch, false);
});

test('E11 REFLECTION: every cell I ever sent, handed back to me as if the contact had sent it, is refused and moves nothing', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.send(w.b, 'b1');
  await w.pump();
  const b2 = await w.restore(B);
  await w.pump();
  const before = JSON.stringify(await w.row(w.a));
  for (const cell of w.from(A)) assert.equal(await w.a.c.receive(B, cell.sealed, w.t.now), 'refused');
  assert.equal(JSON.stringify(await w.row(w.a)), before);
  assert.equal(w.texts(b2).length, 0);
});

// ── acks ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E12 an ack counts once: handed back, it is a duplicate, acknowledges nothing new and does not move the relay notice\'s clock', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  const acks = w.from(B);
  const clock = await w.a.store.getLastPhoneAckAt();
  w.t.now += 3_600_000;
  const { seq } = await w.send(w.a, 'a2 swallowed', { breakKind: true });
  const results = await w.replay(acks);
  assert.ok(results.every((r) => r === 'duplicate' || r === 'refused'), results.join(','));
  assert.notEqual(await w.a.c.hop(B, seq), 'phone-acked');
  assert.equal(await w.a.store.getLastPhoneAckAt(), clock);
});

test('E13 the ack counter starts over with the contact\'s epoch: a restored contact\'s first ack is accepted after it is taken', async () => {
  const w = world();
  for (const text of ['a1', 'a2', 'a3']) {
    await w.send(w.a, text);
    await w.pump(); // three acks under the first epoch: its counter is at 3 or more
  }
  const b2 = await w.restore(B);
  await w.pump();
  const { seq } = await w.send(w.a, 'a4');
  await w.pump();
  assert.equal(await w.a.c.hop(B, seq), 'phone-acked', 'its counter began at 1 again and was not dropped as old');
  assert.equal(w.texts(b2).at(-1), 'a4');
});

// ── hooks ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E14 slots and break counters are handed up only for an update whose number is USED in order, or an accepted ack: never a held update, never a candidate\'s cell; a marker tells its break counter only when it is TAKEN, and never a slot', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  w.a.hooks.length = 0;
  w.b.hooks.length = 0;
  // Two updates, the second handed over first: nothing goes up until its number is used.
  const mark = w.wire.length;
  await w.send(w.a, 'a2');
  await w.send(w.a, 'a3');
  const [c2, c3] = w.from(A, mark);
  assert.equal(await w.give(c3), 'held');
  assert.deepEqual(w.b.hooks, [], 'a held update hands nothing up');
  assert.equal(await w.give(c2), 'delivered');
  assert.deepEqual(w.b.hooks.filter((h) => h === 'slot:update').length, 2);
  assert.deepEqual(w.texts(w.b), ['a1', 'a2', 'a3']);
  // A restored contact's hello and everything it sends before it is taken: nothing goes up on my side.
  w.a.hooks.length = 0;
  const m1 = w.wire.length;
  const b2 = await w.restore(B); // its hello
  await w.send(b2, 'b after'); // waits behind the hello
  for (const cell of w.from(B, m1)) await w.give(cell); // I answer with a challenge
  const m2 = w.wire.length;
  for (const cell of w.from(A, m1)) await w.give(cell); // it takes my answer and sends its proof marker, then the update
  const [proof, ...updates] = w.from(B, m2);
  assert.ok(proof && updates.length >= 1);
  for (const cell of updates) assert.equal(await w.give(cell), 'refused', 'a cell under an epoch I have not taken does not open');
  assert.deepEqual(w.a.hooks, [], 'a hello, and cells under an epoch I have not taken, hand nothing up');
  assert.equal(await w.give(proof), 'marker');
  assert.deepEqual(w.a.hooks, ['g'], 'the marker that is taken tells its break counter, and no slot');
  await w.pump();
  assert.equal(w.texts(w.a).at(-1), 'b after');
  const handed: string[] = [...w.a.hooks];
  assert.ok(handed.includes('slot:update') && handed.includes('g'));
});

// ── limits ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E15 hellos handed back by a relay cost at most two answers a day each, and the live contact is still answered the same day', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const hellos: Cell[] = [];
  for (let i = 0; i < 4; i++) {
    const mark = w.wire.length;
    await w.restore(B);
    hellos.push(w.from(B, mark)[0]);
    await w.pump((cell) => cell.from === B); // none of these restores ever completes
  }
  const live = await w.restore(B);
  await w.send(live, 'live');
  const mark = w.wire.length;
  // The relay hands every old hello back, again and again, before the live phone's hello.
  for (let i = 0; i < 5; i++) await w.replay(shuffled(hellos, i));
  const answers = w.from(A, mark).length;
  assert.ok(answers >= 4 && answers <= 8, `two answers a day for each of the four, no more: ${answers}`);
  await w.pump(); // the live phone's hello and everything after it
  assert.equal(w.texts(w.a).at(-1), 'live', 'the same day, whatever the relay handed back first');
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(live)).myEpoch);
  assert.equal(w.a.restored, 1);
});

test('E16 at a key\'s seal limit no new epoch is drawn under a living row: the pair is flagged for a new pass exchange and nothing more leaves under that key', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  const st = await w.row(w.a);
  const epoch = Uint8Array.from(st.myEpoch!.match(/../g)!.map((h) => parseInt(h, 16)));
  await w.a.device.set(sealKeyId(deriveUpdateKey(PAIR, A, B, epoch)), MAX_SEALS_PER_KEY);
  const mark = w.wire.length;
  await assert.rejects(w.send(w.a, 'over the limit'));
  assert.equal(w.from(A, mark).length, 0);
  assert.equal((await w.row(w.a)).myEpoch, bytesToHex(epoch), 'the epoch does not change while the row lives');
  assert.equal(await w.a.c.linkState(B), 'relink');
});

// ── takes: capped, whole, reported ─────────────────────────────────────────────────────────────────────────────────────────

test('E17 TAKES are capped per day: one restore too many waits, the epoch in use keeps working, and a day later the waiting phone is taken with the proof it already sent', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump(); // the first take of the day
  let b = w.b;
  for (let i = 2; i <= TAKES_PER_DAY; i++) {
    b = await w.restore(B);
    await w.send(b, `b restore ${i}`);
    await w.pump();
  }
  assert.equal((await w.row(w.a)).takesAt!.length, TAKES_PER_DAY);
  assert.equal(w.a.restored, TAKES_PER_DAY - 1);
  const inUse = (await w.row(w.a)).recvEpoch;
  const late = await w.restore(B);
  await w.send(late, 'one too many');
  await w.pump();
  assert.equal((await w.row(w.a)).recvEpoch, inUse, 'nothing is taken past the cap');
  assert.equal(w.a.restored, TAKES_PER_DAY - 1);
  assert.ok(!w.texts(w.a).includes('one too many'));
  w.t.now += 86_400_000;
  w.t.mono += 86_400_000;
  await w.pump(); // its marker goes again a day later, with the proof it was given: nothing was taken meanwhile, so it still holds
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(late)).myEpoch);
  assert.equal(w.a.restored, TAKES_PER_DAY);
  assert.equal(w.texts(w.a).at(-1), 'one too many');
});

test('E18 a take is ONE write: whichever write fails while a marker is taken, the row holds either nothing of the take or all of it, and the same marker handed over again completes it', async () => {
  for (const failAt of [1, 2, 3]) {
    const w = world();
    await w.send(w.a, 'a0');
    const hello = w.from(A)[0];
    await w.give(hello); // b answers: the answer is on the wire
    const answer = w.from(B)[0];
    const whole = async () => {
      const st = await w.a.store.getRow(ROW_OF(B));
      const taken = st?.recvEpoch != null;
      assert.equal(taken, (st?.takes ?? 0) >= 1, `failAt ${failAt}: the epoch and the count move together`);
      assert.equal(taken, st?.era !== undefined, `failAt ${failAt}: the epoch and the order era move together`);
      assert.equal(taken, (st?.takesAt ?? []).length >= 1, `failAt ${failAt}: the epoch and the day's count move together`);
      assert.equal(taken, st?.peerAckSeq === '0', `failAt ${failAt}: the epoch and the ack counter move together`);
      return taken;
    };
    const real = w.a.store.putRow.bind(w.a.store);
    let n = 0;
    w.a.store.putRow = async (...args) => {
      n += 1;
      if (n === failAt) throw new Error('disk');
      return real(...args);
    };
    await w.a.c.receive(B, answer.sealed, w.t.now).catch(() => undefined);
    w.a.store.putRow = real;
    await whole();
    await w.a.c.receive(B, answer.sealed, w.t.now);
    assert.equal(await whole(), true, `failAt ${failAt}: handed over again, it is taken`);
    await w.pump();
    assert.deepEqual(w.texts(w.b), ['a0']);
  }
});

test('E19 the restore REPORT is owed until a subscriber has had it: a start with no subscriber keeps it, the next start gives it once', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const quiet = w.reopen(w.a, { noRestoreHandler: true }); // stopped and started before the features are wired
  const b2 = await w.restore(B);
  await w.send(b2, 'after');
  await w.pump();
  assert.equal(quiet.restored, 0);
  assert.equal((await w.row(quiet)).recvEpoch, (await w.row(b2)).myEpoch, 'the take itself did not wait');
  assert.notEqual((await w.row(quiet)).restoredOwed, undefined, 'the report is still owed');
  const wired = w.reopen(quiet);
  await w.pump();
  assert.equal(wired.restored, 1);
  assert.equal((await w.row(wired)).restoredOwed, undefined);
  await w.pump();
  assert.equal(wired.restored, 1, 'given once');
});

test('E20 a marker of the epoch in use that asks for proof, handed back again and again, makes my marker go at most twice a day', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const a2 = await w.restore(A);
  const helloSeen = w.wire.length;
  await w.pump((cell) => cell.from === A && cell.n >= helloSeen); // b answers my hello; I take it; my proof never reaches b
  const answer = w.from(B, helloSeen - 1).find((c) => c.to === A)!;
  assert.equal(await w.give(answer), 'duplicate', 'the answer again: it comes from the epoch I took and still asks for proof');
  const mark = w.wire.length;
  const rounds = 12;
  for (let i = 0; i < rounds; i++) {
    await w.give(answer);
    await a2.c.tick((w.t.now += 1_000));
  }
  // Each round may owe one ack; my marker may go ANSWERS_PER_EPOCH_PER_DAY times in all (one was spent above).
  assert.ok(w.from(A, mark).length <= rounds + ANSWERS_PER_EPOCH_PER_DAY, `cells sent: ${w.from(A, mark).length}`);
  const after = await w.row(a2);
  assert.ok(after.answered!.filter((x) => x.epoch === after.recvEpoch).length <= ANSWERS_PER_EPOCH_PER_DAY);
});

// ── acked updates leave the row ────────────────────────────────────────────────────────────────────────────────────────────

/** A sealed ack from `from` to its contact, with a cumulative number of the test's choosing. */
async function forgedAck(from: Phone, st: { myEpoch?: string; recvEpoch: string | null }, counter: bigint, cumulative: bigint): Promise<Uint8Array> {
  const hex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));
  const body = new Uint8Array(16 + 17);
  body.set(hex(st.recvEpoch!));
  const v = new DataView(body.buffer);
  v.setBigUint64(16, counter);
  v.setBigUint64(24, cumulative);
  const inner = encodeInner({ type: 'ack', g: 0, seq: BigInt(0), feature: 'carrier', slot: new Uint8Array(SLOT_BYTES).fill(1), body: frameBody(body, 'update') });
  return sealCounted(createSealCounter(from.device), deriveUpdateKey(PAIR, from.me, from.peer, hex(st.myEpoch!)), inner);
}

test('E21 an acked update LEAVES the row and still reads as phone-acked; an ack for a number never sent acknowledges nothing beyond what was sent', async () => {
  const w = world();
  const first = await w.send(w.a, 'a1', { ref: 'r1' });
  await w.pump();
  const second = await w.send(w.a, 'a2', { ref: 'r2' });
  await w.pump();
  const st = await w.row(w.a);
  assert.deepEqual(st.out, [], 'nothing acked stays in the row');
  assert.equal(st.peerHas, '2');
  assert.equal(await w.a.c.hop(B, first.seq), 'phone-acked');
  assert.equal(await w.a.c.hop(B, second.seq), 'phone-acked');
  assert.deepEqual(w.a.acked, ['r1', 'r2']);
  // The contact acks far past anything I sent.
  const ack = await forgedAck(w.b, await w.row(w.b), BigInt(1_000), BigInt(500));
  assert.equal(await w.a.c.receive(B, ack, w.t.now), 'ack');
  assert.equal((await w.row(w.a)).peerHas, '2');
  assert.equal(await w.a.c.hop(B, BigInt(3)), 'queued', 'a number not sent yet is not acked');
  const third = await w.send(w.a, 'a3');
  assert.notEqual(await w.a.c.hop(B, third.seq), 'phone-acked');
});

// ── the slot hook can never stop a cell ────────────────────────────────────────────────────────────────────────────────────

for (const [name, hook] of [
  ['throws', async () => { throw new Error('hook'); }],
  ['returns the wrong length', async () => new Uint8Array(SLOT_BYTES - 1)],
] as [string, NonNullable<CarrierDeps['slotFor']>][]) {
  test(`H1 a slot hook that always ${name}: every cell still leaves and arrives, a Block included, and each failure is counted`, async () => {
    const w = world();
    const a = w.makePhone(A, B, null, { slotFor: hook });
    await w.send(a, 'a1');
    const block = await w.send(a, 'a block', { breakKind: true, ref: 'blk' });
    await w.pump();
    await w.send(w.b, 'b1'); // so that a owes an ack, which asks the hook too
    await w.pump();
    assert.deepEqual(w.texts(w.b), ['a1', 'a block']);
    assert.equal(await a.c.hop(B, block.seq), 'phone-acked');
    assert.deepEqual(a.acked, ['blk']);
    assert.ok(a.slotAsks.includes('update') && a.slotAsks.includes('ack'));
    assert.equal(a.c.slotFaults(), a.slotAsks.length, 'every failed call is counted');
    assert.equal(w.b.c.slotFaults(), 0);
  });
}

test('H2 the slot hook is asked once per new update and once per ack, never for a marker; a resend repeats the stored slot; the ack is handed the newest used update\'s slot start', async () => {
  const w = world();
  let n = 0;
  const answers: (Uint8Array | null)[] = [];
  const asked: { keySet: string; keyId: string }[] = [];
  const b = w.makePhone(B, A, null, {
    slotFor: async (ctx) => {
      asked.push({ keySet: ctx.keySet, keyId: ctx.keyId });
      if (ctx.kind === 'ack') answers.push(ctx.answers);
      return new Uint8Array(SLOT_BYTES).fill(++n);
    },
  });
  const a = w.makePhone(A, B, null, { slotFor: async () => new Uint8Array(SLOT_BYTES).fill(0xa1) });
  await w.send(a, 'a1'); // hello first: a marker, the hook is not asked for it
  assert.deepEqual(a.slotAsks, [], 'the update waits: its slot is asked for when it first leaves');
  await w.pump();
  assert.deepEqual(w.texts(b), ['a1']);
  assert.ok(b.slotAsks.every((k) => k === 'ack') && b.slotAsks.length >= 1, 'b sent an answer marker and acks: only the acks asked the hook');
  assert.deepEqual([...answers[0]!], [...new Uint8Array(32).fill(0xa1)], 'the ack the take owed is built at the next tick: it is handed the first 32 bytes of the update that came with the marker');
  // The update waited behind the hello and left with the marker: the hook was asked once for it, then.
  assert.deepEqual(a.slotAsks.filter((k) => k === 'update'), ['update']);
  assert.ok(asked.length >= 1 && asked.every((c) => c.keySet === 'current' && c.keyId === pairKeyId(PAIR)), 'the hook is told the key set and the key');
});

test('E22 an update that reaches the contact BEFORE my marker (it cannot open it yet) is sent again as soon as my marker is acked, and arrives once', async () => {
  const w = world();
  await w.send(w.a, 'early');
  await w.give(w.from(A)[0]); // my hello; b answers
  const mark = w.wire.length;
  await w.give(w.from(B)[0]); // its answer: I take its epoch; my marker with the proof and my update go out
  const upload = w.from(A, mark);
  assert.ok(upload.length >= 2);
  const results = await w.replay([...upload].reverse()); // the relay hands the upload over backwards: the update before the marker
  assert.ok(results.includes('refused') && results.includes('marker'), results.join(','));
  assert.deepEqual(w.texts(w.b), [], 'not opened: b did not hold my epoch when it came');
  // Skip what was already handed over, then let everything else flow.
  await w.pump((cell) => upload.includes(cell) || cell === w.from(A)[0] || cell === w.from(B)[0]);
  assert.deepEqual(w.texts(w.b), ['early']);
});

// ── a contact's app that does not follow the rules (it holds the pair key, so it can seal any marker) ──────────────────────────

const NO_EPOCH = '00'.repeat(16);
const unhex = (h: string) => Uint8Array.from(h.match(/../g)!.map((x) => parseInt(x, 16)));

/** The numbers of the update cells among these (in order), each opened under its sender's epoch. */
async function updatesOf(w: ReturnType<typeof world>, cells: readonly Cell[]): Promise<bigint[]> {
  const out: bigint[] = [];
  for (const cell of cells) {
    const epoch = (await w.phones.get(cell.from)!.store.getRow(ROW_OF(cell.to)))?.myEpoch;
    const pt = epoch ? await openBlob(deriveUpdateKey(PAIR, cell.from, cell.to, unhex(epoch)), cell.sealed) : null;
    const inner = pt ? decodeInner(pt) : null;
    if (inner && inner.type === 'update') out.push(inner.seq);
  }
  return out;
}

/** Opens a marker cell, as anyone holding the pair key can: its four fields and its position; null if the cell is not a marker. */
async function readMarker(cell: Cell) {
  const pt = await openBlob(deriveRestoreKey(PAIR, cell.from, cell.to), cell.sealed);
  const inner = pt ? decodeInner(pt) : null;
  const p = inner && inner.type === 'restore' ? unframeBody(inner.body) : null;
  if (!inner || !p || p.length !== 64) return null;
  const field = (i: number) => bytesToHex(p.subarray(16 * i, 16 * i + 16));
  return { epoch: field(0), echo: field(1), proof: field(2), challenge: field(3), position: inner.seq };
}

/** A marker with fields of the test's choosing, sealed as `from`'s app would seal one. */
async function forgedMarker(from: Phone, m: { epoch: string; echo: string; proof: string; challenge: string }): Promise<Uint8Array> {
  const inner = encodeInner({
    type: 'restore',
    g: 0,
    seq: BigInt(1),
    feature: 'carrier',
    slot: new Uint8Array(SLOT_BYTES).fill(2),
    body: frameBody(unhex(m.epoch + m.echo + m.proof + m.challenge), 'update'),
  });
  return sealCounted(createSealCounter(from.device), deriveRestoreKey(PAIR, from.me, from.peer), inner);
}

/** Links a and b, then has a answer a hello from a made-up epoch: returns that epoch and a's answer to it. */
async function answeredCandidate(w: ReturnType<typeof world>, epoch: string) {
  await w.send(w.a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  assert.equal(await w.a.c.receive(B, await forgedMarker(w.b, { epoch, echo: NO_EPOCH, proof: NO_EPOCH, challenge: NO_EPOCH }), w.t.now), 'pending');
  const markers = await Promise.all(w.from(A, mark).map(readMarker));
  const answer = markers.find((m) => m !== null && m.echo === epoch);
  assert.ok(answer && answer.challenge !== NO_EPOCH, 'a answers the hello with a challenge');
  return answer;
}

test('E23 a proof is good only for the epoch it was issued to: the same proof under another epoch is a candidate, under its own epoch it is taken', async () => {
  const w = world();
  const z1 = 'c1'.repeat(16);
  const z2 = 'c2'.repeat(16);
  const answer = await answeredCandidate(w, z1);
  const inUse = (await w.row(w.a)).recvEpoch;
  const borrowed = await forgedMarker(w.b, { epoch: z2, echo: answer.epoch, proof: answer.challenge, challenge: NO_EPOCH });
  assert.equal(await w.a.c.receive(B, borrowed, w.t.now), 'pending');
  assert.equal((await w.row(w.a)).recvEpoch, inUse);
  const own = await forgedMarker(w.b, { epoch: z1, echo: answer.epoch, proof: answer.challenge, challenge: NO_EPOCH });
  assert.equal(await w.a.c.receive(B, own, w.t.now), 'marker');
  assert.equal((await w.row(w.a)).recvEpoch, z1);
});

test('E24 a take that leaves me owing a proof sends my marker with that proof, even when no marker of mine was waiting', async () => {
  const w = world();
  const z1 = 'c1'.repeat(16);
  const asked = 'dd'.repeat(16);
  const answer = await answeredCandidate(w, z1);
  assert.ok(!(await w.row(w.a)).out.some((e) => e.marker), 'my own marker was acked long ago');
  const mark = w.wire.length;
  const proving = await forgedMarker(w.b, { epoch: z1, echo: answer.epoch, proof: answer.challenge, challenge: asked });
  assert.equal(await w.a.c.receive(B, proving, w.t.now), 'marker');
  await w.a.c.tick((w.t.now += 1_000));
  const sent = (await Promise.all(w.from(A, mark).map(readMarker))).filter((m) => m !== null);
  assert.ok(sent.some((m) => m.echo === z1 && m.proof === asked), 'my marker, addressed to the epoch I took, returns the challenge it put to me');
});

// ── what a phone may send before it has taken the contact's epoch, and what it learns when it does ─────────────────────────────

test('E25 AFTER MY RESTORE the marker I take tells me the contact\'s break counter before anything waiting is sealed: a waiting update is stamped when it first leaves, with the counter I hold then', async () => {
  const w = world();
  const a = w.makePhone(A, B, null, { g: 3 });
  const b = w.makePhone(B, A, null, { g: 3 });
  await w.send(a, 'a1');
  await w.send(b, 'b1');
  await w.pump();
  const b2 = await w.restore(B, { g: 0, adopt: true }); // its break counter went with its rows; it takes over what the contact tells it
  await w.send(b2, 'after my restore'); // recorded while it waits, read at break counter 0
  await w.send(b2, 'a block', { breakKind: true, ref: 'blk' });
  await w.pump();
  assert.equal(b2.g, 3, 'told by the marker it took');
  assert.deepEqual(w.texts(a).slice(-2), ['after my restore', 'a block']);
  assert.deepEqual(a.got.slice(-2).map((x) => x.g), [3, 3], 'each carries the counter told before it first left, not the one it was recorded at');
  assert.deepEqual(b2.acked, ['blk']);
  assert.equal(a.restored, 1);
});

test('E26 the ack a take owes waits for the next tick: three updates that travel with my marker are each deposited once', async () => {
  const w = world();
  for (const text of ['u1', 'u2', 'u3']) await w.send(w.a, text);
  await w.pump();
  assert.deepEqual(w.texts(w.b), ['u1', 'u2', 'u3']);
  const key = deriveUpdateKey(PAIR, A, B, unhex((await w.row(w.b)).recvEpoch!));
  let updates = 0;
  for (const cell of w.from(A)) {
    const pt = await openBlob(key, cell.sealed);
    if (pt && decodeInner(pt)?.type === 'update') updates += 1;
  }
  assert.equal(updates, 3, 'each update left once');
});

test('E27 deliveries run one at a time, in number order, even when a handler is slow and the next update arrives meanwhile', async () => {
  const w = world();
  await w.send(w.a, 'first');
  await w.pump();
  const log: string[] = [];
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  w.b.c.onDeliver('know', async (m: CarrierIncoming) => {
    const text = dec(m.body);
    log.push(`start ${text}`);
    if (text === 'slow') await gate;
    log.push(`end ${text}`);
  });
  const mark = w.wire.length;
  await w.send(w.a, 'slow');
  await w.send(w.a, 'next');
  const [c1, c2] = w.from(A, mark);
  const r1 = w.give(c1);
  assert.equal(await w.give(c2), 'delivered'); // returns once its row is stored; it is handed over after the slow one
  await until(() => log.length >= 1);
  for (let i = 0; i < 50; i++) await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(log, ['start slow'], 'the next one does not start while the slow one runs');
  release();
  await r1;
  assert.deepEqual(log, ['start slow', 'end slow', 'start next', 'end next']);
});

test('E28 A WAITING SET: the contact\'s hello proves it (once) and is not answered; once the set is current this phone says hello on its next tick and the first contact completes both ways', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  const held: { current: { key: Uint8Array; passId: string } | null; others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> } = {
    current: null,
    others: [{ key: K2, state: 'waiting', passId: 'p2' }],
  };
  const giver = w.makePhone(A, B, null, { keys: async () => ({ current: { key: K2, passId: 'p2' }, others: [] }) });
  const joiner = w.makePhone(B, A, null, { keys: async () => held });
  await w.send(giver, 'from the giver');
  await w.pump();
  assert.deepEqual(joiner.proved, ['p2'], 'the hello shows the contact holds the set\'s key');
  assert.equal(w.from(B).length, 0, 'a waiting set sends nothing, not even an answer');
  assert.deepEqual(w.texts(joiner), []);
  // The pass exchange promotes the set on that proof and tells the carrier.
  held.current = { key: K2, passId: 'p2' };
  held.others = [];
  await joiner.c.keysChanged(A);
  await w.pump();
  assert.deepEqual(w.texts(joiner), ['from the giver'], 'no day-long wait for the giver\'s hello to go again');
  await w.send(joiner, 'from the joiner');
  await w.pump();
  assert.deepEqual(w.texts(giver), ['from the joiner']);
  assert.deepEqual([joiner.proved, giver.proved], [['p2'], ['p2']], 'each side reports the set once');
});

test('E29 A LEAVING SET answers a hello and takes the epoch behind it: a contact that holds only the key I am leaving still reaches me, and is acked there', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  const a = w.makePhone(A, B, null, { keys: async () => ({ current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving', passId: 'p1' }] }) });
  await w.send(w.b, 'on the key you are leaving', { ref: 'old' }); // b holds that key only
  await w.pump();
  assert.deepEqual(w.texts(a), ['on the key you are leaving']);
  assert.deepEqual(w.b.acked, ['old']);
  assert.equal(a.restored, 0, 'a first take on that set is nobody\'s restore');
  assert.ok(!a.hooks.includes('slot:update') && !a.hooks.includes('g'), 'nothing of a set that is not current is handed up');
});

test('E30 a relay\'s hold time is kept only when it is a finite time: anything else in a deposit reply leaves the entry without one', async () => {
  for (const bad of [NaN, Infinity, -Infinity, -1, 0, 'soon', null, {}]) {
    const w = world();
    const a = w.makePhone(A, B, null, { reply: () => ({ holdUntil: bad }) });
    await w.send(a, 'linked');
    await w.pump();
    await w.send(a, 'tracked');
    const entry = (await w.row(a)).out.find((e) => !e.marker)!;
    assert.ok(entry && !('holdUntil' in entry), `not kept: ${String(bad)}`);
  }
  const w = world();
  const until = w.t.now + 90_000_000;
  const a = w.makePhone(A, B, null, { reply: () => ({ holdUntil: until }) });
  await w.send(a, 'linked');
  await w.pump();
  await w.send(a, 'tracked');
  assert.equal((await w.row(a)).out.find((e) => !e.marker)!.holdUntil, until, 'a finite one is kept');
});

test('E31 a phone that was restored says hello to a contact on its next tick without being asked to: once', async () => {
  const w = world();
  await w.send(w.a, 'a1');
  await w.pump();
  const mark = w.wire.length;
  const b2 = w.makePhone(B, A, w.t.now); // keys kept, rows gone; nobody calls announce
  assert.equal(await b2.c.repair([A], w.t.now), 'none'); // what the wiring does at unlock: every contact is looked at once
  await b2.c.tick(w.t.now);
  await b2.c.tick(w.t.now + 1_000);
  assert.equal(w.from(B, mark).length, 1, 'one hello');
  await w.pump();
  assert.equal(w.a.restored, 1);
  assert.equal(await b2.c.linkState(A), 'ok');
});

test('E32 a clock moved back never makes a relay\'s hold longer: the hold moves back with the deposit it was counted from', async () => {
  const w = world();
  const WEEK = 7 * 86_400_000;
  const a = w.makePhone(A, B, null, { reply: () => ({ holdUntil: w.t.now + WEEK }) });
  await w.send(a, 'linked');
  await w.pump();
  await w.send(a, 'held by the relay for a week'); // the mailbox stores it; the contact's phone never fetches it
  const mark = w.wire.length;
  w.t.now -= 10 * 86_400_000; // the wall clock goes back ten days
  w.t.mono += 1_000;
  await a.c.tick(w.t.now);
  assert.equal(w.from(A, mark).length, 0);
  w.t.now += WEEK - 1;
  w.t.mono += WEEK - 1;
  await a.c.tick(w.t.now);
  assert.equal(w.from(A, mark).length, 0, 'not before the week is up');
  w.t.now += 1;
  w.t.mono += 1;
  await a.c.tick(w.t.now);
  assert.equal(w.from(A, mark).length, 1, 'a week after the jump, not seventeen days');
});

// ── a used update is kept until its feature has had it ──────────────────────────────────────────────────────────────────────

const knowInto = (p: Phone) => async (m: CarrierIncoming) => {
  p.got.push({ era: m.era, seq: m.seq, text: dec(m.body), g: m.g });
};

test('E33 an update that arrives BEFORE its feature registered a handler waits in the row: its sender sees it phone-acked, and it is handed over once, when the handler is there', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const b = w.reopen(w.b, { noKnowHandler: true }); // started again; the feature is not wired yet
  await w.send(w.a, 'early', { ref: 'e' });
  await w.pump();
  assert.deepEqual(w.a.acked, ['e'], 'acked: the phone holds it');
  assert.deepEqual(w.texts(b), ['linked']);
  assert.equal((await w.row(b)).inbox?.length, 1, 'kept in the row');
  b.c.onDeliver('know', knowInto(b));
  await w.pump();
  assert.deepEqual(w.texts(b), ['linked', 'early']);
  assert.equal((await w.row(b)).inbox, undefined, 'it leaves the row after its handler returned');
  await w.pump();
  assert.deepEqual(w.texts(b), ['linked', 'early'], 'once');
});

test('E34 a STOP between the write that uses an update and its handler loses nothing: the next start hands the kept update over', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  w.b.c.onDeliver('know', () => new Promise<void>(() => undefined)); // the app stops inside the handler: it never returns
  const mark = w.wire.length;
  await w.send(w.a, 'kept', { ref: 'k' });
  void w.give(w.from(A, mark)[0]);
  await until(async () => ((await w.row(w.b)).inbox?.length ?? 0) === 1);
  const again = w.reopen(w.b); // a new start over the stored rows, the feature wired
  await w.pump();
  assert.deepEqual(w.texts(again), ['linked', 'kept']);
  assert.deepEqual(w.a.acked, ['k']);
  assert.equal((await w.row(again)).inbox, undefined);
});

test('E35 a handler that THROWS loses nothing: the update stays, is handed over again a minute later, and nothing behind it overtakes it', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  let failing = true;
  const seen: string[] = [];
  w.b.c.onDeliver('know', async (m: CarrierIncoming) => {
    const text = dec(m.body);
    if (failing && text === 'first') throw new Error('feature');
    seen.push(text);
  });
  await w.send(w.a, 'first', { ref: 'f' });
  await w.send(w.a, 'second');
  await w.pump();
  assert.deepEqual(seen, [], 'the second waits behind the first');
  assert.deepEqual(w.a.acked, ['f'], 'acked all the same: the phone holds it');
  assert.equal(w.b.c.deliveryFaults().thrown, 1, 'counted, and not tried again at once');
  failing = false;
  await w.pump();
  assert.deepEqual(seen, [], 'not sooner than a minute after the throw');
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(seen, ['first', 'second']);
  assert.equal((await w.row(w.b)).inbox, undefined);
});

test('E36 an app that DECLARES its tags drops a used update with a tag it does not know, counted, and goes on; without the list it waits and holds back only its own tag', async () => {
  const declared = world();
  await declared.send(declared.a, 'linked');
  await declared.pump();
  const b = declared.reopen(declared.b, { features: ['know'] });
  await declared.a.c.send({ peer: B, kind: 'update', feature: 'newer', body: enc('from a newer app'), ref: 'n' });
  await declared.send(declared.a, 'after');
  await declared.pump();
  assert.deepEqual(declared.texts(b), ['linked', 'after']);
  assert.equal(b.c.deliveryFaults().unknownTag, 1);
  assert.deepEqual(declared.a.acked, ['n']);
  const open = world();
  await open.send(open.a, 'linked');
  await open.pump();
  await open.a.c.send({ peer: B, kind: 'update', feature: 'newer', body: enc('newer 1') });
  await open.send(open.a, 'after');
  await open.a.c.send({ peer: B, kind: 'update', feature: 'newer', body: enc('newer 2') });
  await open.pump();
  assert.deepEqual(open.texts(open.b), ['linked', 'after'], 'another tag goes on past the one that waits');
  assert.deepEqual((await open.row(open.b)).inbox?.map((e) => e.feature), ['newer', 'newer'], 'both wait for their handler, in order');
  assert.equal(open.b.c.deliveryFaults().unknownTag, 0);
  const late: string[] = [];
  open.b.c.onDeliver('newer', async (m: CarrierIncoming) => {
    late.push(dec(m.body));
  });
  await open.pump();
  assert.deepEqual(late, ['newer 1', 'newer 2']);
  assert.equal((await open.row(open.b)).inbox, undefined);
});

test('E37 a row keeps at most MAX_INBOX_PER_ROW used updates: the next one in order is HELD, not used and not acked, and is used as soon as the handler makes room, without waiting for its sender', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const b = w.reopen(w.b, { noKnowHandler: true });
  for (let i = 0; i < MAX_INBOX_PER_ROW; i++) await w.send(w.a, `kept ${i}`);
  await w.pump();
  assert.equal((await w.row(b)).inbox?.length, MAX_INBOX_PER_ROW);
  const mark = w.wire.length;
  const { seq } = await w.send(w.a, 'one too many', { breakKind: true, ref: 'late' });
  assert.equal(await w.give(w.from(A, mark)[0]), 'held');
  await w.pump();
  assert.equal((await w.row(b)).inbox?.length, MAX_INBOX_PER_ROW, 'not kept in the inbox');
  assert.deepEqual((await w.row(b)).held.map((h) => h.seq), [seq.toString()], 'held');
  assert.notEqual(await w.a.c.hop(B, seq), 'phone-acked', 'not acked');
  assert.deepEqual(w.a.acked, []);
  b.c.onDeliver('know', knowInto(b));
  await w.pump(); // no clock moves: nothing could be sent again
  assert.equal(w.texts(b).length, 2 + MAX_INBOX_PER_ROW, 'every kept update and the held one, with no wait');
  assert.equal(w.texts(b).at(-1), 'one too many');
  assert.deepEqual(w.a.acked, ['late']);
});

// ── a pending update moves to a new key set in one write ────────────────────────────────────────────────────────────────────

test('E38 a pending Block moves to a new key set\'s row in ONE write: a write that fails on the way leaves it in the old row, never in neither; the next tick moves it', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  const held: { current: { key: Uint8Array; passId: string }; others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> } = {
    current: { key: PAIR, passId: 'p1' },
    others: [],
  };
  const a = w.makePhone(A, B, null, { keys: async () => held });
  await w.send(a, 'linked');
  await w.pump();
  await w.send(a, 'a block', { breakKind: true, ref: 'blk' }); // deposited; the contact's phone has not fetched it
  const oldId = ROW_OF(B);
  const newId = carrierRowId(B, pairKeyId(K2));
  const pending = async (id: string) => ((await a.store.getRow(id))?.out ?? []).filter((e) => !e.marker).length;
  assert.deepEqual([await pending(oldId), await pending(newId)], [1, 0]);
  // The first write that would put the Block into the new row fails (the disk, or a stop).
  const realRow = a.store.putRow.bind(a.store);
  const realRows = a.store.putRows!.bind(a.store);
  let failed = 0;
  a.store.putRow = async (...args) => {
    if (args[0] === newId && args[1].out.some((e) => !e.marker) && failed++ === 0) throw new Error('disk');
    return realRow(...args);
  };
  a.store.putRows = async (...args) => {
    if (args[0].some((r) => r.row === newId && r.state.out.some((e) => !e.marker)) && failed++ === 0) throw new Error('disk');
    return realRows(...args);
  };
  held.current = { key: K2, passId: 'p2' };
  held.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  await a.c.keysChanged(B).catch(() => undefined);
  await a.c.tick((w.t.now += 1_000)).catch(() => undefined);
  assert.equal(failed, 1, 'the move was tried and its write failed');
  assert.deepEqual([await pending(oldId), await pending(newId)], [1, 0], 'still in the old row: in exactly one');
  a.store.putRow = realRow;
  a.store.putRows = realRows;
  await a.c.tick((w.t.now += 1_000));
  assert.deepEqual([await pending(oldId), await pending(newId)], [0, 1], 'moved, whole');
});

// ── a hook that never returns ───────────────────────────────────────────────────────────────────────────────────────────────

test('E39 a hook that NEVER RETURNS stops nothing: a slot hook gets a bounded wait and then the filler goes, counted; a hand-up hook that never returns keeps its update in the row, undelivered, until a start whose hooks finish', { timeout: 30_000 }, async () => {
  const sending = world();
  const a = sending.makePhone(A, B, null, { hookWaitMs: 25, slotFor: () => new Promise<Uint8Array>(() => undefined) });
  await sending.send(a, 'a block', { breakKind: true, ref: 'blk' });
  await sending.pump();
  assert.deepEqual(sending.texts(sending.b), ['a block']);
  assert.deepEqual(a.acked, ['blk']);
  assert.ok(a.c.slotFaults() >= 1, 'counted');
  // The receiving side: an update stays in the row until BOTH hooks have finished and its handler has returned.
  const receiving = world();
  const b = receiving.makePhone(B, A, null, { hookWaitMs: 25, onSlot: (ctx) => (ctx.kind === 'update' ? new Promise<void>(() => undefined) : Promise.resolve()) });
  await receiving.send(receiving.a, 'kept until its hooks have finished', { ref: 'd' });
  await receiving.pump();
  assert.deepEqual(receiving.texts(b), [], 'not handed to its feature before the slot hook finished');
  assert.deepEqual(receiving.a.acked, ['d'], 'acked all the same: the phone holds it');
  assert.equal((await receiving.row(b)).inbox?.length, 1);
  assert.ok(b.c.deliveryFaults().hooks >= 1, 'counted');
  const fixed = receiving.reopen(b); // started again with hooks that finish
  await receiving.pump();
  assert.deepEqual(receiving.texts(fixed), ['kept until its hooks have finished']);
  assert.equal((await receiving.row(fixed)).inbox, undefined);
});

// ── a relink flag another set raised ends when an epoch is taken on the current set ─────────────────────────────────────────

/**
 * A pass exchange has happened: the new set is current on both phones, the old one leaving, updates flow both ways. The relay holds a proof
 * (`kept`) from a phone of the contact restored from a backup with the old key only. `made` says when that phone was answered: while the old
 * set was already being left, or before that, while it was still current. The contact's own phone goes on as `b2`.
 */
async function healthyPairWithAKeptProof(made: 'while leaving' | 'before' = 'while leaving') {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  type Held = { current: { key: Uint8Array; passId: string }; others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> };
  const ka: Held = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const kb: Held = { current: { key: PAIR, passId: 'p1' }, others: [] };
  const a = w.makePhone(A, B, null, { keys: async () => ka });
  let b2 = w.makePhone(B, A, null, { keys: async () => kb });
  await w.send(a, 'a0');
  await w.pump();
  let kept: Cell[] = [];
  const keepAProof = async () => {
    const mark = w.wire.length;
    await w.restore(B); // the old key only
    const hello = w.from(B, mark)[0];
    kept = await w.pump((cell) => cell.from === B && cell.n > hello.n);
    assert.ok(kept.length >= 1, 'the relay holds the proof');
    b2 = w.reopen(b2, { keys: async () => kb });
  };
  if (made === 'before') await keepAProof();
  for (const k of [ka, kb]) {
    k.current = { key: K2, passId: 'p2' };
    k.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  }
  await a.c.keysChanged(B);
  await b2.c.keysChanged(A);
  await w.send(a, 'on the new set');
  await w.send(b2, 'back on the new set');
  await w.pump();
  if (made === 'while leaving') await keepAProof();
  assert.deepEqual([w.texts(b2).at(-1), w.texts(a).at(-1)], ['on the new set', 'back on the new set']);
  assert.equal(await a.c.linkState(B), 'ok');
  return { w, a, b2, kept, ka, kb, K2 };
}

test('E90 a proof kept from while the old set was still CURRENT is worthless once that set is being left: handed over late it takes nothing and raises no flag', async () => {
  const { w, a, b2, kept } = await healthyPairWithAKeptProof('before');
  const before = (await w.row(a)).takes;
  for (let i = 0; i < 3; i++) {
    await w.replay(kept);
    await w.pump();
  }
  assert.equal((await w.row(a)).takes, before, 'nothing was taken on the leaving set');
  assert.deepEqual([a.relinks, await a.c.linkState(B), await a.store.getRelink(B)], [0, 'ok', null]);
  await w.send(b2, 'still linked');
  await w.pump();
  assert.equal(w.texts(a).at(-1), 'still linked');
});

test('E91 a contact that REALLY restored the old key, its proof on the way when the set starts to be left: it is asked once more, and the flag is raised', async () => {
  const w = world();
  const ka = { current: { key: PAIR, passId: 'p1' }, others: [] as Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> };
  const a = w.makePhone(A, B, null, { keys: async () => ka });
  await w.send(a, 'a0');
  await w.pump();
  const mark = w.wire.length;
  await w.restore(B); // holds the old key only, now and later
  const hello = w.from(B, mark)[0];
  const late = await w.pump((cell) => cell.from === B && cell.n > hello.n);
  assert.ok(late.length >= 1, 'its proof is on the way');
  ka.current = { key: new Uint8Array(32).fill(9), passId: 'p2' };
  ka.others = [{ key: PAIR, state: 'leaving', passId: 'p1' }];
  await a.c.keysChanged(B);
  const [first] = await w.replay(late);
  assert.equal(first, 'pending', 'the late proof takes nothing');
  assert.equal(a.relinks, 0);
  await w.pump(); // the new challenge, and the phone's answer to it
  assert.deepEqual([a.relinks, await a.c.linkState(B), await a.store.getRelink(B)], [1, 'relink', 'p1']);
});

test('E40 one kept proof from the OLD key set flags the pair once; an update or an ack on the current set does not end the flag (a relay could hand either back), the next epoch taken on the current set does', async () => {
  for (const cell of ['update', 'ack'] as const) {
    const { w, a, b2, kept, kb, K2 } = await healthyPairWithAKeptProof();
    // The relay hands the kept proof over: the leaving row takes it and the notice is raised.
    await w.replay(kept);
    await w.pump();
    assert.equal(a.relinks, 1, 'raised once');
    assert.equal(await a.c.linkState(B), 'relink');
    // A cell on the current set, new or not, shows nothing about now: the flag stands.
    if (cell === 'update') await w.send(b2, 'still here');
    else await w.send(a, 'are you there', { ref: 'q' }); // its ack carries a new counter
    await w.pump();
    if (cell === 'update') assert.equal(w.texts(a).at(-1), 'still here');
    else assert.deepEqual(a.acked.slice(-1), ['q']);
    assert.equal(await a.c.linkState(B), 'relink', `an ${cell} on the current set ends nothing`);
    // A take on the current set is a round trip under its key: the contact holds that key now, and the flag ends.
    const era = (await a.store.getRow(carrierRowId(B, pairKeyId(K2))))!.era!;
    const b3 = await w.restore(B, { keys: async () => kb });
    await w.send(b3, 'here again');
    await w.pump();
    const current = (await a.store.getRow(carrierRowId(B, pairKeyId(K2))))!;
    assert.equal(current.era, era + 1, 'an epoch was taken on the current set');
    assert.equal(current.relinkEndOwed, undefined, 'and what that take owed is settled');
    assert.equal(w.texts(a).at(-1), 'here again');
    assert.equal(await a.c.linkState(B), 'ok', `ended by the take (${cell})`);
    assert.equal(a.relinks, 1);
  }
});

test('E43 a tick that runs while the relink subscriber is still working does not report the same pair again', async () => {
  const { w, a, kept } = await healthyPairWithAKeptProof();
  let calls = 0;
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  a.c.onRelinkNeeded(async () => {
    calls += 1;
    await gate;
  });
  const running: Promise<unknown>[] = kept.map((cell) => w.give(cell));
  await until(async () => calls === 1 || (await a.store.getRow(ROW_OF(B)))?.relinkOwed === true);
  running.push(a.c.tick((w.t.now += 1_000)));
  await until(() => calls === 1);
  for (let i = 0; i < 3; i++) running.push(a.c.tick((w.t.now += 1_000)));
  await new Promise((resolve) => setImmediate(resolve));
  release();
  await Promise.all(running);
  await a.c.tick((w.t.now += 1_000));
  await a.c.tick((w.t.now += 1_000));
  assert.equal(calls, 1);
});

// ── replayed old hellos cannot use up what a real restore needs ─────────────────────────────────────────────────────────────

test('E41 hellos of phones that are gone, handed back again and again, cannot use up the day\'s answers: a real restore is still answered and taken the same day', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const dead: Cell[] = [];
  for (let i = 0; i < 17; i++) {
    const mark = w.wire.length;
    await w.restore(B);
    dead.push(w.from(B, mark)[0]);
    await w.pump((cell) => cell.from === B); // none of these restores ever reaches the contact
  }
  const live = await w.restore(B);
  await w.send(live, 'live');
  for (let i = 0; i < 4; i++) await w.replay(shuffled(dead, i)); // whoever holds the old hellos goes first, four times over
  await w.pump(); // the live phone's hello, and everything after it
  assert.equal((await w.row(w.a)).recvEpoch, (await w.row(live)).myEpoch, 'taken the same day');
  assert.equal(w.texts(w.a).at(-1), 'live');
});

// ── one report at a time ────────────────────────────────────────────────────────────────────────────────────────────────────

test('E42 a tick that runs while the restore subscriber is still working does not report the same restore again', async () => {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  let calls = 0;
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  w.a.c.onPeerRestored(async () => {
    calls += 1;
    await gate;
  });
  const mark = w.wire.length;
  const b2 = await w.restore(B);
  await w.give(w.from(B, mark)[0]); // a answers the hello
  await w.give(w.from(A, mark)[0]); // the restored phone takes a's epoch: its proof leaves
  const running: Promise<unknown>[] = [];
  for (const cell of w.from(B, mark).slice(1)) running.push(w.give(cell)); // a takes the restored phone: the report is owed
  await until(async () => (await w.row(w.a)).recvEpoch === (await w.row(b2)).myEpoch);
  running.push(w.a.c.tick((w.t.now += 1_000)));
  await until(() => calls === 1);
  for (let i = 0; i < 3; i++) running.push(w.a.c.tick((w.t.now += 1_000))); // ticks while the subscriber is still working
  await new Promise((resolve) => setImmediate(resolve));
  release();
  await Promise.all(running);
  await w.a.c.tick((w.t.now += 1_000));
  await w.a.c.tick((w.t.now += 1_000));
  assert.equal(calls, 1);
  assert.equal(w.a.restored, 1);
  assert.equal((await w.row(w.a)).restoredOwed, undefined);
});

test('E44 an update held back is handed over after the earlier number, each with its own break counter: a counter the earlier one raised does not keep the later one from its feature', async () => {
  const w = world();
  const a = w.makePhone(A, B, null, { g: 3, adopt: true });
  const b = w.makePhone(B, A, null, { g: 3 });
  await w.send(b, 'linked');
  await w.pump();
  const mark = w.wire.length;
  const hooksAt = a.hooks.length;
  b.g = 5;
  await w.send(b, 'the break'); // number n, at break counter 5
  b.g = 4;
  await w.send(b, 'from before it'); // number n + 1, stamped at 4
  const [first, second] = w.from(B, mark);
  assert.equal(await w.give(second), 'held');
  assert.deepEqual([a.hooks.length, w.texts(a)], [hooksAt, ['linked']], 'a held update hands up and delivers nothing');
  assert.equal(await w.give(first), 'delivered');
  assert.deepEqual(a.hooks.slice(hooksAt), ['g', 'slot:update', 'g', 'slot:update'], 'both are handed up once the earlier number is used');
  await w.pump();
  assert.equal(a.g, 5, 'the earlier number told of the break');
  assert.deepEqual(a.got.slice(-2).map((x) => [x.text, x.g]), [['the break', 5], ['from before it', 4]], 'in number order, each with the counter it was sealed at');
  assert.equal(a.got[2].seq, a.got[1].seq + BigInt(1));
});

test('E45 between a take on the leaving set and the write of the flag, the pair already reads as needing a new link (owed in the row is enough)', async () => {
  const { w, a, kept } = await healthyPairWithAKeptProof();
  const real = a.store.setRelink.bind(a.store);
  a.store.setRelink = async () => {
    throw new Error('disk');
  };
  for (const cell of kept) await w.give(cell).catch(() => undefined);
  await a.c.tick((w.t.now += 1_000)).catch(() => undefined);
  assert.equal(await a.c.linkState(B), 'relink');
  a.store.setRelink = real;
  await w.pump();
  assert.equal(a.relinks, 1);
  assert.equal(await a.c.linkState(B), 'relink');
});

test('E46 sendEach skips ONE contact that cannot be sent to and reports why, and the rest of the batch goes; sendBatch still fails as a whole and records nothing', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const NO_KEY = 'c3'.repeat(32);
  const NEW = 'd4'.repeat(32);
  const K3 = new Uint8Array(32).fill(3);
  const a = w.reopen(w.a, {
    keys: async (peer) => ({ current: peer === B ? { key: PAIR, passId: 'p1' } : peer === NEW ? { key: K3, passId: 'p3' } : null, others: [] }),
  });
  const toB = { peer: B, kind: 'update' as const, feature: 'know', body: enc('to b'), ref: 'r' };
  const toNobody = { peer: NO_KEY, kind: 'update' as const, feature: 'know', body: enc('no key') };
  const badTag = { peer: NEW, kind: 'update' as const, feature: 'x'.repeat(40), body: enc('a tag that cannot be encoded') };
  const mark = w.wire.length;
  const before = (await w.row(a)).nextSeq;
  await assert.rejects(a.c.sendBatch([toB, toNobody]));
  assert.deepEqual([w.from(A, mark).length, (await w.row(a)).nextSeq], [0, before], 'all or nothing');
  const answers = await a.c.sendEach([toB, toNobody, badTag]);
  assert.deepEqual(answers.map((x) => ('skipped' in x ? x.skipped : 'sent')), ['sent', 'no-key', 'failed']);
  assert.equal(w.wire.filter((cell) => cell.to === NEW).length, 0, 'nothing leaves for a contact whose row this call did not record');
  await w.pump((cell) => cell.to === NEW); // (the carrier now knows that contact and says hello to it on its next tick; nobody holds that phone here)
  assert.equal(w.texts(w.b).at(-1), 'to b');
  assert.deepEqual(a.acked, ['r']);
  // a key at its seal limit: skipped as needing a new pass exchange, and the pair is flagged
  const st = await w.row(a);
  await a.device.set(sealKeyId(deriveUpdateKey(PAIR, A, B, unhex(st.myEpoch!))), MAX_SEALS_PER_KEY);
  assert.deepEqual(await a.c.sendEach([toB]), [{ peer: B, skipped: 'relink' }]);
  assert.equal(await a.c.linkState(B), 'relink');
});

test('E47 a slot hook that THROWS stops that hand-over: the update stays, the hooks run again a minute later, then its handler; nothing behind it overtakes it', async () => {
  const w = world();
  let failing = true;
  let slotCalls = 0;
  const b = w.makePhone(B, A, null, {
    onSlot: async (ctx) => {
      if (ctx.kind !== 'update') return;
      slotCalls += 1;
      if (failing) throw new Error('store');
    },
  });
  await w.send(w.a, 'first', { ref: 'f' });
  await w.send(w.a, 'second');
  await w.pump();
  assert.deepEqual(w.texts(b), []);
  assert.deepEqual(w.a.acked, ['f']);
  assert.deepEqual([slotCalls, b.c.deliveryFaults().hooks], [1, 1], 'tried once, counted, not tried again at once');
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(w.texts(b), ['first', 'second']);
  assert.equal(slotCalls, 3, 'the first update\'s hook ran again, then the second\'s');
});

test('E48 an update held back while the row was full is used as soon as there is room: it does not wait for its sender to send it again', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const b = w.reopen(w.b, { noKnowHandler: true });
  for (let i = 0; i < MAX_INBOX_PER_ROW - 1; i++) await w.send(w.a, `kept ${i}`);
  await w.pump();
  const mark = w.wire.length;
  await w.send(w.a, 'the last that fits');
  await w.send(w.a, 'behind the bound');
  const [first, second] = w.from(A, mark);
  assert.equal(await w.give(second), 'held');
  assert.equal(await w.give(first), 'delivered');
  const st = await w.row(b);
  assert.deepEqual([st.inbox?.length, st.held.length], [MAX_INBOX_PER_ROW, 1], 'a held update is not used past the bound');
  b.c.onDeliver('know', knowInto(b));
  await w.pump((cell) => cell.n === first.n || cell.n === second.n); // the relay hands neither over a second time
  assert.deepEqual(w.texts(b).slice(-2), ['the last that fits', 'behind the bound']);
  assert.equal(w.texts(b).length, 2 + MAX_INBOX_PER_ROW);
  assert.equal((await w.row(b)).held.length, 0);
});

test('E49 a phone-ack listener that THROWS is called again: the ref stays owed in the row until every listener has returned for it', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  let failing = true;
  const told: string[] = [];
  w.a.c.onPhoneAcked(async (_peer, ref) => {
    if (failing) throw new Error('store');
    told.push(ref);
  });
  const { seq } = await w.send(w.a, 'tracked', { ref: 'r1' });
  await w.pump();
  assert.equal(await w.a.c.hop(B, seq), 'phone-acked');
  assert.deepEqual(told, []);
  assert.deepEqual((await w.row(w.a)).ackedOwed, ['r1'], 'owed in the row');
  failing = false;
  await w.pump();
  assert.deepEqual(told, [], 'not sooner than a minute after the throw');
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(told, ['r1']);
  assert.equal((await w.row(w.a)).ackedOwed, undefined);
  // a stop before any listener ran: the next start reports it
  const stopped = world();
  await stopped.send(stopped.a, 'linked');
  await stopped.pump();
  stopped.a.c.onPhoneAcked(() => new Promise<void>(() => undefined)); // the app stops inside a listener
  await stopped.send(stopped.a, 'tracked', { ref: 'r2' });
  const cells = stopped.wire.length;
  void stopped.pump();
  await until(async () => ((await stopped.row(stopped.a)).ackedOwed ?? []).includes('r2'));
  await until(() => stopped.a.acked.includes('r2')); // the stopped app's first listener ran; its second never returns
  const before = stopped.a.acked.filter((x) => x === 'r2').length;
  const again = stopped.reopen(stopped.a);
  await again.c.tick((stopped.t.now += 1_000));
  assert.ok(stopped.wire.length >= cells);
  assert.equal(again.acked.filter((x) => x === 'r2').length, before + 1, 'reported by the new start');
  assert.equal((await stopped.row(again)).ackedOwed, undefined);
});

test('E50 a break counter is handed up on the CURRENT key set only: an update on a leaving set is delivered with its counter, and moves nothing', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  const a = w.makePhone(A, B, null, { g: 5, keys: async () => ({ current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving', passId: 'p1' }] }) });
  const b = w.makePhone(B, A, null, { g: 3 }); // holds the old key only, and an older counter
  await w.send(b, 'on the key you are leaving, from before your break', { ref: 'old' });
  await w.pump();
  assert.deepEqual(a.got.map((x) => [x.text, x.g]), [['on the key you are leaving, from before your break', 3]], 'delivered, with the counter it was sealed at');
  assert.deepEqual(b.acked, ['old']);
  assert.equal(a.g, 5);
  assert.ok(!a.hooks.includes('g') && !a.hooks.includes('slot:update'), 'nothing of that set is handed up');
});

test('E51 sendEach tells its caller when the batch is SEALED AND RECORDED, before the upload: the row holds the update and nothing has left yet', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const mark = w.wire.length;
  let told: { answers: number; onTheWire: number; row: ReturnType<typeof w.row> } | null = null;
  const answers = await w.a.c.sendEach([{ peer: B, kind: 'update', feature: 'know', body: enc('a block'), breakKind: true, ref: 'blk' }], (a) => {
    told = { answers: a.length, onTheWire: w.wire.length - mark, row: w.row(w.a) };
    throw new Error('a caller that throws here changes nothing');
  });
  assert.ok(told, 'told once');
  const at = told as { answers: number; onTheWire: number; row: ReturnType<typeof w.row> };
  assert.deepEqual([at.answers, at.onTheWire], [1, 0], 'before the upload');
  assert.ok((await at.row).out.some((e) => e.ref === 'blk'), 'after the row was stored');
  assert.equal(w.wire.length - mark, 1, 'then the one upload');
  assert.ok('seq' in answers[0]);
});

// ── the next round of rules: hooks for every update, roles read at hand-over, rows that end, order per tag, batch ids ─────────

test('E52 an update dropped for a tag this app does not handle still hands up its break counter and its slot, once, before it goes', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const b = w.reopen(w.b, { features: ['know'] });
  const mark = b.hooks.length;
  await w.a.c.send({ peer: B, kind: 'update', feature: 'newer', body: enc('from a newer app') });
  await w.pump();
  assert.deepEqual(b.hooks.slice(mark), ['g', 'slot:update']);
  assert.equal(b.c.deliveryFaults().unknownTag, 1);
  assert.equal((await w.row(b)).inbox, undefined);
});

test('E53 a key set\'s role is read when an update is handed over, not when its row was queued: after the pair links again mid-way, the old set\'s next update gets no hook and its counter moves nothing', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  let linkedAgain = false;
  let release: () => void = () => undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let waitingAtGate = false;
  const a = w.makePhone(A, B, null, { g: 3 });
  const b = w.makePhone(B, A, null, {
    adopt: true,
    noKnowHandler: true,
    keys: async () => (linkedAgain ? { current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving' as const, passId: 'p1' }] } : { current: { key: PAIR, passId: 'p1' }, others: [] }),
  });
  const seen: string[] = [];
  b.c.onDeliver('know', async (m: CarrierIncoming) => {
    if (dec(m.body) === 'first') {
      waitingAtGate = true;
      await gate;
    }
    seen.push(dec(m.body));
  });
  await w.send(a, 'linked');
  await w.pump();
  assert.equal(b.g, 3, 'the counter the contact told');
  const hooksAt = b.hooks.length;
  const mark = w.wire.length;
  await w.send(a, 'first');
  await w.send(a, 'second');
  const [first, second] = w.from(A, mark);
  const firstDone = w.give(first); // its handler waits at the gate: the hand-over is in flight
  await until(() => waitingAtGate);
  await w.give(second); // stored behind it; the one runner is busy
  linkedAgain = true; // a new pass exchange: the key these two came on is now the one this phone is leaving
  b.g = 0; // the bond starts over on the new set
  release();
  await firstDone;
  await until(() => seen.length === 3);
  assert.deepEqual(seen, ['linked', 'first', 'second'], 'still delivered');
  assert.deepEqual(b.hooks.slice(hooksAt), ['g', 'slot:update'], 'only the first, handed up while its set was current');
  assert.equal(b.g, 0, 'the leaving set\'s counter moved nothing');
});

test('E54 a row whose key set ended is not deleted while it holds a used update or an owed ack report: each is handed over first, then the row goes', async () => {
  const K2 = new Uint8Array(32).fill(9);
  // a used update nobody has taken yet (a Block the contact's phone was told this phone holds)
  const w = world();
  let ended = false;
  const b = w.makePhone(B, A, null, {
    noKnowHandler: true,
    keys: async () => (ended ? { current: { key: K2, passId: 'p2' }, others: [] } : { current: { key: PAIR, passId: 'p1' }, others: [] }),
  });
  await w.send(w.a, 'a block', { breakKind: true, ref: 'blk' });
  await w.pump();
  assert.deepEqual(w.a.acked, ['blk'], 'acked: this phone holds it');
  ended = true; // this phone no longer holds that key
  await b.c.keysChanged(A);
  await b.c.tick((w.t.now += 1_000));
  assert.equal((await b.store.getRow(ROW_OF(A)))?.inbox?.length, 1, 'kept: nothing has taken it yet');
  const seen: string[] = [];
  b.c.onDeliver('know', async (m: CarrierIncoming) => {
    seen.push(dec(m.body));
  });
  await b.c.tick((w.t.now += 1_000));
  assert.deepEqual(seen, ['a block']);
  assert.equal(await b.store.getRow(ROW_OF(A)), undefined, 'and then the row goes');
  // an owed phone-ack report
  const v = world();
  let gone = false;
  const a = v.makePhone(A, B, null, { keys: async () => (gone ? { current: { key: K2, passId: 'p2' }, others: [] } : { current: { key: PAIR, passId: 'p1' }, others: [] }) });
  await v.send(a, 'linked');
  await v.pump();
  let failing = true;
  const told: string[] = [];
  a.c.onPhoneAcked(async (_peer, ref) => {
    if (failing) throw new Error('store');
    told.push(ref);
  });
  await v.send(a, 'tracked', { ref: 'r1' });
  await v.pump();
  assert.deepEqual((await v.row(a)).ackedOwed, ['r1']);
  gone = true;
  failing = false;
  await a.c.keysChanged(B);
  v.t.now += 60_000;
  v.t.mono += 60_000;
  await a.c.tick(v.t.now);
  assert.deepEqual(told, ['r1'], 'reported although the set ended');
  assert.equal(await a.store.getRow(ROW_OF(B)), undefined);
  // endSet: the same, at the call
  const x = world();
  let leaving = false;
  const bx = x.makePhone(B, A, null, {
    noKnowHandler: true,
    keys: async () => (leaving ? { current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving' as const, passId: 'p1' }] } : { current: { key: PAIR, passId: 'p1' }, others: [] }),
  });
  await x.send(x.a, 'kept');
  await x.pump();
  leaving = true;
  await bx.c.endSet(A, pairKeyId(PAIR));
  assert.equal((await bx.store.getRow(ROW_OF(A)))?.inbox?.length, 1, 'no handler has taken it: the row stays');
  const got: string[] = [];
  bx.c.onDeliver('know', async (m: CarrierIncoming) => {
    got.push(dec(m.body));
  });
  await bx.c.endSet(A, pairKeyId(PAIR));
  assert.deepEqual(got, ['kept']);
  assert.equal(await bx.store.getRow(ROW_OF(A)), undefined);
  // both at once: the update is taken, the report is not yet: the row stays for the report
  const y = world();
  let over = false;
  const ay = y.makePhone(A, B, null, { keys: async () => (over ? { current: { key: K2, passId: 'p2' }, others: [] } : { current: { key: PAIR, passId: 'p1' }, others: [] }) });
  await y.send(ay, 'linked');
  await y.pump();
  let refusing = true;
  ay.c.onPhoneAcked(async () => {
    if (refusing) throw new Error('store');
  });
  await y.send(ay, 'tracked', { ref: 'r9' });
  await y.pump(); // acked: a report no listener takes
  ay.c.onDeliver('know', async () => {
    throw new Error('feature');
  });
  await y.send(y.b, 'from the contact');
  await y.pump(); // and a used update no handler takes
  const both = await y.row(ay);
  assert.deepEqual([both.inbox?.length, both.ackedOwed], [1, ['r9']]);
  over = true;
  await ay.c.keysChanged(B);
  const taken: string[] = [];
  ay.c.onDeliver('know', async (m: CarrierIncoming) => {
    taken.push(dec(m.body));
  });
  y.t.now += 60_000;
  y.t.mono += 60_000;
  await ay.c.tick(y.t.now);
  assert.deepEqual(taken, ['from the contact']);
  assert.deepEqual((await ay.store.getRow(ROW_OF(B)))?.ackedOwed, ['r9'], 'the update is taken, the report is still owed: the row stays');
  refusing = false;
  y.t.now += 60_000;
  y.t.mono += 60_000;
  await ay.c.tick(y.t.now);
  assert.equal(await ay.store.getRow(ROW_OF(B)), undefined);
});

test('E55 for one update the order is its break counter, then its slot, then its handler; a counter hook that throws stops the other two and the update stays', async () => {
  const w = world();
  const order: string[] = [];
  let failing = false;
  const b = w.makePhone(B, A, null, {
    noKnowHandler: true,
    onPeerG: async () => {
      order.push('g');
      if (failing) throw new Error('store');
    },
    onSlot: async (ctx) => {
      if (ctx.kind === 'update') order.push('slot');
    },
  });
  b.c.onDeliver('know', async (m: CarrierIncoming) => {
    order.push(`handler:${dec(m.body)}`);
  });
  await w.send(w.a, 'linked');
  await w.pump();
  order.length = 0;
  await w.send(w.a, 'one');
  await w.pump();
  assert.deepEqual(order, ['g', 'slot', 'handler:one']);
  failing = true;
  await w.send(w.a, 'two', { ref: 't' });
  await w.pump();
  assert.deepEqual(order.slice(3), ['g'], 'neither the slot hook nor the handler ran');
  assert.deepEqual(w.a.acked, ['t'], 'acked all the same: the phone holds it');
  assert.equal((await w.row(b)).inbox?.length, 1);
  assert.equal(b.c.deliveryFaults().hooks, 1);
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(order.slice(3), ['g', 'g', 'slot', 'handler:two']);
});

test('E56 an ack that meets a row with no room for one more owed report is still taken, up to the number before it: that number stays, goes again at once, and is acked when the reports are through', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  let failing = true;
  const told: string[] = [];
  w.a.c.onPhoneAcked(async (_peer, ref) => {
    if (failing) throw new Error('store'); // nothing is reported yet, so nothing leaves the row
    told.push(ref);
  });
  const st = await w.row(w.a);
  const owed = Array.from({ length: MAX_ACKED_OWED }, (_, i) => `r${i}`);
  await w.a.store.putRow(ROW_OF(B), { ...st, ackedOwed: owed });
  const mark = w.wire.length;
  const plain = await w.send(w.a, 'plain'); // no ref: it owes no report
  const tracked = await w.send(w.a, 'tracked', { ref: 'one more' });
  for (const cell of w.from(A, mark)) assert.equal(await w.give(cell), 'delivered');
  await w.b.c.tick((w.t.now += 1_000)); // its ack of both
  const acks = w.from(B, mark);
  assert.equal(acks.length, 1);
  const at = w.wire.length;
  assert.equal(await w.give(acks[0]), 'ack', 'not refused whole');
  assert.equal(await w.a.c.hop(B, plain.seq), 'phone-acked', 'taken up to the number before the one that does not fit');
  assert.equal(await w.a.c.hop(B, tracked.seq), 'mailbox-acked', 'the one past the bound stays');
  assert.deepEqual((await w.row(w.a)).ackedOwed, owed, 'the bound holds');
  assert.deepEqual(await updatesOf(w, w.from(A, at)), [tracked.seq], 'and it goes again at once');
  // The listener works again: the owed reports go through, the contact acks what it was sent again, and the last report follows.
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.equal(await w.a.c.hop(B, tracked.seq), 'phone-acked');
  assert.deepEqual(told, [...owed, 'one more'], 'every report, once');
  assert.equal((await w.row(w.a)).ackedOwed, undefined);
  assert.deepEqual(w.texts(w.b).slice(-2), ['plain', 'tracked'], 'delivered once each');
});

test('E57 sendEach answers "ended" for a contact that was ended and "unreadable" for one whose row cannot be read, and the others go', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const ENDED = 'c3'.repeat(32);
  const BAD = 'd4'.repeat(32);
  await w.a.c.endPeer(ENDED);
  const badRow = ROW_OF(BAD);
  const getRow = w.a.store.getRow.bind(w.a.store);
  w.a.store.getRow = async (id: string) => {
    if (id === badRow) throw new CarrierRowUnreadableError(id);
    return getRow(id);
  };
  const out = (peer: string) => ({ peer, kind: 'update' as const, feature: 'know', body: enc('a wave') });
  const mark = w.wire.length;
  let told: unknown = null;
  const answers = await w.a.c.sendEach([out(ENDED), out(BAD), out(B)], (x) => {
    told = x;
  });
  assert.deepEqual(answers.map((x) => ('skipped' in x ? x.skipped : 'sent')), ['ended', 'unreadable', 'sent']);
  assert.deepEqual(told, answers);
  assert.deepEqual(w.from(A, mark).map((cell) => cell.to), [B], 'only the good contact\'s cell left');
});

test('E58 every body is delivered with its break counter, whatever this phone\'s own counter says now: lower, equal or higher, a cut or not, any tag', async () => {
  const w = world();
  const a = w.makePhone(A, B, null, { g: 2 });
  const heard: number[] = [];
  const b = w.makePhone(B, A, null, {
    g: 3,
    onPeerG: async (_peer, g) => {
      heard.push(g); // told, and this phone's own counter stays as it is
    },
  });
  const bonds: [string, number, boolean][] = [];
  b.c.onDeliver('bond', async (m: CarrierIncoming) => {
    bonds.push([dec(m.body), m.g, m.cut]);
  });
  const bond = (text: string, extra: { cut?: boolean; breakKind?: boolean; ref?: string } = {}) => a.c.send({ peer: B, kind: 'update', feature: 'bond', body: enc(text), ...extra });
  await w.send(a, 'another feature, sealed below my counter', { ref: 'k' });
  await bond('sealed below my counter', { ref: 'f' });
  await w.pump(); // a cut leaves before what waits beside it, and nothing with a lower number is handed over after it
  await bond('a cut', { cut: true, breakKind: true, ref: 'c' });
  await w.pump();
  a.g = 3;
  await bond('sealed at my counter');
  a.g = 7;
  await bond('sealed above my counter');
  b.g = 9; // this phone's counter moves on: what was sealed before still arrives
  a.g = 0;
  await bond('sealed far below my counter', { ref: 'z' });
  await w.send(a, 'another feature, far below', { ref: 'y' });
  await w.pump();
  assert.deepEqual(bonds, [
    ['sealed below my counter', 2, false],
    ['a cut', 2, true],
    ['sealed at my counter', 3, false],
    ['sealed above my counter', 7, false],
    ['sealed far below my counter', 0, false],
  ]);
  assert.deepEqual(b.got.map((x) => [x.text, x.g]), [['another feature, sealed below my counter', 2], ['another feature, far below', 0]]);
  assert.deepEqual(a.acked, ['k', 'f', 'c', 'z', 'y'], 'all used and acked');
  assert.deepEqual(heard.filter((g) => g !== 2 && g !== 3 && g !== 7 && g !== 0), [], 'the hook is told each counter as it is');
  assert.equal(b.g, 9, 'the carrier moves no counter itself');
  assert.equal((await w.row(b)).inbox, undefined);
});

test('E59 handlers are ordered per tag: a tag whose handler keeps throwing holds back only its own updates, and a Block of another tag behind it is delivered at once; no hook is asked twice for an update that stayed', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  let failing = true;
  const know: string[] = [];
  const blocks: string[] = [];
  w.b.c.onDeliver('know', async (m: CarrierIncoming) => {
    if (failing) throw new Error('feature');
    know.push(dec(m.body));
  });
  w.b.c.onDeliver('block', async (m: CarrierIncoming) => {
    blocks.push(dec(m.body));
  });
  const hooksAt = w.b.hooks.length;
  await w.send(w.a, 'know 1');
  await w.a.c.send({ peer: B, kind: 'update', feature: 'block', body: enc('a block'), cut: true, breakKind: true, ref: 'blk' });
  await w.send(w.a, 'know 2');
  await w.pump();
  assert.deepEqual(blocks, ['a block'], 'not held by the other feature\'s fault');
  assert.deepEqual(know, []);
  assert.equal(w.b.c.deliveryFaults().thrown, 1, 'the second of that tag was not even tried');
  // The Block is a cut: 'know 1', not yet handed over when it came, is dropped (never applied after the cut); 'know 2' came after it.
  assert.deepEqual((await w.row(w.b)).inbox?.map((e) => [e.feature, e.hooked]), [['know', true]]);
  assert.deepEqual(w.b.hooks.slice(hooksAt), ['g', 'slot:update', 'g', 'slot:update', 'g', 'slot:update'], 'every update\'s hooks ran, in number order');
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(know, ['know 2'], 'the update the cut dropped never reaches its feature');
  assert.equal(w.b.hooks.slice(hooksAt).length, 6, 'not asked again for the one that stayed');
  // in ONE visit: two tags kept in a row, the first one's handler throws, the other tag is still delivered by that same tick
  const u = world();
  const bu = u.makePhone(B, A, null, { noKnowHandler: true });
  await u.send(u.a, 'know 1');
  await u.a.c.send({ peer: B, kind: 'update', feature: 'block', body: enc('a block'), cut: true, breakKind: true });
  await u.pump();
  assert.deepEqual((await u.row(bu)).inbox?.map((e) => e.feature), ['block'], 'the cut waits for its handler; the update before it is dropped');
  const taken: string[] = [];
  bu.c.onDeliver('know', async () => {
    throw new Error('feature');
  });
  bu.c.onDeliver('block', async (m: CarrierIncoming) => {
    taken.push(dec(m.body));
  });
  await bu.c.tick((u.t.now += 1_000));
  assert.deepEqual(taken, ['a block'], 'the same visit goes on past the tag that threw');
  // the same across a stop: the mark is in the row
  const v = world();
  await v.send(v.a, 'linked');
  await v.pump();
  v.b.c.onDeliver('know', async () => {
    throw new Error('feature');
  });
  const at = v.b.hooks.length;
  await v.send(v.a, 'stays');
  await v.pump();
  const again = v.reopen(v.b);
  v.t.now += 60_000;
  v.t.mono += 60_000;
  await v.pump();
  assert.deepEqual(v.texts(again).at(-1), 'stays');
  assert.deepEqual(again.hooks.slice(at), ['g', 'slot:update'], 'the new start did not ask the hooks again');
});

test('E60 hooks run strictly in number order whatever the tag: while one update\'s hooks have not finished, no later update is hooked or delivered', async () => {
  const w = world();
  let failing = true;
  const order: string[] = [];
  const b = w.makePhone(B, A, null, {
    noKnowHandler: true,
    onSlot: async (ctx) => {
      if (ctx.kind !== 'update') return;
      order.push('slot');
      if (failing) throw new Error('store');
    },
  });
  for (const tag of ['know', 'block']) {
    b.c.onDeliver(tag, async (m: CarrierIncoming) => {
      order.push(dec(m.body));
    });
  }
  await w.send(w.a, 'know 1');
  await w.a.c.send({ peer: B, kind: 'update', feature: 'block', body: enc('a block'), cut: true, breakKind: true });
  await w.pump();
  assert.deepEqual(order, ['slot'], 'the second waits behind the update whose hooks did not finish');
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  // The Block is a cut: it drops 'know 1' (whose hooks had not finished), so only the cut's own hooks run and only the cut is delivered.
  assert.deepEqual(order, ['slot', 'slot', 'a block']);
});

test('E61 a batch sent with an id is recorded once per contact: the same id again seals nothing and answers "recorded", also after a stop; a contact the first call did not record is recorded by the second', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const C = 'c3'.repeat(32);
  const out = (peer: string, text: string) => ({ peer, kind: 'update' as const, feature: 'know', body: enc(text), breakKind: true });
  assert.equal(await w.a.c.batchRecorded(B, 'wave-1'), false);
  const first = await w.a.c.sendEach([out(B, 'the wave')], undefined, 'wave-1');
  assert.ok('seq' in first[0]);
  assert.equal(await w.a.c.batchRecorded(B, 'wave-1'), true);
  const mark = w.wire.length;
  const next = (await w.row(w.a)).nextSeq;
  // the app stops before its caller has noted the batch as handed over; the new start calls again with what it built again
  const again = w.reopen(w.a);
  let told: unknown = null;
  const second = await again.c.sendEach([out(B, 'the wave, built again'), out(C, 'the wave')], (x) => {
    told = x;
  }, 'wave-1');
  assert.deepEqual(second[0], { peer: B, recorded: true });
  assert.ok('seq' in second[1], 'the contact the first call did not reach is recorded now');
  assert.deepEqual(told, second);
  assert.deepEqual([w.from(A, mark).filter((cell) => cell.to === B).length, (await w.row(again)).nextSeq], [0, next], 'nothing new for the contact already recorded');
  await w.pump((cell) => cell.to === C);
  assert.deepEqual(w.texts(w.b).filter((x) => x.startsWith('the wave')), ['the wave'], 'it arrives once, as first built');
  // another id is another batch; an id names each contact once; an id is a short tag
  assert.ok('seq' in (await again.c.sendEach([out(B, 'the next wave')], undefined, 'wave-2'))[0]);
  await assert.rejects(again.c.sendEach([out(B, 'x'), out(B, 'y')], undefined, 'wave-3'), /bad batch/);
  await assert.rejects(again.c.sendEach([out(B, 'x')], undefined, ''), /bad batch/);
  await assert.rejects(again.c.sendEach([out(B, 'x')], undefined, 'x'.repeat(65)), /bad batch/);
  // a row remembers its newest ids only
  for (let i = 0; i < MAX_BATCHES_PER_ROW; i++) await again.c.sendEach([out(B, `w${i}`)], undefined, `id-${i}`);
  assert.equal(await again.c.batchRecorded(B, 'wave-1'), false);
  assert.equal(await again.c.batchRecorded(B, `id-${MAX_BATCHES_PER_ROW - 1}`), true);
});

test('E62 a batch id follows its update to a new key set: recorded and still waiting under the old key, the same id records nothing after the pair linked again', async () => {
  const w = world();
  const K2 = new Uint8Array(32).fill(9);
  let linkedAgain = false;
  const keys = async () => (linkedAgain ? { current: { key: K2, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving' as const, passId: 'p1' }] } : { current: { key: PAIR, passId: 'p1' }, others: [] });
  const a = w.makePhone(A, B, null, { keys });
  const b = w.makePhone(B, A, null, { keys });
  await w.send(a, 'linked');
  await w.pump();
  const out = { peer: B, kind: 'update' as const, feature: 'know', body: enc('a block'), breakKind: true };
  await a.c.sendEach([out], undefined, 'wave-1');
  await w.pump((cell) => cell.from === A); // it never reaches the contact under the old key
  linkedAgain = true;
  await a.c.keysChanged(B);
  await b.c.keysChanged(A);
  assert.equal(await a.c.batchRecorded(B, 'wave-1'), true, 'the contact\'s other row remembers it before anything has moved');
  await w.pump(); // the new set's first contact; the waiting update moves to it and arrives
  assert.deepEqual(w.texts(b), ['linked', 'a block']);
  await a.c.endSet(B, pairKeyId(PAIR)); // the old row goes
  assert.equal(await a.store.getRow(ROW_OF(B)), undefined);
  assert.deepEqual(await a.c.sendEach([out], undefined, 'wave-1'), [{ peer: B, recorded: true }]);
});

test('E63 a slot hook that never returns costs one bound a call, not one a cell: the rest of the call gets the filler without asking, and the next call asks again', { timeout: 30_000 }, async () => {
  const w = world();
  const a = w.makePhone(A, B, null, { hookWaitMs: 25, slotFor: () => new Promise<Uint8Array>(() => undefined) });
  await w.send(a, 'linked');
  await w.pump();
  const asksAt = a.slotAsks.length;
  const faultsAt = a.c.slotFaults();
  const one = { peer: B, kind: 'update' as const, feature: 'know', body: enc('x') };
  await a.c.sendBatch([one, one, one, one, one]);
  assert.equal(a.slotAsks.length - asksAt, 1, 'asked once in that call');
  assert.equal(a.c.slotFaults() - faultsAt, 5, 'every cell got the filler, counted');
  await a.c.send(one);
  assert.equal(a.slotAsks.length - asksAt, 2, 'a new call asks again');
  await w.pump();
  assert.equal(w.texts(w.b).filter((t) => t === 'x').length, 6, 'no cell was stopped');
});

// ── an ack at the bound of owed reports ─────────────────────────────────────────────────────────────────────────────────────

test('E64 an ack that would pass the bound of owed reports is taken up to the last number whose report still fits: the numbers past it stay, go again at once and are acked later; every report is given once and no update is lost', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  let failing = true;
  const told: string[] = [];
  w.a.c.onPhoneAcked(async (_peer, ref) => {
    if (failing) throw new Error('store'); // nothing is reported yet, so nothing leaves the row
    told.push(ref);
  });
  const owed = Array.from({ length: MAX_ACKED_OWED - 2 }, (_, i) => `r${i}`); // room for two more
  await w.a.store.putRow(ROW_OF(B), { ...(await w.row(w.a)), ackedOwed: owed });
  const mark = w.wire.length;
  const one = await w.send(w.a, 'one', { ref: 'fits 1' });
  const two = await w.send(w.a, 'two', { ref: 'fits 2' });
  const plain = await w.send(w.a, 'plain'); // no ref: it owes no report and needs no room
  const three = await w.send(w.a, 'three', { ref: 'past 1' });
  const four = await w.send(w.a, 'four', { ref: 'past 2' });
  for (const cell of w.from(A, mark)) assert.equal(await w.give(cell), 'delivered');
  await w.b.c.tick((w.t.now += 1_000)); // one ack for all five
  const acks = w.from(B, mark);
  assert.equal(acks.length, 1);
  const at = w.wire.length;
  assert.equal(await w.give(acks[0]), 'ack');
  const st = await w.row(w.a);
  assert.deepEqual(st.ackedOwed, [...owed, 'fits 1', 'fits 2'], 'the two that fit are owed, and no more');
  assert.equal(st.ackedOwed!.length, MAX_ACKED_OWED, 'the bound holds');
  assert.equal(st.peerHas, plain.seq.toString(), 'taken up to the number before the first report that does not fit');
  assert.deepEqual(st.out.filter((e) => !e.marker).map((e) => e.ref), ['past 1', 'past 2'], 'the numbers past it stay in the row');
  const hops = () => Promise.all([one, two, plain, three, four].map((x) => w.a.c.hop(B, x.seq)));
  assert.deepEqual(await hops(), ['phone-acked', 'phone-acked', 'phone-acked', 'mailbox-acked', 'mailbox-acked']);
  assert.deepEqual(await updatesOf(w, w.from(A, at)), [three.seq, four.seq], 'and they go again at once: no tick, no wait');
  // The listener works again: the owed reports go through, the contact acks again what it was sent again, and those reports follow.
  failing = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(await hops(), ['phone-acked', 'phone-acked', 'phone-acked', 'phone-acked', 'phone-acked']);
  assert.deepEqual(told, [...owed, 'fits 1', 'fits 2', 'past 1', 'past 2'], 'every report once, in order');
  const done = await w.row(w.a);
  assert.deepEqual([done.ackedOwed, done.out.filter((e) => !e.marker)], [undefined, []]);
  assert.deepEqual(w.texts(w.b), ['linked', 'one', 'two', 'plain', 'three', 'four'], 'each update reached its feature once');
});

// ── a report stays owed until every listener has returned ───────────────────────────────────────────────────────────────────

/** One owed report, set up to the moment before it is raised: the phone that owes it, and how to listen for it, raise it, read it and start that phone again. */
interface OwedReport {
  w: ReturnType<typeof world>;
  p: Phone;
  listen(handler: (peer: string) => Promise<void>): void;
  raise(): Promise<unknown>;
  /** Raises the same kind of report for the same row once more, after the first one is through. */
  again(): Promise<unknown>;
  owed(): Promise<boolean>;
  /** The same phone started again over its stores (its carrier is new: it remembers nothing of who was told). */
  restart(): void;
}

/** A contact's restore: the report of onPeerRestored. */
async function restoreReport(): Promise<OwedReport> {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const p = w.a;
  const raise = async () => {
    await w.restore(B);
    await w.pump();
  };
  return {
    w,
    p,
    listen: (handler) => p.c.onPeerRestored(handler),
    raise,
    again: raise,
    owed: async () => (await w.row(p)).restoredOwed !== undefined,
    restart: () => void w.reopen(p),
  };
}

/** A restore that lands on the key set this phone is leaving: the report of onRelinkNeeded. */
async function relinkReport(): Promise<OwedReport> {
  const { w, a, kept, ka, kb } = await healthyPairWithAKeptProof();
  return {
    w,
    p: a,
    listen: (handler) => a.c.onRelinkNeeded(handler),
    raise: () => w.replay(kept),
    again: async () => {
      await w.restore(B, { keys: async () => kb }); // taken on the current set: the flag ends
      await w.pump();
      assert.equal(await a.c.linkState(B), 'ok');
      await w.restore(B); // and a restore from a backup that holds the old key only
      await w.pump();
    },
    owed: async () => (await a.store.getRow(ROW_OF(B)))?.relinkOwed === true,
    restart: () => void w.reopen(a, { keys: async () => ka }),
  };
}

/** A row that cannot be read and is reset: the report of onRowReset. */
async function resetReport(): Promise<OwedReport> {
  const w = world();
  await w.send(w.a, 'a0');
  await w.pump();
  const p = w.a;
  const read = p.store.getRow.bind(p.store);
  let unreadable = false;
  p.store.getRow = async (id: string) => {
    if (id === ROW_OF(B) && unreadable) {
      unreadable = false; // once: the row written in its place reads
      throw new CarrierRowUnreadableError(id);
    }
    return read(id);
  };
  const raise = async () => {
    unreadable = true;
    assert.equal(await p.c.repair([B], w.t.now), 'reset');
  };
  return {
    w,
    p,
    listen: (handler) => p.c.onRowReset(handler),
    raise,
    again: raise,
    owed: async () => (await w.row(p)).resetOwed !== undefined,
    restart: () => void w.reopen(p),
  };
}

/** One tick of the phone that owes the report, `ms` later. */
async function visit(r: OwedReport, ms: number): Promise<void> {
  r.w.t.now += ms;
  r.w.t.mono += ms;
  await r.p.c.tick(r.w.t.now);
}

for (const [number, name, setup] of [
  ['E65', 'a contact\'s restore', restoreReport],
  ['E66', 'a restore onto the set I am leaving (a relink)', relinkReport],
  ['E67', 'a row reset', resetReport],
] as [string, string, () => Promise<OwedReport>][]) {
  test(`${number} the report of ${name} stays owed in its row until every listener has RETURNED: one that throws is told again a minute later and those that returned are not; after a stop every listener is told again`, async () => {
    // A listener that throws once, between two that return.
    const once = await setup();
    const calls = { first: 0, thrower: 0, last: 0 };
    let failing = true;
    once.listen(async () => {
      calls.first += 1;
    });
    once.listen(async () => {
      calls.thrower += 1;
      if (failing) throw new Error('store');
    });
    once.listen(async () => {
      calls.last += 1;
    });
    await once.raise();
    assert.deepEqual(calls, { first: 1, thrower: 1, last: 1 }, 'every listener is told, the one behind the throw too');
    assert.equal(await once.owed(), true, 'still owed in the row');
    failing = false;
    await visit(once, 1_000);
    assert.deepEqual(calls, { first: 1, thrower: 1, last: 1 }, 'not sooner than a minute after the throw');
    await visit(once, 60_000);
    assert.deepEqual(calls, { first: 1, thrower: 2, last: 1 }, 'only the one that threw is told again');
    assert.equal(await once.owed(), false, 'every listener has returned: no longer owed');
    await visit(once, 60_000);
    assert.deepEqual(calls, { first: 1, thrower: 2, last: 1 }, 'and then nobody is told again');
    // The next report of that kind for the same row is a new report: every listener is told.
    await once.again();
    assert.deepEqual(calls, { first: 2, thrower: 3, last: 2 });
    assert.equal(await once.owed(), false);
    // A stop while the report is owed.
    const stopped = await setup();
    const before = { returned: 0, threw: 0 };
    stopped.listen(async () => {
      before.returned += 1;
    });
    stopped.listen(async () => {
      before.threw += 1;
      throw new Error('store');
    });
    await stopped.raise();
    assert.deepEqual([before, await stopped.owed()], [{ returned: 1, threw: 1 }, true]);
    stopped.restart();
    const after = { one: 0, two: 0 };
    stopped.listen(async () => {
      after.one += 1;
    });
    stopped.listen(async () => {
      after.two += 1;
    });
    await visit(stopped, 1_000);
    assert.deepEqual(after, { one: 1, two: 1 }, 'the new start tells every listener, and does not wait out the minute of the start before it');
    assert.equal(await stopped.owed(), false);
    await visit(stopped, 60_000);
    assert.deepEqual([before, after], [{ returned: 1, threw: 1 }, { one: 1, two: 1 }], 'once');
  });
}

test('E68 a row reset is reported although the app stops right after it: the report is written with the fresh row, and the next start gives it once', async () => {
  // No listener yet at the reset (a start before the features are wired).
  const early = await resetReport();
  await early.raise();
  assert.equal(await early.owed(), true, 'owed in the row that replaced the reset one');
  early.restart();
  let told = 0;
  early.listen(async () => {
    told += 1;
  });
  await visit(early, 1_000);
  assert.deepEqual([told, await early.owed()], [1, false]);
  await visit(early, 60_000);
  assert.equal(told, 1, 'once');
  // The app stops inside its listener: that call never returns.
  const mid = await resetReport();
  let entered = 0;
  mid.listen(() => {
    entered += 1;
    return new Promise<void>(() => undefined);
  });
  void mid.raise();
  await until(() => entered === 1);
  assert.equal(await mid.owed(), true);
  mid.restart();
  let again = 0;
  mid.listen(async () => {
    again += 1;
  });
  await visit(mid, 1_000);
  assert.deepEqual([again, await mid.owed()], [1, false], 'given by the new start');
  await visit(mid, 60_000);
  assert.deepEqual([again, entered], [1, 1]);
});

// ── sendEach: contacts named to go first ────────────────────────────────────────────────────────────────────────────────────

/** A row as it stands after a first contact (each side holds an epoch of the other), for a contact no phone in the test plays. */
const linkedRow = (): PeerState => ({
  nextSeq: '1',
  myEpoch: 'e1'.repeat(16),
  rowSecret: 'a5'.repeat(16),
  opened: true,
  recvEpoch: 'e2'.repeat(16),
  takes: 1,
  era: 1,
  ackSeq: '0',
  peerAckSeq: '0',
  out: [],
  recvHighest: '0',
  held: [],
  ackOwedAt: null,
  ended: false,
});

/** A phone linked to three contacts nobody plays (their cells only reach the relay), with every upload it starts and a relay the test steers. */
async function senderToThree(opt: PhoneOptions = {}) {
  const w = world();
  const C = 'c3'.repeat(32);
  const D = 'd4'.repeat(32);
  /** Each upload's recipients, in order (a failed upload too). */
  const uploads: string[][] = [];
  /** `reply`: what the mailbox adds to its reply for one cell. `down`: whether the upload to these recipients fails. */
  const relay: { reply: (to: string) => Record<string, unknown>; down: (to: string[]) => boolean } = { reply: () => ({}), down: () => false };
  const a = w.makePhone(A, B, null, {
    ...opt,
    reply: (to) => relay.reply(to),
    upload: (to) => {
      uploads.push(to);
      if (relay.down(to)) throw new Error('relay down');
    },
  });
  for (const peer of [B, C, D]) await a.store.putRow(ROW_OF(peer), linkedRow());
  const out = (peer: string, text = 'a wave') => ({ peer, kind: 'update' as const, feature: 'know', body: enc(text), breakKind: true });
  return { w, a, C, D, uploads, relay, out };
}

type Said = { peer: string; mailboxAck: boolean }[];
/** What onDeposited was told, by contact (each contact is named once). */
function byPeer(said: Said): Record<string, boolean> {
  assert.equal(new Set(said.map((x) => x.peer)).size, said.length, 'one answer a contact');
  return Object.fromEntries(said.map((x) => [x.peer, x.mailboxAck]));
}

test('E69 sendEach with contacts named to go first makes two uploads: their cells alone, then everyone else\'s; the caller is told what the mailbox said for them once, between the two', async () => {
  const { w, a, C, D, uploads, out } = await senderToThree();
  const mark = w.wire.length;
  const told: { said: Said; uploads: number; onTheWire: string[] }[] = [];
  const answers = await a.c.sendEach([out(B), out(C), out(D)], undefined, undefined, {
    peers: [C],
    onDeposited: (said) => {
      told.push({ said, uploads: uploads.length, onTheWire: w.from(A, mark).map((cell) => cell.to) });
    },
  });
  assert.deepEqual(answers.map((x) => 'seq' in x), [true, true, true]);
  assert.deepEqual(uploads, [[C], [B, D]], 'the named contact\'s cell alone, then the rest in one upload');
  assert.deepEqual(told, [{ said: [{ peer: C, mailboxAck: true }], uploads: 1, onTheWire: [C] }], 'told once: after the first upload, before the second has started');
  assert.deepEqual(w.from(A, mark).map((cell) => cell.to), [C, B, D]);
  // Two named: both in the first upload, whatever the order they were named in.
  uploads.length = 0;
  let said: Said = [];
  await a.c.sendEach([out(B), out(C), out(D)], undefined, undefined, {
    peers: [D, B],
    onDeposited: (x) => {
      said = x;
    },
  });
  assert.deepEqual(uploads, [[B, D], [C]]);
  assert.deepEqual(byPeer(said), { [B]: true, [D]: true });
  // Nobody named: the one upload.
  uploads.length = 0;
  await a.c.sendEach([out(B), out(C), out(D)]);
  assert.deepEqual(uploads, [[B, C, D]]);
});

test('E70 what sendEach says of a contact named to go first: true only when the mailbox acked every one of its cells; false when one was refused or held back; a named contact with no cell in that upload is not listed', async () => {
  const { a, C, D, uploads, relay, out } = await senderToThree({ hourlyBudgetBytes: 4_000 });
  /** One call with these contacts named first: what its caller was told (once), by contact. */
  const call = async (outs: CarrierOutgoing[], peers: string[]) => {
    uploads.length = 0;
    const told: Said[] = [];
    await a.c.sendEach(outs, undefined, undefined, {
      peers,
      onDeposited: (said) => {
        told.push(said);
      },
    });
    assert.equal(told.length, 1, 'told once');
    return byPeer(told[0]);
  };
  assert.deepEqual(await call([out(B), out(C), out(D)], [C, D]), { [C]: true, [D]: true }, 'acked');
  relay.reply = (to) => (to === C ? { mailboxAck: false } : {});
  assert.deepEqual(await call([out(B), out(C), out(D)], [C, D]), { [C]: false, [D]: true }, 'a refused cell');
  // Two cells for one contact: the mailbox refuses the second, then (another call) the first.
  for (const refused of [2, 1]) {
    let n = 0;
    relay.reply = (to) => (to === C && ++n === refused ? { mailboxAck: false } : {});
    assert.deepEqual(await call([out(C, 'one'), out(C, 'two'), out(D)], [C, D]), { [C]: false, [D]: true }, `every one of its cells (refused: ${refused})`);
  }
  relay.reply = () => ({});
  // A bulk cell past the hour's headroom is held back: it is in no upload.
  const bulk = (peer: string) => ({ peer, kind: 'bulk' as const, feature: 'know', body: enc('a batch') });
  assert.deepEqual(await call([bulk(C), out(D), out(B)], [C, D]), { [C]: false, [D]: true }, 'a cell held back');
  assert.deepEqual(uploads, [[D], [B]]);
  assert.deepEqual(await call([out(C), bulk(C)], [C]), { [C]: false }, 'one cell acked, one held back');
  assert.deepEqual(uploads, [[C]]);
  // No cell: a contact that was skipped, and one the batch does not name.
  const ENDED = 'f6'.repeat(32);
  await a.c.endPeer(ENDED);
  assert.deepEqual(await call([out(ENDED), out(C), out(B)], [ENDED, C, D]), { [C]: true });
});

test('E71 a first upload that fails does not stop the rest: the contacts named first read as not deposited, everyone else\'s cells still go, then the call rejects, and the failed cells go again by the resend rule; whatever the caller\'s listener throws changes nothing', async () => {
  const { w, a, C, D, uploads, relay, out } = await senderToThree();
  relay.down = (to) => to.includes(C);
  let recorded = 0;
  const told: Said[] = [];
  const mark = w.wire.length;
  await assert.rejects(
    a.c.sendEach(
      [out(B), out(C), out(D)],
      (answers) => {
        recorded = answers.filter((x) => 'seq' in x).length;
      },
      undefined,
      {
        peers: [C],
        onDeposited: (said) => {
          told.push(said);
          throw new Error('caller');
        },
      },
    ),
    /relay down/,
  );
  assert.equal(recorded, 3, 'all three were sealed and recorded before any upload');
  assert.deepEqual(told, [[{ peer: C, mailboxAck: false }]], 'told once: not deposited');
  assert.deepEqual(uploads, [[C], [B, D]], 'the rest was uploaded after the failure');
  assert.deepEqual(w.from(A, mark).map((cell) => cell.to), [B, D]);
  const stored = async (peer: string) => (await a.store.getRow(ROW_OF(peer)))!.out.find((e) => !e.marker)!.mailboxAck;
  assert.deepEqual([await stored(B), await stored(C), await stored(D)], [true, false, true]);
  // The relay is back: the failed cell goes again a minute after it was sealed, like any deposit the mailbox did not ack.
  relay.down = () => false;
  uploads.length = 0;
  await a.c.tick((w.t.now += 1_000));
  assert.deepEqual(uploads, [], 'not before its time');
  await a.c.tick((w.t.now += 60_000));
  assert.deepEqual(uploads, [[C]]);
  assert.equal(await stored(C), true);
  // With a relay that works: a listener that throws, or whose promise rejects, leaves the call as it is without one.
  const throwing = () => {
    throw new Error('caller');
  };
  const rejecting = async () => {
    throw new Error('caller');
  };
  for (const onDeposited of [throwing, rejecting]) {
    uploads.length = 0;
    const answers = await a.c.sendEach([out(B), out(C), out(D)], undefined, undefined, { peers: [C], onDeposited });
    assert.deepEqual(answers.map((x) => 'seq' in x), [true, true, true]);
    assert.deepEqual(uploads, [[C], [B, D]]);
    await new Promise((resolve) => setImmediate(resolve)); // a rejection nobody took would fail the test here
  }
});

// ── four small rules ────────────────────────────────────────────────────────────────────────────────────────────────────────

test('E72 the relay notice\'s clock moves only when a phone acks an UPDATE of mine: an ack that acknowledges my marker and no update leaves the clock where it was', async () => {
  const w = world();
  const { seq } = await w.send(w.a, 'one', { ref: 'r1' });
  await w.give(w.from(A)[0]); // my hello; b answers
  const answered = w.wire.length;
  await w.give(w.from(B)[0]); // its answer: I take its epoch; my marker with the proof and my update leave
  const kept: Cell[] = [];
  for (const cell of w.from(A, answered)) {
    if (await readMarker(cell)) assert.equal(await w.give(cell), 'marker'); // the relay passes my marker on
    else kept.push(cell); // and keeps my update
  }
  assert.equal(kept.length, 1);
  const clock = await w.a.store.getLastPhoneAckAt();
  let mark = w.wire.length;
  await w.b.c.tick((w.t.now += 1_000)); // the ack its take owes: it holds my epoch and none of my updates
  assert.deepEqual(await w.replay(w.from(B, mark)), ['ack']);
  assert.ok(!(await w.row(w.a)).out.some((e) => e.marker), 'my marker is acknowledged');
  assert.notEqual(await w.a.c.hop(B, seq), 'phone-acked');
  assert.equal(await w.a.store.getLastPhoneAckAt(), clock, 'a hello that got through is not a delivery');
  // The update gets through: its ack moves the clock.
  assert.equal(await w.give(kept[0]), 'delivered');
  mark = w.wire.length;
  await w.b.c.tick((w.t.now += 1_000));
  w.t.now += 5_000;
  assert.deepEqual(await w.replay(w.from(B, mark)), ['ack']);
  assert.equal(await w.a.c.hop(B, seq), 'phone-acked');
  assert.equal(await w.a.store.getLastPhoneAckAt(), w.t.now);
});

test('E73 a relay\'s hold time is kept only when it is after the deposit: one at or before now holds nothing, and nothing is sent again because of it', async () => {
  for (const offset of [-3_600_000, -1, 0]) {
    const w = world();
    const a = w.makePhone(A, B, null, { reply: () => ({ holdUntil: w.t.now + offset }) });
    await w.send(a, 'linked');
    await w.pump();
    await w.send(a, 'tracked');
    const entry = (await w.row(a)).out.find((e) => !e.marker)!;
    assert.ok(entry.mailboxAck && !('holdUntil' in entry), `not kept: now ${offset}`);
    const mark = w.wire.length;
    await a.c.tick((w.t.now += 1_000));
    assert.equal(w.from(A, mark).length, 0, `nothing is due because of it: now ${offset}`);
  }
  const w = world();
  const a = w.makePhone(A, B, null, { reply: () => ({ holdUntil: w.t.now + 1 }) });
  await w.send(a, 'linked');
  await w.pump();
  await w.send(a, 'tracked');
  assert.equal((await w.row(a)).out.find((e) => !e.marker)!.holdUntil, w.t.now + 1, 'one millisecond after now is a hold time');
  const mark = w.wire.length;
  await a.c.tick((w.t.now += 1_000));
  assert.equal(w.from(A, mark).length, 1, 'and when it has run out the update goes again');
});

test('E74 a phone-ack listener that NEVER RETURNS gets a bounded wait: the call ends, the ref stays owed, the row goes on working, and the listeners are called again a minute later', { timeout: 30_000 }, async () => {
  const w = world();
  const a = w.makePhone(A, B, null, { hookWaitMs: 25 });
  await w.send(a, 'linked');
  await w.pump();
  let stuck = true;
  let entered = 0;
  const told: string[] = [];
  a.c.onPhoneAcked((_peer, ref) => {
    entered += 1;
    if (stuck) return new Promise<void>(() => undefined);
    told.push(ref);
    return Promise.resolve();
  });
  const first = await w.send(a, 'tracked', { ref: 'r1' });
  await w.pump(); // it returns: the wait for the listener is bounded
  assert.equal(await a.c.hop(B, first.seq), 'phone-acked');
  assert.deepEqual([entered, (await w.row(a)).ackedOwed], [1, ['r1']], 'asked once, still owed');
  // The row is not stuck behind it: updates flow both ways and the next ack is taken.
  await w.send(w.b, 'the other way', { ref: 'back' });
  const next = await w.send(a, 'next', { ref: 'r2' });
  await w.pump();
  assert.equal(w.texts(a).at(-1), 'the other way');
  assert.deepEqual(w.b.acked, ['back']);
  assert.equal(await a.c.hop(B, next.seq), 'phone-acked');
  assert.deepEqual([entered, (await w.row(a)).ackedOwed], [1, ['r1', 'r2']], 'not asked again within the minute');
  stuck = false;
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(told, ['r1', 'r2']);
  assert.equal((await w.row(a)).ackedOwed, undefined);
});

test('E75 when the write that takes a handed-over update out of its row fails, the update stays and is handed over again a minute later: not at once, and not in a loop', async () => {
  const w = world();
  await w.send(w.a, 'linked');
  await w.pump();
  const seen: string[] = [];
  let failing = true;
  let armed = false;
  let failed = 0;
  w.b.c.onDeliver('know', async (m: CarrierIncoming) => {
    seen.push(dec(m.body));
    armed = failing; // the next write of its row without the update is the one that takes it out
  });
  const real = w.b.store.putRow.bind(w.b.store);
  w.b.store.putRow = async (...args) => {
    // That write fails (the disk, or a stop). At most a few times over, so a loop would show and end.
    if (armed && failed < 5 && args[0] === ROW_OF(A) && !args[1].inbox) {
      armed = false;
      failed += 1;
      throw new Error('disk');
    }
    return real(...args);
  };
  await w.send(w.a, 'kept', { ref: 'k' });
  await w.pump();
  assert.deepEqual([seen, failed], [['kept'], 1], 'handed over once; its row could not be written once');
  assert.equal((await w.row(w.b)).inbox?.length, 1, 'it stays in the row');
  assert.deepEqual(w.a.acked, ['k'], 'acked all the same: the phone holds it');
  failing = false;
  await w.pump();
  assert.deepEqual(seen, ['kept'], 'not sooner than a minute after the failed write');
  w.t.now += 60_000;
  w.t.mono += 60_000;
  await w.pump();
  assert.deepEqual(seen, ['kept', 'kept'], 'handed over again (a handler must be safe to run twice)');
  assert.equal((await w.row(w.b)).inbox, undefined);
  assert.equal(w.b.c.deliveryFaults().thrown, 0, 'no handler threw');
});

// ── a second reset while the first one's report is owed ─────────────────────────────────────────────────────────────────────

test('E76 a row reset a second time while the report of its first reset is still owed is reported to every listener, those that returned for the first reset too', async () => {
  const r = await resetReport();
  const calls = { returns: 0, thrower: 0 };
  let failing = true;
  r.listen(async () => {
    calls.returns += 1; // a feature that sends its current state to the contact again
  });
  r.listen(async () => {
    calls.thrower += 1;
    if (failing) throw new Error('store');
  });
  await r.raise();
  assert.deepEqual(calls, { returns: 1, thrower: 1 });
  await r.again(); // within the minute: the row that held what the first listener sent again is gone too
  failing = false;
  await visit(r, 60_000);
  await visit(r, 60_000);
  assert.equal(await r.owed(), false);
  assert.equal(calls.returns, 2, 'the listener that returned for the first reset is told of the second');
});
