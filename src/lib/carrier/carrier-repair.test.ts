// src/lib/carrier/carrier-repair.test.ts
// The update carrier over the SEALED store when a row no longer opens, and its link state. Phones run on real sealed stores (carrier-store.ts over an
// in-memory KV and the client-store sealer shape); a row goes unreadable by flipping its stored ciphertext.
// What is pinned: one unreadable row with the canary open is reset (row + epoch), onRowReset tells this phone's features, and what they resend still
// arrives (a block unacked at the time); two rows in doubt, a canary in doubt, the daily cap, a missing repair side -> nothing reset, one notice; a tick
// never stalls the other contacts; repair(peers) finds an idle contact's row; a restore key that can seal no marker sets the relink flag; linkState is
// 'relink' / 'reconnecting' / 'ok', with only a proof on the CURRENT set ending 'reconnecting'; the carrier never writes the restore mark.
// Run: npx --no-install tsx --test src/lib/carrier/carrier-repair.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RESETS_PER_DAY, carrierRowId, createUpdateCarrier, type CarrierKeySets, type ResetHeld, type UpdateCarrier } from './update-carrier';
import { otherKeys, ownerOf, peerTagFor, sealedSide, type SealedSide } from './carrier-store-test-fixture';
import { copyGeneration } from './carrier-store';
import { deriveRestoreKey, pairKeyId, sealKeyId } from './update-seal';

const CODE = readFileSync(join(__dirname, 'update-carrier.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

const A = 'a1'.repeat(32), B = 'b2'.repeat(32), C = 'c3'.repeat(32);
const D_OF = () => 'd4'.repeat(32);
const PAIR = new Uint8Array(32).fill(9);
const NEWKEY = new Uint8Array(32).fill(5);
const DAY = 86_400_000;
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

interface Phone {
  me: string;
  c: UpdateCarrier;
  side: SealedSide;
  got: { from: string; feature: string; body: string }[];
  resets: string[];
  helds: ResetHeld[];
  relinks: string[];
}

function world() {
  const t = { now: 1_000_000 };
  const boxes = new Map<string, { from: string; blob: Uint8Array }[]>();
  let mailboxUp = true;
  const keySets = new Map<string, CarrierKeySets>();
  const phones = new Map<string, Phone>();
  function phone(me: string, opts: { repairs?: boolean; side?: SealedSide } = {}): Phone {
    const side = opts.side ?? sealedSide(ownerOf(me));
    const p: Phone = { me, side, got: [], resets: [], helds: [], relinks: [], c: null as unknown as UpdateCarrier };
    p.c = createUpdateCarrier({
      me,
      keys: async (peer) => keySets.get(`${me}>${peer}`) ?? { current: { key: PAIR, passId: 'p1' }, second: null },
      transport: {
        async depositBatch(cells) {
          return cells.map((c) => {
            if (!mailboxUp) return { peer: c.peer, mailboxAck: false };
            const q = boxes.get(c.peer) ?? [];
            q.push({ from: me, blob: c.sealed });
            boxes.set(c.peer, q);
            return { peer: c.peer, mailboxAck: true, holdUntil: t.now + 30 * DAY };
          });
        },
      },
      store: side.store,
      device: side.device,
      ...(opts.repairs === false ? {} : { repairs: side.repairs }),
      gOf: async () => 0,
      now: () => t.now,
    });
    for (const f of ['trust', 'know']) p.c.onDeliver(f, async (m) => { p.got.push({ from: m.peer, feature: m.feature, body: dec(m.body) }); });
    p.c.onRowReset(async (peer) => { p.resets.push(peer); });
    p.c.onResetHeld(async (why) => { p.helds.push(why); });
    p.c.onRelinkNeeded(async (peer) => { p.relinks.push(peer); });
    phones.set(me, p);
    return p;
  }
  /** Deliver everything waiting and tick every phone, until the mailboxes are empty. */
  async function pump(rounds = 6) {
    for (let i = 0; i < rounds; i++) {
      for (const [to, q] of [...boxes]) {
        boxes.delete(to);
        const p = phones.get(to);
        if (!p) continue;
        for (const { from, blob } of q) await p.c.receive(from, blob, t.now).catch(() => 'refused');
      }
      for (const p of phones.values()) await p.c.tick(t.now).catch(() => undefined);
      if (boxes.size === 0) break;
    }
  }
  return { t, boxes, phones, keySets, phone, pump, setMailbox: (up: boolean) => { mailboxUp = up; } };
}

/** The sealed key of `p`'s carrier row for `peer` under `key`. */
async function rowKeyOf(p: Phone, peer: string, key = PAIR) {
  return `${(await p.side.layout()).row}${await peerTagFor(p.side.owner)(peer)}:${pairKeyId(key)}`;
}
function tamperKey(p: Phone, key: string) {
  const blob = JSON.parse(p.side.kv.map.get(key)!) as { ciphertext: string };
  blob.ciphertext = (blob.ciphertext[0] === 'A' ? 'B' : 'A') + blob.ciphertext.slice(1);
  p.side.kv.map.set(key, JSON.stringify(blob));
}
const tamperRow = async (p: Phone, peer: string, key = PAIR) => tamperKey(p, await rowKeyOf(p, peer, key));

async function linked(w: ReturnType<typeof world>, ...names: string[]) {
  const ps = names.map((n) => w.phones.get(n) ?? w.phone(n));
  for (const x of ps) for (const y of ps) if (x !== y) await x.c.send({ peer: y.me, kind: 'update', feature: 'know', body: enc(`hello ${y.me.slice(0, 2)}`) });
  await w.pump();
  return ps;
}

// ── NEG first ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('Q1 TWO rows in doubt in one tick: nothing is reset, one notice ("many"), the bytes stay', async () => {
  const w = world();
  const [a] = await linked(w, A, B, C);
  await tamperRow(a, B);
  await tamperRow(a, C);
  const before = new Map(a.side.kv.map);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, []);
  assert.deepEqual(a.helds, ['many']);
  for (const k of [await rowKeyOf(a, B), await rowKeyOf(a, C)]) assert.equal(a.side.kv.map.get(k), before.get(k));
});

test('Q2 the canary in doubt (deleted while rows exist, or another key): nothing is reset ("canary")', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  a.side.kv.map.delete((await a.side.layout()).canary);
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, []);
  assert.deepEqual(a.helds, ['canary']);
});

test('Q3 the daily cap: RESETS_PER_DAY resets of one row, then held ("cap"); a day later it resets again', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  for (let i = 0; i < RESETS_PER_DAY; i++) {
    await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc(`n${i}`) });
    await tamperRow(a, B);
    await a.c.tick(w.t.now);
    await w.pump();
  }
  assert.equal(a.resets.length, RESETS_PER_DAY);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('again') });
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.equal(a.resets.length, RESETS_PER_DAY, 'past the cap nothing is reset');
  assert.deepEqual(a.helds, ['cap']);
  w.t.now += DAY;
  await a.c.tick(w.t.now);
  assert.equal(a.resets.length, RESETS_PER_DAY + 1, 'the rolling day passed');
});

test('Q4 no repair side (an in-memory store): an unreadable row is never reset, the call fails closed ("no-repair")', async () => {
  const w = world();
  const a = w.phone(A, { repairs: false });
  w.phone(B);
  await linked(w, A, B);
  await tamperRow(a, B);
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('x') }), (e: unknown) => (e as Error).name === 'CarrierRowUnreadableError');
  assert.deepEqual(a.resets, []);
  assert.deepEqual(a.helds, ['no-repair']);
});

test('Q5 two concurrent paths, each on its own bad row: nothing is reset (one guard; doubt is counted before the canary is read)', async () => {
  for (let i = 0; i < 10; i++) {
    const w = world();
    const [a] = await linked(w, A, B, C);
    await tamperRow(a, B);
    await tamperRow(a, C);
    const r = await Promise.allSettled([
      a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('b') }),
      a.c.send({ peer: C, kind: 'update', feature: 'trust', body: enc('c') }),
    ]);
    assert.deepEqual(r.map((x) => x.status), ['rejected', 'rejected'], `run ${i}`);
    assert.deepEqual(a.resets, [], `run ${i}`);
  }
});

test('Q6 a restore key that can seal no marker (count unreadable): the relink flag is set, linkState = relink, never a silent "ok"', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  const countKey = `${(await a.side.layout()).count}${sealKeyId(deriveRestoreKey(PAIR, A, B))}`;
  assert.ok(a.side.kv.map.has(countKey), 'the restore key sealed a marker already');
  tamperKey(a, countKey);
  await a.side.device.deleteEpoch(carrierRowId(B, pairKeyId(PAIR))); // the next send needs a fresh marker under the restore key
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('x') }));
  assert.equal(await a.c.linkState(B), 'relink');
  assert.equal(await a.c.relinkNeeded(B), true);
  assert.deepEqual(a.relinks, [B]);
});

// ── the reset itself ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('Q7 one unreadable row, canary open: row + epoch reset, onRowReset tells my features, and a block unacked at the time STILL ARRIVES', async () => {
  const w = world();
  const [a, b] = await linked(w, A, B);
  // a block that never reached the mailbox: only a feature resend can bring it now
  w.setMailbox(false);
  await a.c.send({ peer: B, kind: 'update', feature: 'trust', breakKind: true, body: enc('block') });
  w.setMailbox(true);
  // the feature's answer to a reset: resend its current state to that contact
  a.c.onRowReset(async (peer) => { await a.c.send({ peer, kind: 'update', feature: 'trust', breakKind: true, body: enc('block') }); });
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, [B]);
  assert.deepEqual(a.helds, []);
  await w.pump();
  assert.ok(b.got.some((g) => g.from === A && g.feature === 'trust' && g.body === 'block'), 'the block reached the contact');
  assert.equal(await a.c.linkState(B), 'ok');
});

test('Q8 the tick never stalls the other contacts: B\'s row is unreadable, C still gets its update in that tick', async () => {
  const w = world();
  const [a, , c] = await linked(w, A, B, C);
  w.setMailbox(false);
  await a.c.send({ peer: C, kind: 'update', feature: 'know', body: enc('to c') });
  w.setMailbox(true);
  await tamperRow(a, B);
  w.t.now += 120_000; // past the retry interval: the update to C is due again
  await a.c.tick(w.t.now);
  await w.pump();
  assert.ok(c.got.some((g) => g.body === 'to c'), 'C got its resend in spite of B\'s row');
  assert.deepEqual(a.resets, [B], 'and B\'s row was reset at the end of the tick');
});

test('Q9 a single-path call (send) resets its own unreadable row and then goes through', async () => {
  const w = world();
  const [a, b] = await linked(w, A, B);
  await tamperRow(a, B);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('after') });
  assert.deepEqual(a.resets, [B]);
  await w.pump();
  assert.ok(b.got.some((g) => g.body === 'after'));
});

test('Q10 repair(peers) finds an idle contact\'s unreadable row; two in doubt are held', async () => {
  const w = world();
  const [a] = await linked(w, A, B, C);
  await tamperRow(a, B);
  assert.equal(await a.c.repair([B, C], w.t.now), 'reset');
  assert.deepEqual(a.resets, [B]);
  assert.equal(await a.c.repair([B, C], w.t.now), 'none');
  await tamperRow(a, C);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('row exists again') });
  await tamperRow(a, B);
  assert.equal(await a.c.repair([B, C], w.t.now), 'held');
  assert.deepEqual(a.helds, ['many']);
});

// ── link state ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('Q11 LINK STATE: never restored = ok; restored and nothing proved since = reconnecting; a proof on the CURRENT set = ok', async () => {
  const w = world();
  const a = w.phone(A), b = w.phone(B);
  assert.equal(await a.c.linkState(B), 'ok', 'a fresh install never writes the restore mark');
  await a.side.device.setRestoredAt(w.t.now); // what the restore flow does
  assert.equal(await a.c.linkState(B), 'reconnecting');
  assert.equal(await a.c.relinkNeeded(B), true);
  await b.c.send({ peer: A, kind: 'update', feature: 'know', body: enc('hi') });
  await w.pump();
  assert.equal(await a.c.linkState(B), 'ok');
  assert.equal(await a.c.linkState(C), 'reconnecting', 'per contact: only the contact that proved is ok');
});

test('Q12 a proof on a LEAVING set never ends "reconnecting"; relink wins over reconnecting; an unreadable restore mark = reconnecting', async () => {
  const w = world();
  const a = w.phone(A), b = w.phone(B);
  w.keySets.set(`${A}>${B}`, { current: { key: NEWKEY, passId: 'p2' }, second: { key: PAIR, state: 'leaving', passId: 'p1' } });
  await a.side.device.setRestoredAt(w.t.now);
  await b.c.send({ peer: A, kind: 'update', feature: 'know', body: enc('on the old key') });
  await w.pump();
  assert.ok(a.got.some((g) => g.body === 'on the old key'), 'the frame arrived, on the leaving set');
  assert.equal(await a.c.linkState(B), 'reconnecting');
  await a.side.store.setRelink(B, 'p1');
  assert.equal(await a.c.linkState(B), 'relink');
  await a.side.store.setRelink(B, null);
  tamperKey(a, (await a.side.layout()).restored);
  assert.equal(await a.c.linkState(B), 'reconnecting');
});

test('Q13 PINS: the carrier never writes the restore mark; subscribers are told outside the guard', () => {
  assert.ok(!/setRestoredAt/.test(CODE), 'only the restore flow writes it');
  const decide = CODE.slice(CODE.indexOf('async function decide('), CODE.indexOf('async function pass<'));
  const guard = decide.slice(decide.indexOf('guardChain.then('), decide.indexOf('guardChain = run'));
  assert.ok(!/notify\(|heldHandlers/.test(guard), 'no subscriber runs inside the guard');
});

test('Q14 a row that fails part way (its write throws after its ack was sealed) sends nothing; the others still go; the error surfaces', async () => {
  const w = world();
  const [a, b, c] = await linked(w, A, B, C);
  // both contacts send A something, so A owes each an ack
  await b.c.send({ peer: A, kind: 'update', feature: 'know', body: enc('b1') });
  await c.c.send({ peer: A, kind: 'update', feature: 'know', body: enc('c1') });
  for (const [to, q] of [...w.boxes]) { if (to !== A) continue; w.boxes.delete(to); for (const { from, blob } of q) await a.c.receive(from, blob, w.t.now); }
  const bRow = carrierRowId(B, pairKeyId(PAIR));
  const put = a.side.store.putRow.bind(a.side.store);
  a.side.store.putRow = async (row, st) => { if (row === bRow) throw new Error('disk full'); return put(row, st); };
  await assert.rejects(a.c.tick(w.t.now), /disk full/);
  const out = w.boxes.get(B) ?? [], outC = w.boxes.get(C) ?? [];
  assert.equal(out.filter((x) => x.from === A).length, 0, 'nothing from the failed row left');
  assert.ok(outC.some((x) => x.from === A), 'C\'s ack still went');
});

test('Q15 a row read again cleanly leaves doubt: a later single bad row is reset, not held as "two"', async () => {
  const w = world();
  const [a] = await linked(w, A, B, C);
  const canaryKey = (await a.side.layout()).canary;
  const canary = a.side.kv.map.get(canaryKey)!;
  const bKey = await rowKeyOf(a, B);
  const good = a.side.kv.map.get(bKey)!;
  a.side.kv.map.delete(canaryKey);
  await tamperRow(a, B);
  await a.c.tick(w.t.now); // B in doubt, held: the canary is in doubt
  assert.deepEqual(a.helds, ['canary']);
  a.side.kv.map.set(canaryKey, canary);
  a.side.kv.map.set(bKey, good); // B reads again
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('fine') });
  await tamperRow(a, C);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, [C]);
});


// ── generations, freeze and held episodes ────────────────────────────────────────────────────────────────────────────────────
test('Q16 a copy to a new key changes NO contact\'s link state or line: relink, reconnecting and ok all read the same through the new key', async () => {
  const w = world();
  const [a, b] = await linked(w, A, B, D_OF());
  w.phone(C); // A holds C's keys but, as after a real restore, no row for C yet
  await a.side.device.setRestoredAt(w.t.now); // A was restored: B proves again, C stays reconnecting, D is stranded
  await b.c.send({ peer: A, kind: 'update', feature: 'know', body: enc('again') });
  await w.pump();
  await a.side.store.setRelink(D_OF(), 'p1');
  const peers = [B, C, D_OF()];
  const before = await Promise.all(peers.map((p) => a.c.linkState(p)));
  assert.deepEqual(before, ['ok', 'reconnecting', 'relink'], 'all three states are present before the copy');
  const k = otherKeys();
  const next = sealedSide(a.side.owner, a.side.kv, k.aes, k.tag);
  await copyGeneration(a.side, next);
  w.phones.delete(A);
  const a2 = w.phone(A, { side: next });
  assert.deepEqual(await Promise.all(peers.map((p) => a2.c.linkState(p))), before);
});

test('Q17 a FROZEN store (a copy left half done) is never a silent stall: one notice ("frozen"), nothing sent; a thaw ends the episode', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  await a.side.freeze('ab'.repeat(8));
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('x') }), (e: unknown) => (e as Error).name === 'CarrierFrozenError');
  assert.equal(w.boxes.get(B)?.length ?? 0, 0, 'nothing was sent');
  await a.c.tick(w.t.now);
  await a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('y') }).catch(() => undefined);
  assert.deepEqual(a.helds, ['frozen'], 'one notice for the episode');
  await a.side.thaw();
  await a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('z') });
  await a.side.freeze('ab'.repeat(8));
  await a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('w') }).catch(() => undefined);
  assert.deepEqual(a.helds, ['frozen', 'frozen'], 'a new episode, a new notice');
});

test('Q18 ONE notice per held episode: three held ticks = one; a clean pass, then held again = a second', async () => {
  const w = world();
  const [a] = await linked(w, A, B, C);
  await tamperRow(a, B);
  await tamperRow(a, C);
  for (let i = 0; i < 3; i++) await a.c.tick(w.t.now);
  assert.deepEqual(a.helds, ['many']);
  // the episode ends: both rows read again (here: restored by the owner), a clean pass
  await a.side.resetRow(carrierRowId(B, pairKeyId(PAIR)));
  await a.side.resetRow(carrierRowId(C, pairKeyId(PAIR)));
  await a.c.tick(w.t.now);
  await w.pump();
  for (const p of [B, C]) await a.c.send({ peer: p, kind: 'update', feature: 'know', body: enc('rows again') });
  await w.pump();
  await tamperRow(a, B);
  await tamperRow(a, C);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.helds, ['many', 'many']);
});

test('Q19 a tick that writes nothing (no rows yet) does not end a freeze episode: still one notice', async () => {
  const w = world();
  const a = w.phone(A);
  w.phone(B);
  await a.side.freeze('ab'.repeat(8));
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('x') }));
  await a.c.tick(w.t.now); // B's current row is visited, nothing is due, nothing is written
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('y') }));
  assert.deepEqual(a.helds, ['frozen']);
});
