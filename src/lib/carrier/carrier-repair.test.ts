// src/lib/carrier/carrier-repair.test.ts
// The update carrier over the SEALED store when a row no longer opens, and its link state. Phones run on real sealed stores (carrier-store.ts over an
// in-memory KV and the client-store sealer shape); a row goes unreadable by flipping its stored ciphertext.
// What is pinned: one unreadable row with the canary open is reset (the row goes, and its epoch with it; a fresh row that carries the owed report stands
// in its place, and the next send draws a new epoch), onRowReset
// tells this phone's features, and what they resend still arrives (a block unacked at the time); two rows in doubt, a canary in doubt, the daily cap, a
// missing repair side -> nothing reset, one notice; a row that opens but is not whole is in doubt the same way; a tick never stalls the other
// contacts; repair(peers) finds an idle contact's row; a restore key that can seal no marker sets the relink flag; linkState is 'relink' /
// 'reconnecting' / 'ok', with only a proof on the CURRENT set ending 'reconnecting'; the carrier never writes the restore mark.
// Run: npx --no-install tsx --test src/lib/carrier/carrier-repair.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { CarrierRowUnreadableError, RESETS_PER_DAY, carrierRowId, createUpdateCarrier, type CarrierKeySets, type ResetHeld, type UpdateCarrier } from './update-carrier';
import { ownerOf, peerTagFor, sealedSide, sealerFor, type SealedSide } from './carrier-store-test-fixture';
import { deriveRestoreKey, pairKeyId, sealKeyId } from './update-seal';
import { testStoredSize } from './carrier-size-test-kit';

const CODE = readFileSync(join(__dirname, 'update-carrier.ts'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

const A = 'a1'.repeat(32), B = 'b2'.repeat(32), C = 'c3'.repeat(32);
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
  function phone(me: string, opts: { repairs?: boolean } = {}): Phone {
    const side = sealedSide(ownerOf(me));
    const p: Phone = { me, side, got: [], resets: [], helds: [], relinks: [], c: null as unknown as UpdateCarrier };
    p.c = createUpdateCarrier({
      me,
      keys: async (peer) => keySets.get(`${me}>${peer}`) ?? { current: { key: PAIR, passId: 'p1' }, others: [] },
      transport: { storedSize: testStoredSize,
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
      // The guard is tested on full passes (every row visited, as before the due index); the index has its own tests (carrier-due.test.ts).
      store: new Proxy(side.store, { get: (t, k) => (k === 'dueIndex' ? undefined : Reflect.get(t, k)) }), // read at call time: a test's later stub still applies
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
/** The carrier's own id of `peer`'s row under the shared key. */
const rowOf = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
/** The epoch `p`'s stored row for `peer` sends under (undefined = no row stored, or none drawn yet). */
const epochOf = async (p: Phone, peer: string) => (await p.side.store.getRow(rowOf(peer)))?.myEpoch;
const EPOCH_HEX = /^[0-9a-f]{32}$/;
/** Stores `p`'s row for `peer` again with one change, sealed as the store seals it: the bytes open, so the row parser is what answers. */
async function rewriteRow(p: Phone, peer: string, edit: (st: Record<string, unknown>) => void) {
  const key = await rowKeyOf(p, peer);
  const st = (await p.side.store.getRow(rowOf(peer))) as unknown as Record<string, unknown>;
  edit(st);
  p.side.kv.map.set(key, await sealerFor(p.side.owner).seal(key.replace(/^carrier_row:/, 'carrier-row:'), { v: 1, id: rowOf(peer), state: st }));
}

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
  assert.equal(await a.side.resetRow(rowOf(B)), 'reset'); // the row is lost: the next send has to say hello again, under the restore key
  await assert.rejects(a.c.send({ peer: B, kind: 'update', feature: 'trust', body: enc('x') }));
  assert.equal(await a.c.linkState(B), 'relink');
  assert.equal(await a.c.relinkNeeded(B), true);
  assert.deepEqual(a.relinks, [B]);
});

// ── the reset itself ───────────────────────────────────────────────────────────────────────────────────────────────────────
test('Q7 one unreadable row, canary open: the row is reset and a fresh one carrying the owed report stands in its place, onRowReset tells my features, their resend goes under a NEW epoch, and a block unacked at the time STILL ARRIVES', async () => {
  const w = world();
  const [a, b] = await linked(w, A, B);
  const before = await epochOf(a, B);
  assert.match(before ?? '', EPOCH_HEX);
  // a block that never reached the mailbox: only a feature resend can bring it now
  w.setMailbox(false);
  await a.c.send({ peer: B, kind: 'update', feature: 'trust', breakKind: true, body: enc('block') });
  w.setMailbox(true);
  // the feature's answer to a reset: resend its current state to that contact
  const storedAtReset: unknown[] = [];
  a.c.onRowReset(async (peer) => {
    const st = await a.side.store.getRow(rowOf(peer)); // read before anything is sent again
    storedAtReset.push(st && [st.resetOwed, st.myEpoch, st.recvEpoch, st.out.length]);
    await a.c.send({ peer, kind: 'update', feature: 'trust', breakKind: true, body: enc('block') });
  });
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, [B]);
  assert.deepEqual(a.helds, []);
  assert.ok(storedAtReset.length === 1 && Number.isSafeInteger((storedAtReset[0] as unknown[])[0]) && ((storedAtReset[0] as number[])[0]) >= 1, 'the fresh row marks the reset it owes');
  assert.deepEqual(storedAtReset.map((x) => (x as unknown[]).slice(1)), [[undefined, null, 0]], 'when the features are told, the row stored for that contact is a fresh one that carries the owed report: no epoch, nothing waiting');
  const after = await epochOf(a, B);
  assert.match(after ?? '', EPOCH_HEX);
  assert.notEqual(after, before, 'the row that followed drew a new epoch');
  assert.equal((await a.side.store.getRow(rowOf(B)))!.resetOwed, undefined, 'every listener returned: the report is no longer owed');
  await w.pump();
  assert.ok(b.got.some((g) => g.from === A && g.feature === 'trust' && g.body === 'block'), 'the block reached the contact');
  assert.equal((await b.side.store.getRow(rowOf(A)))!.recvEpoch, after, 'the contact took the new epoch');
  assert.equal(await epochOf(a, B), after, 'which does not change while its row lives');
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
  const before = await epochOf(a, B);
  await tamperRow(a, B);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('after') });
  assert.deepEqual(a.resets, [B]);
  const after = await epochOf(a, B);
  assert.match(after ?? '', EPOCH_HEX);
  assert.notEqual(after, before, 'the send went on a fresh row, under a new epoch');
  await w.pump();
  assert.ok(b.got.some((g) => g.body === 'after'));
});

test('Q10 repair(peers) finds an idle contact\'s unreadable row; two in doubt are held', async () => {
  const w = world();
  const [a] = await linked(w, A, B, C);
  const before = await epochOf(a, B);
  await tamperRow(a, B);
  assert.equal(await a.c.repair([B, C], w.t.now), 'reset');
  assert.deepEqual(a.resets, [B]);
  const fresh = (await a.side.store.getRow(rowOf(B)))!;
  assert.deepEqual([fresh.myEpoch, fresh.recvEpoch, fresh.out.length, fresh.resetOwed], [undefined, null, 0, undefined], 'the old row is gone: a fresh one stands in its place, with no epoch, and its report is no longer owed (the listener returned)');
  assert.equal(await a.c.repair([B, C], w.t.now), 'none');
  await tamperRow(a, C);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('row exists again') });
  assert.notEqual(await epochOf(a, B), before, 'the next send drew a new epoch');
  assert.match((await epochOf(a, B)) ?? '', EPOCH_HEX);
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
  w.keySets.set(`${A}>${B}`, { current: { key: NEWKEY, passId: 'p2' }, others: [{ key: PAIR, state: 'leaving', passId: 'p1' }] });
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
  assert.ok(guard.length > 0 && !/notify\(|tell\(|reportReset\(|heldNotice\(|heldHandlers/.test(guard), 'no subscriber runs inside the guard');
  assert.match(decide.slice(decide.indexOf('guardChain = run')), /reportReset\(/, 'the reset report is made once the guard is released');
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


// ── held episodes ────────────────────────────────────────────────────────────────────────────────────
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


test('Q19 a backward clock never frees the reset cap: clock back 30 days with RESETS_PER_DAY logged -> held now, held a day minus a minute later, reset a day later (not 30)', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  for (let i = 0; i < RESETS_PER_DAY; i++) {
    await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc(`n${i}`) });
    await tamperRow(a, B);
    await a.c.tick(w.t.now);
    await w.pump();
  }
  assert.equal(a.resets.length, RESETS_PER_DAY);
  w.t.now -= 30 * DAY;
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('after the jump') }).catch(() => undefined);
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.equal(a.resets.length, RESETS_PER_DAY, 'future-dated resets still count: nothing reset at the jump');
  assert.deepEqual(a.helds, ['cap']);
  const row = carrierRowId(B, pairKeyId(PAIR));
  const log = await a.side.repairs.resetsAt(row);
  assert.ok(log.length === RESETS_PER_DAY && log.every((t) => t <= w.t.now), `the log was rebased to now, not dropped: ${log}`);
  w.t.now += DAY - 60_000;
  await a.c.tick(w.t.now);
  assert.equal(a.resets.length, RESETS_PER_DAY, 'still within a real day of the jump');
  w.t.now += 120_000;
  await a.c.tick(w.t.now);
  assert.equal(a.resets.length, RESETS_PER_DAY + 1, 'a real day after the jump the cap frees');
});

test('Q20 a stored row that opens but is not whole is in doubt like any row that cannot be opened: one is reset and the send goes through, two are held', async () => {
  const w = world();
  const [a, b] = await linked(w, A, B, C);
  await rewriteRow(a, B, (st) => { delete st.takes; }); // an epoch taken without its count
  await assert.rejects(a.side.store.getRow(rowOf(B)), CarrierRowUnreadableError);
  await a.c.send({ peer: B, kind: 'update', feature: 'know', body: enc('after') });
  assert.deepEqual(a.resets, [B]);
  await w.pump();
  assert.ok(b.got.some((g) => g.body === 'after'));
  await rewriteRow(a, B, (st) => { delete st.rowSecret; }); // an epoch without its secret
  await rewriteRow(a, C, (st) => { st.seenEpochs = []; }); // a field this row shape does not have
  const before = new Map(a.side.kv.map);
  await a.c.tick(w.t.now);
  assert.deepEqual(a.resets, [B], 'nothing more is reset');
  assert.deepEqual(a.helds, ['many']);
  for (const k of [await rowKeyOf(a, B), await rowKeyOf(a, C)]) assert.equal(a.side.kv.map.get(k), before.get(k));
});

test('Q21 a second reset of the same row is a report of its own: a subscriber that returned for the first reset is told of the second, although another subscriber has not returned for the first yet', async () => {
  const w = world();
  const [a] = await linked(w, A, B);
  let calls = 0;
  a.c.onRowReset(async () => { calls += 1; throw new Error('feature broken'); }); // the rig's own subscriber (a.resets) returns; this one never does
  await tamperRow(a, B);
  await a.c.tick(w.t.now);
  assert.deepEqual([a.resets, calls], [[B], 1], 'the first reset: both subscribers had the report');
  assert.notEqual((await a.side.store.getRow(rowOf(B)))!.resetOwed, undefined, 'owed in the row that replaced the reset one');
  // That row can no longer be opened either: a second reset, a day's cap allowing.
  assert.ok(RESETS_PER_DAY >= 2);
  await tamperRow(a, B);
  w.t.now += 120_000; // past the retry time of the first report
  await a.c.tick(w.t.now);
  assert.deepEqual(a.helds, [], 'reset again, not held');
  assert.equal(calls, 2, 'the subscriber that threw is told again');
  assert.deepEqual(a.resets, [B, B], 'and the one that returned for the first reset is told of the second: what it sent again after the first went with that row');
});
