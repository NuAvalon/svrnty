// src/lib/carrier/carrier-v6.test.ts
// The review round's rules, each pinned: a row is opened only by the epoch it took (a replayed dead hello cannot wedge a pair); a
// Block or Remove sends the ended contact nothing but the cut; a cut on the current set is used at once, past a gap, and drops every
// update not yet handed over; a cut on a leaving set takes the ordinary road; a replayed cut is used once; and once a newer key set's
// row has used an update, a leaving row's late update never reaches a feature with a lower (era, seq).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierDeps, type CarrierKeySets, type CarrierStore, type PeerState, type UpdateCarrier } from './update-carrier';
import { pairKeyId } from './update-seal';
import { A, B, DAY, EPOCH, K2, PAIR, R, cur, world } from './update-carrier-test-kit';
import { testStoredSize } from './carrier-size-test-kit';

type World = ReturnType<typeof world>;

const enc = (s: string) => new TextEncoder().encode(s);
const text = (x: Uint8Array) => new TextDecoder().decode(x);
const linked = (): PeerState => ({ nextSeq: '1', myEpoch: bytesToHex(EPOCH), rowSecret: 'a5'.repeat(16), opened: true, recvEpoch: bytesToHex(EPOCH), takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });

/** One phone on its own, linked to `peers` on the shared key, with a wire the test holds. */
function solo(me: string, peers: string[], over: Partial<CarrierDeps> = {}, store: CarrierStore = memoryCarrierStore()) {
  const t = { now: 0 };
  const wire: { to: string; blob: Uint8Array }[] = [];
  const deps: CarrierDeps = {
    me, store, device: memoryDeviceStore(), now: () => t.now, gOf: async () => 0,
    keys: async () => ({ current: cur(PAIR), others: [] }),
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        return cells.map((c) => {
          wire.push({ to: c.peer, blob: c.sealed });
          return { peer: c.peer, mailboxAck: true, holdUntil: t.now + 30 * DAY };
        });
      },
    },
    ...over,
  };
  const c = createUpdateCarrier(deps);
  const ready = (async () => {
    for (const p of peers) await store.putRow(R(p), linked(), Infinity);
  })();
  return { c, t, wire, store, ready };
}

/** What a phone's handler for `feature` was handed, in order, with its (era, seq). */
function got(c: UpdateCarrier, feature: string): { text: string; era: number; seq: bigint }[] {
  const list: { text: string; era: number; seq: bigint }[] = [];
  c.onDeliver(feature, async (m) => {
    list.push({ text: text(m.body), era: m.era, seq: m.seq });
  });
  return list;
}

async function keys(w: World, c: UpdateCarrier, me: string, peer: string, sets: CarrierKeySets | null): Promise<void> {
  w.keySets.set(`${me}>${peer}`, sets);
  await c.keysChanged(peer);
}

/** Ticks every phone and hands over what waits between them, until two rounds in a row deposit nothing; then once more a day later. */
async function pump(w: World, phones: [string, UpdateCarrier][], t: { now: number }): Promise<void> {
  for (const step of [0, 61_000, DAY]) {
    t.now += step;
    let quiet = 0;
    for (let round = 0; quiet < 2 && round < 40; round++) {
      const before = w.deposits.length;
      for (const [, c] of phones) await c.tick(t.now);
      for (const [me] of phones) for (const [from] of phones) if (from !== me) await w.fetch(me, from, t.now);
      quiet = w.deposits.length === before ? quiet + 1 : 0;
    }
  }
}

/** True when (era, seq) of `later` is above that of `earlier`. */
const above = (later: { era: number; seq: bigint }, earlier: { era: number; seq: bigint }) => later.era > earlier.era || (later.era === earlier.era && later.seq > earlier.seq);
const neverBack = (list: { era: number; seq: bigint }[]) => list.every((x, i) => i === 0 || above(x, list[i - 1]));

test('V6-S1 a dead hello the relay replays to a fresh row does not wedge the pair: the live phone (its row open) and the fresh row still take each other\'s epoch, and updates land both ways', async () => {
  const t = { now: 0 };
  const w = world();
  const a1 = w.phone(A, () => t.now, () => 0, false);
  const b1 = w.phone(B, () => t.now, () => 0, false);
  await a1.send({ peer: B, kind: 'update', feature: 'line', body: enc('one') });
  await pump(w, [[A, a1], [B, b1]], t);
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), ['one']);
  const dead = w.deposits.filter((d) => d.from === A && d.to === B).map((d) => d.blob); // a1's hello among them, under a1's epoch
  // A restores: a new epoch, and the pair links again. A's row is open now and says no hello of its own.
  const a = w.phone(A, () => t.now, () => 0, false);
  await a.send({ peer: B, kind: 'update', feature: 'line', body: enc('two') });
  await pump(w, [[A, a], [B, b1]], t);
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), ['one', 'two']);
  // B restores. Before its new row ticks, the relay replays a1's old hello: the fresh row answers that dead epoch.
  const b = w.phone(B, () => t.now, () => 0, false);
  w.boxes.set(B, []);
  for (const blob of dead) await b.receive(A, blob, t.now).catch(() => undefined);
  await a.send({ peer: B, kind: 'update', feature: 'line', body: enc('three') });
  await b.send({ peer: A, kind: 'update', feature: 'line', body: enc('back') });
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), ['three'], 'the live update lands on the restored phone');
  assert.ok(w.delivered.get(A)!.map((x) => x.body).includes('back'), 'and the restored phone\'s update lands too');
});

test('V6-S2 a Block sends the blocked contact only the cut: a card update queued before the Block (the mailbox had not accepted it) is never deposited for them', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  w.setMailbox(false);
  await a.send({ peer: B, kind: 'update', feature: 'line', body: enc('card') });
  await a.tick(t.now);
  await a.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
  await a.tick(t.now);
  await a.endPeer(B);
  w.setMailbox(true);
  const from = w.deposits.length;
  for (let d = 0; d < 3; d++) {
    t.now += DAY;
    await a.tick(t.now);
    await w.fetch(B, A, t.now);
    await b.tick(t.now);
  }
  assert.equal(w.deposits.slice(from).filter((x) => x.from === A && x.to === B).length, 1, 'one cell after the end: the cut');
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), ['BLOCK'], 'the blocked phone gets the Block and nothing else');
});

for (const before of [0, 1, 3]) {
  test(`V6-GAP a tag whose handler is missing fills the row, ${before} more of its updates come, then a Block: the Block reaches its feature in one exchange`, async () => {
    const a = solo(A, [B]);
    const b = solo(B, [A]);
    await a.ready;
    await b.ready;
    const line = got(b.c, 'line');
    for (let i = 0; i < 64 + before; i++) await a.c.send({ peer: B, kind: 'update', feature: 'later', body: enc(`u${i}`) });
    await a.c.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
    for (const x of a.wire) await b.c.receive(A, x.blob, b.t.now);
    assert.deepEqual(line.map((x) => x.text), ['BLOCK']);
  });
}

for (const where of ['held past a gap', 'used, its handler not registered yet'] as const) {
  test(`V6-GRANT a grant ${where} never reaches its feature after the cut, nor anything else of that contact`, async () => {
    const a = solo(A, [B]);
    const b = solo(B, [A]);
    await a.ready;
    await b.ready;
    const line = got(b.c, 'line');
    const grants: string[] = [];
    if (where === 'held past a gap') b.c.onDeliver('grant', async (m) => void grants.push(text(m.body)));
    await a.c.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
    await a.c.send({ peer: B, kind: 'update', feature: 'grant', body: enc('GRANT') });
    await a.c.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
    const [n1, grant, cut] = a.wire.map((x) => x.blob);
    if (where === 'held past a gap') {
      await b.c.receive(A, grant, 0); // n1 is missing: the grant waits past the gap
    } else {
      await b.c.receive(A, n1, 0);
      await b.c.receive(A, grant, 0); // used in order; no handler for 'grant' yet
    }
    await b.c.receive(A, cut, 0);
    if (where !== 'held past a gap') b.c.onDeliver('grant', async (m) => void grants.push(text(m.body)));
    for (const x of a.wire) await b.c.receive(A, x.blob, DAY); // everything again, late
    for (let d = 1; d <= 5; d++) await b.c.tick(d * DAY);
    assert.deepEqual(line.map((x) => x.text), ['BLOCK']);
    assert.deepEqual(grants, [], 'the grant behind the cut is dropped');
  });
}

test('V6-REPLAY a cut used once is used once: the same cut again, now or a day later, is a duplicate', async () => {
  const a = solo(A, [B]);
  const b = solo(B, [A]);
  await a.ready;
  await b.ready;
  const line = got(b.c, 'line');
  await a.c.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
  await a.c.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
  const cut = a.wire[1].blob;
  assert.equal(await b.c.receive(A, cut, 0), 'delivered');
  assert.equal(await b.c.receive(A, cut, 0), 'duplicate');
  assert.equal(await b.c.receive(A, cut, DAY), 'duplicate');
  await b.c.tick(DAY);
  assert.deepEqual(line.map((x) => x.text), ['BLOCK']);
});

test('V6-LEAVING a cut on a LEAVING key set, while the newer set\'s row has used nothing, takes the cut road too: past a gap it is used at once', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  // B has moved to a new set; the old one is leaving there. A still sends on the old set.
  await keys(w, b, B, A, { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: cur(PAIR).passId }] });
  await a.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
  await a.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
  await a.tick(t.now);
  const sent = w.deposits.filter((d) => d.from === A && d.to === B).map((d) => d.blob);
  assert.equal(sent.length, 2);
  assert.equal(await b.receive(A, sent[1], t.now), 'delivered', 'past the gap on a leaving set: used at once');
  await b.tick(t.now + DAY);
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), ['BLOCK']);
  assert.equal(await b.receive(A, sent[1], t.now + DAY), 'duplicate', 'and a replay of it on the leaving road is refused');
  assert.equal(await b.receive(A, sent[0], t.now + DAY), 'duplicate', 'the update ahead of it is never used after it');
});

test('V6-LEAVING-NEWER once the newer set\'s row has used an update, a VALID new cut on the leaving set ends nothing, and the old row goes only at the set\'s end', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  const notes = got(b, 'note');
  const moved: CarrierKeySets = { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: cur(PAIR).passId }] };
  await keys(w, a, A, B, moved);
  await keys(w, b, B, A, moved);
  await a.send({ peer: B, kind: 'update', feature: 'note', body: enc('new') });
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(notes.map((x) => x.text), ['new']);
  await keys(w, a, A, B, { current: cur(PAIR), others: [] }); // the old key, as its holder would use it
  await a.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(w.delivered.get(B)!.map((x) => x.body), [], 'nothing ends');
  assert.notEqual(await w.stores.get(B)!.getRow(R(A, PAIR)), undefined, 'the old row is still there');
  await b.endSet(A, pairKeyId(PAIR));
  assert.equal(await w.stores.get(B)!.getRow(R(A, PAIR)), undefined, 'it goes at the set\'s end');
});

/** A blocks B while the mailbox has not accepted A's last update (a review's probe, as written). */
async function soloSets(me: string, peer: string, sets: CarrierKeySets) {
  const t = { now: 0 }; const net = { accepts: true }; const wire: Uint8Array[] = []; const store = memoryCarrierStore();
  const c = createUpdateCarrier({
    me, store, device: memoryDeviceStore(), now: () => t.now, gOf: async () => 0, keys: async () => sets,
    transport: { storedSize: testStoredSize, async depositBatch(cells) { return cells.map((x) => { if (net.accepts) wire.push(x.sealed); return { peer: x.peer, mailboxAck: net.accepts, ...(net.accepts ? { holdUntil: t.now + 30 * DAY } : {}) }; }); } },
  });
  await store.putRow(R(peer), linked(), Infinity);
  return { c, t, net, wire };
}
const onlyOld: CarrierKeySets = { current: cur(PAIR), others: [] };
const movedSets: CarrierKeySets = { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: cur(PAIR).passId }] };
for (const [name, sets, queued] of [['CONTROL the set is current, one update queued', onlyOld, 1], ['CONTROL the set is leaving, nothing queued', movedSets, 0], ['the set is leaving, one update queued', movedSets, 1]] as const) {
  test(`V6-P8 ${name}: A blocks B while the mailbox has not accepted A's last update; the Block reaches B's feature`, async () => {
    const a = await soloSets(A, B, onlyOld); const b = await soloSets(B, A, sets);
    const got: string[] = [];
    b.c.onDeliver('line', async (m) => { got.push(text(m.body)); });
    b.c.onDeliver('note', async () => {});
    a.net.accepts = false;
    for (let i = 0; i < queued; i++) await a.c.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
    await a.c.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
    await a.c.endPeer(B);
    a.net.accepts = true;
    const said: string[] = [];
    for (let d = 0; d < 40; d++) {
      const from = a.wire.length; await a.c.tick((a.t.now += DAY)); b.t.now = a.t.now;
      for (const x of a.wire.slice(from)) said.push(await b.c.receive(A, x, b.t.now));
      await b.c.tick(b.t.now);
    }
    if (sets === movedSets) { await b.c.endSet(A, pairKeyId(PAIR)); await b.c.tick((b.t.now += DAY)); }
    assert.deepEqual(got, ['BLOCK'], `answers: ${said}`);
  });
}

test('V6-ORDER once the current set\'s row has used an update, a late update on the leaving set never reaches a feature with a lower (era, seq)', async () => {
  const t = { now: 0 };
  const w = world();
  const a = w.phone(A, () => t.now);
  const b = w.phone(B, () => t.now);
  const notes = got(b, 'note');
  // Both move to K2 (the old set leaving), and the new rows exchange epochs; an update lands on the new set.
  const moved: CarrierKeySets = { current: cur(K2), others: [{ key: PAIR, state: 'leaving', passId: cur(PAIR).passId }] };
  await keys(w, a, A, B, moved);
  await keys(w, b, B, A, moved);
  await a.send({ peer: B, kind: 'update', feature: 'note', body: enc('new') });
  await pump(w, [[A, a], [B, b]], t);
  assert.deepEqual(notes.map((x) => x.text), ['new']);
  // Now an update comes on the OLD set (A's phone holds only the old key, as a stale tab or a late resend would).
  await keys(w, a, A, B, { current: cur(PAIR), others: [] });
  await a.send({ peer: B, kind: 'update', feature: 'note', body: enc('late') });
  await pump(w, [[A, a], [B, b]], t);
  assert.ok(neverBack(notes), `order: ${notes.map((x) => `${x.text}@(${x.era},${x.seq})`).join(' ')}`);
  assert.deepEqual(notes.map((x) => x.text), ['new'], 'the late one is refused on the leaving row (its sender moves it to the current set)');
});


test('V6-CANDIDATE on the current set, a cut sealed under an epoch this phone has NOT taken (one it only answered) never reaches the cut road: it does not open, nothing is used, nothing is dropped', async () => {
  const a = solo(A, [B]);
  const b = solo(B, [A]);
  await a.ready;
  await b.ready;
  const line = got(b.c, 'line');
  await a.c.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
  await a.c.send({ peer: B, kind: 'update', feature: 'line', breakKind: true, cut: true, body: enc('BLOCK') });
  // B has taken another epoch of A's; the one these cells are sealed under is only a candidate it once answered.
  const row = (await b.store.getRow(R(A)))!;
  await b.store.putRow(R(A), { ...row, recvEpoch: 'b7'.repeat(16), answeredOnce: [bytesToHex(EPOCH)] }, Infinity);
  for (const x of a.wire) assert.notEqual(await b.c.receive(A, x.blob, 0), 'delivered');
  await b.c.tick(DAY);
  assert.deepEqual(line, [], 'the cut is not used');
  const after = (await b.store.getRow(R(A)))!;
  assert.equal(after.recvHighest, '0', 'no number was used');
});

test('V6-N1 an ack owed again after its upload failed carries the same answer: slotFor is asked with the slot of the update it acks, not with none', async () => {
  const a = solo(A, [B]);
  const asked: (string | null)[] = [];
  let down = true;
  const b = solo(B, [A], {
    slotFor: async (ctx) => {
      if (ctx.kind === 'ack') asked.push(ctx.answers ? bytesToHex(ctx.answers) : null);
      return new Uint8Array(80);
    },
    transport: { storedSize: testStoredSize,
      async depositBatch(cells) {
        if (down) throw new Error('offline');
        return cells.map((c) => ({ peer: c.peer, mailboxAck: true, holdUntil: DAY }));
      },
    },
  });
  await a.ready;
  await b.ready;
  b.c.onDeliver('note', async () => undefined);
  await a.c.send({ peer: B, kind: 'update', feature: 'note', body: enc('n1') });
  assert.equal(await b.c.receive(A, a.wire[0].blob, 0), 'delivered');
  await b.c.tick(1_000).catch(() => undefined); // the ack is sealed, and its upload throws
  down = false;
  for (let i = 1; i <= 5; i++) await b.c.tick(i * 61_000);
  assert.ok(asked.length >= 2, `acks sealed: ${asked.length}`);
  assert.notEqual(asked[0], null, 'the first ack answers the update\'s slot');
  assert.equal(asked[1], asked[0], 'the ack owed again answers it too');
});
