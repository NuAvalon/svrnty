// A newer update takes the place of an older one ONLY while the older one certainly never left this phone. Two real carriers and a relay
// that does with every cell what the test says. What counts is what the contact's feature is handed, and what it is handed LAST.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { testStoredSize } from './carrier-size-test-kit';
import { carrierRowId, createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierDeps, type CarrierOutgoing, type PeerState } from './update-carrier';
import { pairKeyId } from './update-seal';

const PAIR = new Uint8Array(32).fill(7);
const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const EA = 'e1'.repeat(16);
const EB = 'e2'.repeat(16);
const ROW = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
const enc = (t: string) => new TextEncoder().encode(t);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);
const T0 = 2_000_000_000_000;
const MIN = 60_000;
const HOUR = 60 * MIN;
const linked = (mine: string, theirs: string): PeerState => ({
  nextSeq: '1', myEpoch: mine, rowSecret: '5c'.repeat(16), opened: true, recvEpoch: theirs, takes: 1, era: 1, ackSeq: '0',
  peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false,
});

/** ok = stored and said so; lost = stored, no answer; busy = refused with "too many requests"; storedBusy = stored AND "too many requests"; stay = no request went out. */
type Fate = 'ok' | 'lost' | 'busy' | 'storedBusy' | 'stay';

async function rig(over: Partial<CarrierDeps> = {}) {
  const t = { now: T0 };
  const got: string[] = [];
  const other = async () => ({ current: { key: PAIR, passId: 'p1' }, others: [] });
  const friendStore = memoryCarrierStore();
  await friendStore.putRow(ROW(A), linked(EB, EA), Infinity);
  const friend = createUpdateCarrier({
    me: B, keys: other, store: friendStore, device: memoryDeviceStore(), gOf: async () => 0, now: () => t.now, mono: () => t.now,
    transport: { depositBatch: async (cells) => cells.map((c) => ({ peer: c.peer, mailboxAck: true })), storedSize: testStoredSize },
  });
  for (const f of ['line', 'know']) friend.onDeliver(f, async (m) => { got.push(dec(m.body)); });

  const store = memoryCarrierStore();
  await store.putRow(ROW(B), linked(EA, EB), Infinity);
  const box: Uint8Array[] = [];
  const uploads: number[][] = [];
  const s = { fate: 'ok' as Fate, hold: null as Promise<void> | null };
  const phone = () => createUpdateCarrier({
    me: A, keys: other, store, device: memoryDeviceStore(), gOf: async () => 0, now: () => t.now, mono: () => t.now,
    replaceable: (feature, body) => (feature === 'line' && !dec(body).startsWith('ask') ? enc('filler') : null),
    transport: {
      storedSize: testStoredSize,
      async depositBatch(cells) {
        const { fate, hold } = s;
        s.hold = null;
        uploads.push(cells.map((c) => c.rank ?? 1));
        if (fate === 'ok' || fate === 'lost' || fate === 'storedBusy') box.push(...cells.map((c) => c.sealed));
        if (hold) await hold;
        return cells.map((c) => ({
          peer: c.peer, mailboxAck: fate === 'ok',
          ...(fate === 'busy' || fate === 'storedBusy' || fate === 'stay' ? { deferred: true, holdUntil: t.now + MIN } : {}),
          ...(fate === 'stay' ? { neverLeft: true } : {}),
        }));
      },
    },
    ...over,
  });
  const a = phone();
  const line = (body: string, more: Partial<CarrierOutgoing> = {}): CarrierOutgoing => ({ peer: B, kind: 'letter', feature: 'line', body: enc(body), ...more });
  const send = async (fate: Fate, ...outs: CarrierOutgoing[]) => {
    s.fate = fate;
    const answers = await a.sendEach(outs);
    for (const x of answers) assert.ok('seq' in x, `not sent: ${'skipped' in x ? x.skipped : 'recorded before'}`);
    return answers as { peer: string; seq: bigint; behind?: true; waits?: true }[];
  };
  const row = async () => (await store.getRow(ROW(B)))!;
  const waits = async () => (await row()).out.filter((e) => e.waited).map((e) => Number(e.seq));
  /** The mailbox takes everything from now on, every retry comes due, and the friend fetches in the order the cells were stored. */
  const deliver = async (c = a) => {
    s.fate = 'ok';
    for (let i = 0; i < 4; i++) { t.now += 2 * HOUR; await c.tick(t.now); }
    for (const sealed of box.splice(0)) await friend.receive(A, sealed, t.now);
    await friend.tick(t.now);
    return got;
  };
  return { t, a, s, box, got, uploads, store, phone, line, send, row, waits, deliver };
}
const NEW = { replaces: true } as const;

test('C1 what never left is replaced: the friend gets the new state only, under the number that waited', async () => {
  const r = await rig();
  await r.send('stay', r.line('old'));
  assert.deepEqual(await r.waits(), [1], 'control: it waits');
  const [said] = await r.send('ok', r.line('new', NEW));
  assert.equal(said.seq, BigInt(1));
  assert.deepEqual(await r.deliver(), ['new']);
});

test('C2 control: with nothing waiting a set goes at once under its own number', async () => {
  const r = await rig();
  await r.send('ok', r.line('first', NEW));
  const [said] = await r.send('ok', r.line('second', NEW));
  assert.equal(said.seq, BigInt(2));
  assert.equal(r.box.length, 2, 'both left in their own call');
  assert.deepEqual(await r.deliver(), ['first', 'second']);
});

for (const [name, fates] of [
  ['stored and the answer lost, then "too many requests"', ['lost', 'busy']],
  ['stored and the answer lost, then no request at all', ['lost', 'stay']],
  ['stored, and the relay says "too many requests"', ['storedBusy']],
  ['"too many requests" once, then no request at all', ['busy', 'stay']],
] as [string, Fate[]][]) {
  test(`C3 ${name}: the old number may be used, so the new state gets its own and arrives last`, async () => {
    const r = await rig();
    await r.send(fates[0], r.line('old'));
    for (const f of fates.slice(1)) { r.s.fate = f; r.t.now += 2 * HOUR; await r.a.tick(r.t.now); }
    assert.equal(r.uploads.length, fates.length, 'control: every try happened');
    assert.deepEqual(await r.waits(), []);
    const [said] = await r.send('ok', r.line('hidden', NEW));
    assert.equal(said.seq, BigInt(2));
    assert.equal((await r.deliver()).at(-1), 'hidden');
  });
}

test('C4 the app stops during the first upload: the next start can\'t know whether it left, so the new state gets its own number', async () => {
  const r = await rig();
  r.s.fate = 'lost';
  r.s.hold = new Promise(() => {});
  void r.a.sendEach([r.line('old')]);
  while (r.uploads.length === 0) await new Promise((next) => setImmediate(next));
  const again = r.phone();
  r.s.fate = 'stay';
  r.t.now += 2 * HOUR;
  await again.tick(r.t.now);
  assert.equal(r.uploads.length, 2, 'control: the new start tried it again');
  assert.deepEqual(await r.waits(), []);
  r.s.fate = 'ok';
  await again.sendEach([r.line('hidden', NEW)]);
  assert.equal((await r.deliver(again)).at(-1), 'hidden');
});

for (const tab of ['the same carrier', 'another tab'] as const) {
  for (const step of [0, 1, -1]) {
    test(`C5 two uploads of one update overlap (${tab}, the clock moves ${step} ms), the second is stored, the first says it never left: the new state still arrives`, async () => {
      const r = await rig();
      let release = () => {};
      r.s.fate = 'stay';
      r.s.hold = new Promise<void>((done) => { release = done; });
      const first = r.a.sendEach([r.line('old')]);
      while (r.uploads.length === 0) await new Promise((next) => setImmediate(next));
      const st = await r.row();
      st.out[0].dueNow = true; // as after the contact asked for this number
      await r.store.putRow(ROW(B), st, 0);
      const second = tab === 'another tab' ? r.phone() : r.a;
      r.s.fate = 'lost';
      r.t.now += step;
      await second.tick(r.t.now);
      assert.equal(r.box.length, 1, 'control: the second upload stored it');
      release();
      await first;
      assert.deepEqual(await r.waits(), [], 'it is not marked as never left');
      await r.send('ok', r.line('hidden', NEW));
      assert.equal((await r.deliver()).at(-1), 'hidden');
    });
  }
}

test('C6 three wait and the new set needs one place: the two before it say nothing, the set is last', async () => {
  const r = await rig();
  await r.send('stay', r.line('one'), r.line('two'), r.line('three'));
  assert.deepEqual(await r.waits(), [1, 2, 3], 'control');
  const [said] = await r.send('ok', r.line('new', NEW));
  assert.equal(said.seq, BigInt(3));
  assert.deepEqual(await r.deliver(), ['filler', 'filler', 'new']);
});

test('C7 a set of three into two places: all three arrive, in order, and none leaves before the ones in front of it', async () => {
  const r = await rig();
  await r.send('stay', r.line('one'), r.line('two'));
  const said = await r.send('ok', r.line('a', NEW), r.line('b', NEW), r.line('c', NEW));
  assert.deepEqual(said.map((x) => x.seq), [BigInt(1), BigInt(2), BigInt(3)]);
  assert.deepEqual(await r.waits(), [1, 2, 3], 'they wait together');
  assert.deepEqual(await r.deliver(), ['a', 'b', 'c']);
});

test('C8 a set of three recorded before the two phones have met: three updates, not one', async () => {
  const r = await rig();
  await r.store.putRow(ROW(B), { ...linked(EA, EB), opened: false, recvEpoch: null }, Infinity);
  const said = await r.send('ok', r.line('a', NEW), r.line('b', NEW), r.line('c', NEW));
  assert.deepEqual(said.map((x) => x.seq), [BigInt(1), BigInt(2), BigInt(3)]);
  assert.deepEqual((await r.waits()), [1, 2, 3]);
  const again = await r.send('ok', r.line('d', NEW));
  assert.equal(again[0].seq, BigInt(3), 'and the next set takes the last place');
  assert.equal((await r.row()).out.filter((e) => e.seq !== 'marker').length, 3);
});

test('C9 another feature\'s letter between two waiting ones keeps its number and its body', async () => {
  const r = await rig();
  await r.send('stay', r.line('one'), { peer: B, kind: 'letter', feature: 'know', body: enc('table') }, r.line('three'));
  await r.send('ok', r.line('new', NEW));
  assert.deepEqual(await r.deliver(), ['filler', 'table', 'new']);
});

test('C10 a later letter of the same feature has left: the set doesn\'t take a place before it', async () => {
  const r = await rig();
  await r.send('stay', r.line('old'));
  const [ask] = await r.send('ok', r.line('ask'));
  assert.equal(ask.seq, BigInt(2));
  assert.deepEqual(await r.waits(), [1], 'control: the old one still waits, the later one left');
  const [said] = await r.send('ok', r.line('new', NEW));
  assert.equal(said.seq, BigInt(3));
  assert.deepEqual(await r.deliver(), ['filler', 'ask', 'new']);
});

test('C11 a letter that is only said once is never replaced', async () => {
  const r = await rig();
  await r.send('stay', r.line('ask'));
  await r.send('ok', r.line('new', NEW));
  assert.deepEqual(await r.deliver(), ['ask', 'new']);
});

test('C12 without the question, or when it throws, nothing is replaced', async () => {
  for (const replaceable of [undefined, () => { throw new Error('unreadable'); }]) {
    const r = await rig({ replaceable });
    await r.send('stay', r.line('old'));
    await r.send('ok', r.line('new', NEW));
    assert.deepEqual(await r.deliver(), ['old', 'new']);
  }
});

test('C13 a cut leaves at once and first, nothing is handed over after it, and what waited says nothing', async () => {
  const r = await rig();
  await r.send('stay', r.line('old'), { peer: B, kind: 'letter', feature: 'know', body: enc('table') });
  const before = (await r.row()).out[0].inner;
  await r.send('ok', r.line('cut', { cut: true, breakKind: true }));
  assert.equal(r.box.length, 1, 'the cut alone left in its own call');
  assert.notEqual((await r.row()).out.find((e) => e.seq === '1')!.inner, before, 'the waiting line letter is a stand-in now');
  assert.deepEqual(await r.deliver(), ['cut']);
});

test('C14 a cut and other letters in one call: the cut is the first cell of the upload', async () => {
  const r = await rig();
  await r.send('ok', r.line('new', NEW), { peer: B, kind: 'letter', feature: 'know', body: enc('table') }, r.line('cut', { cut: true }));
  assert.deepEqual(r.uploads[0], [0, 2, 1]);
});

test('C15 what replaces a break is a break', async () => {
  const r = await rig();
  await r.send('stay', r.line('old', { breakKind: true }), r.line('older'));
  await r.send('ok', r.line('a', NEW), r.line('b', NEW), r.line('c', NEW));
  assert.deepEqual((await r.row()).out.map((e) => e.breakKind), [true, true, true]);
});

test('C16 a small change behind a waiting letter says so; one with nothing waiting doesn\'t', async () => {
  const r = await rig();
  assert.equal((await r.send('ok', r.line('delta')))[0].behind, undefined);
  await r.send('stay', r.line('delta'));
  assert.equal((await r.send('stay', r.line('delta')))[0].behind, true);
});

test('C18 the answer says whether the update still waits when the call ends', async () => {
  const r = await rig();
  assert.equal((await r.send('ok', r.line('a')))[0].waits, undefined, 'taken');
  assert.equal((await r.send('lost', r.line('b')))[0].waits, undefined, 'no answer');
  assert.equal((await r.send('busy', r.line('c')))[0].waits, undefined, '"too many requests"');
  assert.equal((await r.send('stay', r.line('d')))[0].waits, true, 'no request went out');
  assert.equal((await r.send('ok', r.line('e', NEW)))[0].waits, true, 'it took a waiting place');
});

test('C19 what never left goes at the time the transport named; what may have left waits its minute', async () => {
  for (const [fate, left] of [['stay', 1], ['busy', 0]] as [Fate, number][]) {
    const r = await rig();
    await r.send(fate, r.line('x'));
    const st = await r.row();
    st.out[0].holdUntil = T0 + 10_000; // the window opens in ten seconds
    await r.store.putRow(ROW(B), st, 0);
    r.s.fate = 'ok';
    r.t.now += 9_999;
    await r.a.tick(r.t.now);
    assert.equal(r.box.length, 0, `${fate}: not before`);
    r.t.now += 1;
    await r.a.tick(r.t.now);
    assert.equal(r.box.length, left, fate);
  }
});

test('C17 the time stored with a seal is up to a second early and never a whole millisecond', async () => {
  const r = await rig();
  r.s.hold = new Promise(() => {});
  void r.a.sendEach([r.line('x')]);
  while (r.uploads.length === 0) await new Promise((next) => setImmediate(next));
  const at = (await r.row()).out[0].lastDepositAt;
  assert.ok(at < T0 && at > T0 - 1000 && !Number.isInteger(at), String(at));
});
