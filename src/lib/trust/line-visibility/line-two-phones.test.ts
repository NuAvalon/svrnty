// Two or more phones over REAL carriers, joined only by wireLineVisibility: nothing is handed over by hand. The line letters share their
// numbers with every other feature's, an ask for a full set is answered to the one who asked, and a letter whose work failed comes again.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { CarrierOutgoing, UpdateCarrier } from '../../carrier/update-carrier';
import { A, B, C, D, world } from '../../carrier/update-carrier-test-kit';
import type { LitBond, PublisherPersistedState } from './types';
import { decodeLineCell, encodeLineCell, encodeLineCells, RESYNC_WINDOW_MS, type LineCellPayload } from './wire';
import { wireLineVisibility } from './wiring';

const MIN = 60_000;
const cell = (over: Partial<LineCellPayload>) => encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, ...over });
const ASK = () => cell({ kind: 'resync-req' });
const CUT = () => encodeLineCells({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true })[0];

function rig() {
  const w = world();
  const t = { now: 2_000_000_000_000 };
  const books = new Map<string, string[]>([[A, [B, C, D]], [B, [A]], [C, [A]], [D, [A]]]);
  const phone = (me: string, bonds?: LitBond[]) => {
    const raw = w.phone(me, () => t.now);
    const sent: CarrierOutgoing[] = [];
    const f = { failStore: 0, failSend: 0, hold: null as Promise<void> | null, listCalls: 0, listHold: null as { call: number; until: Promise<void> } | null, saved: null as PublisherPersistedState | null };
    const blocked = new Set<string>();
    const carrier: UpdateCarrier = {
      ...raw,
      send: (o) => { sent.push(o); return raw.send(o); },
      sendEach: async (outs, ...rest) => {
        if (f.failSend > 0) { f.failSend -= 1; throw new Error('the batch could not be recorded'); }
        const hold = f.hold; f.hold = null;
        if (hold) await hold;
        sent.push(...outs);
        return raw.sendEach(outs, ...rest);
      },
    };
    const wire = () => wireLineVisibility({
      myFp: me, carrier, isLinked: async () => true, nowMs: () => t.now,
      getBookContacts: () => books.get(me)!.map((fingerprint) => ({ fingerprint, mutualTrust: true, blocked: blocked.has(fingerprint) })),
      stateStore: {
        async load() { return f.saved; },
        async save(s) { if (f.failStore > 0) { f.failStore -= 1; throw new Error('the store failed'); } f.saved = structuredClone(s); },
      },
      ...(bonds ? { bonds: { listLit: async () => {
        f.listCalls += 1;
        if (f.listHold && f.listCalls === f.listHold.call) { const { until } = f.listHold; f.listHold = null; await until; }
        return bonds;
      }, bumpE: async () => 1, onChange: () => {} } } : {}),
    });
    raw.onDeliver('know', async () => {});
    return { raw, sent, f, blocked, wired: wire(), restart() { this.wired = wire(); } };
  };
  const all = [A, B, C, D];
  const settle = async () => { for (let i = 0; i < 4; i++) for (const x of all) for (const y of all) if (x !== y) await w.fetch(x, y, t.now); };
  /** Time passes: every phone gets its ticks, so what a handler threw on is handed over again. */
  const later = async (ms: number, carriers: UpdateCarrier[]) => { for (let i = 0; i < 5; i++) { t.now += ms / 5; for (const c of carriers) await c.tick(t.now); await settle(); } };
  return { w, t, phone, settle, later };
}
const line = (sent: CarrierOutgoing[], from = 0) => sent.slice(from).filter((o) => o.feature === 'line').map((o) => ({ peer: o.peer, ...decodeLineCell(o.body) }));
const asks = (sent: CarrierOutgoing[], from = 0) => line(sent, from).filter((c) => c.kind === 'resync-req').length;

const within = async (p: Promise<unknown>, ms: number) => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<string>((f) => { timer = setTimeout(() => f('HANGS'), ms); });
  const said = await Promise.race([p.then(() => 'done', (e) => `threw ${(e as Error).message}`), late]);
  clearTimeout(timer);
  return said;
};
/** Waits for a state, not for a time: a busy machine is slower. When it never comes, the assertion after it says so. */
const until = async (there: () => boolean) => { for (let i = 0; i < 2000 && !there(); i++) await new Promise((done) => setTimeout(done, 5)); };

test('T1 another feature\'s letters between line letters: nobody asks for a full set', async () => {
  const r = rig(); const a = r.phone(A), others = [r.phone(B), r.phone(C), r.phone(D)];
  await a.wired.publisher.publish(); await r.settle();
  for (let i = 0; i < 5; i++) {
    await a.raw.send({ peer: B, kind: 'letter', feature: 'know', body: new Uint8Array(100).fill(i) });
    const mark = a.sent.length;
    await a.wired.publisher.publish(); await r.settle();
    assert.equal(line(a.sent, mark).length, 3, 'one letter per contact and no answer to an ask');
  }
  assert.equal(others.reduce((n, p) => n + asks(p.sent), 0), 0);
});

test('T5 a friend whose app was restarted asks once and gets a full set; nobody else gets a letter, and their next delta stands on the same class id', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B), c = r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  await a.wired.publisher.publish(); await r.settle();
  const before = line(a.sent).filter((x) => x.peer === C).at(-1)!;
  assert.equal(before.kind, 'delta', 'control: C is up to date');
  b.restart();
  let mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  assert.equal(asks(b.sent), 1, 'the first delta after the restart asks');
  const answer = line(a.sent, mark + 3);
  assert.deepEqual(answer.map((x) => [x.peer, x.kind]), [[B, 'full-chunk']], 'the answer goes to B alone');
  mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  const next = line(a.sent, mark);
  assert.deepEqual(next.map((x) => [x.peer, x.kind]), [[B, 'delta'], [C, 'delta'], [D, 'delta']]);
  assert.equal(next[1].classId, before.classId, 'C\'s delta names the class id C knows');
  assert.equal(next[1].fullEpoch, before.fullEpoch);
  assert.equal(asks(b.sent) + asks(c.sent), 1, 'and nobody asks again');
});

test('T6 fifty asks from one friend: one full set in the window, the others nothing; the next publish and the next window answer again', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  let mark = a.sent.length;
  for (let i = 0; i < 50; i++) await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() });
  await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[B, 'full-chunk']]);
  mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[B, 'full-chunk'], [C, 'delta'], [D, 'delta']], 'an ask inside the window is not lost');
  r.t.now += RESYNC_WINDOW_MS;
  mark = a.sent.length;
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[B, 'full-chunk']], 'a new window, a new answer');
});

test('T12 somebody blocked who asks gets nothing; an excluded contact who asks gets the filler they always get', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B), c = r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  a.blocked.add(B); await a.wired.publisher.onRemoveOrBlock(B);
  a.wired.settings.setExcluded(C, true);
  let mark = a.sent.length;
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); await r.settle();
  assert.deepEqual(line(a.sent, mark), [], 'nothing for somebody blocked, and nothing for the others');
  mark = a.sent.length;
  await c.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[C, 'filler']]);
});

const bond = (): LitBond => ({ peer: B, kAB: new Uint8Array(32).fill(3), g: 1, e: 0, litStamp: new Uint8Array(9), trialOptIn: false });
const kinds: Array<[string, () => Uint8Array, boolean, (s: PublisherPersistedState | null) => boolean]> = [
  ['a cut', CUT, true, (s) => s?.cutPeers.includes(B) === true],
  ['an epoch bump', () => cell({ eBumps: [{ peer: A, e: 5 }] }), false, (s) => s?.adoptedE[B] === 5],
  ['a trust confirm', () => cell({ levelConfirms: [{ peer: A, level: 'trust-trust' }] }), false, (s) => s?.peerConfirmedTrustTrust.includes(B) === true],
];
for (const [name, body, cut, stored] of kinds) test(`T9 ${name} whose store fails once and whose publish fails once: it comes again, is stored, and the others are published to`, async () => {
  const r = rig(); const a = r.phone(A, [bond()]), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  const mark = a.sent.length;
  a.f.failStore = 1; a.f.failSend = 1;
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: body(), ...(cut ? { cut: true } : {}) }); await r.settle();
  assert.equal(a.f.failStore, 0, 'control: the store failed once');
  assert.equal(stored(a.f.saved), false, 'control: not stored at the first try');
  await r.later(60 * MIN, [a.raw]);
  assert.equal(a.f.failSend, 0, 'control: the publish failed once');
  assert.equal(stored(a.f.saved), true, 'stored in the end');
  const got = line(a.sent, mark);
  assert.deepEqual([...new Set(got.filter((x) => x.peer !== B).map((x) => x.peer))].sort(), [C, D], 'and the others were published to');
  assert.equal(got.filter((x) => x.peer === C).length, 1, 'once');
  assert.notEqual(a.f.saved?.publishOwed, true, 'nothing is owed any more');
});

test('T11 an ask counts for one window: more deltas in it ask nothing, the first one after it asks again, and a filler or a full set doesn\'t open it early', async () => {
  const r = rig(); const b = r.phone(B); let seq = 0;
  const give = async (body: Uint8Array) => { seq += 1; await b.wired.viewer.handleIncoming({ peer: A, era: 1, seq: BigInt(seq), g: 0, feature: 'line', body }); };
  await give(cell({ fullEpoch: 2 })); await give(cell({ fullEpoch: 2 }));
  assert.equal(asks(b.sent), 1);
  await give(cell({ kind: 'full-chunk', fullEpoch: 3 })); await give(cell({ fullEpoch: 4 })); await give(cell({ kind: 'filler' })); await give(cell({ fullEpoch: 5 }));
  assert.equal(asks(b.sent), 1, 'whatever the sender does');
  r.t.now += RESYNC_WINDOW_MS;
  await give(cell({ fullEpoch: 5 }));
  assert.equal(asks(b.sent), 2, 'the ask or its answer may have been lost');
});

test('T2 no delta is drawn on lines it doesn\'t belong to: after a new era, after a filler and after a set only begun, the next delta asks', async () => {
  const r = rig();
  const begun = encodeLineCells({ v: 2, kind: 'full-chunk', classId: 'ab'.repeat(16), fullEpoch: 1, chunkIndex: 0, chunkCount: 1,
    adds: Array.from({ length: 90 }, (_, i) => ({ slot: new Uint8Array(24).fill(i), litStamp: new Uint8Array(9), trialOptIn: false })) });
  assert.ok(begun.length > 1, 'control: the set spans several letters');
  const cases: Array<[string, Array<[number, Uint8Array]>]> = [
    ['new era', [[2, cell({ fullEpoch: 5 })]]],
    ['filler', [[1, cell({ kind: 'filler' })], [1, cell({ fullEpoch: 5 })]]],
    ['the sender started again at set 1 and only part of it came', [[1, begun[0]], [1, cell({ fullEpoch: 1 })]]],
  ];
  for (const [name, then] of cases) {
    const v = r.phone(B); let seq = 0;
    const give = (era: number, body: Uint8Array) => { seq += 1; return v.wired.viewer.handleIncoming({ peer: A, era, seq: BigInt(seq), g: 0, feature: 'line', body }); };
    await give(1, cell({ kind: 'full-chunk', fullEpoch: 5 })); await give(1, cell({ fullEpoch: 5 }));
    assert.equal(asks(v.sent), 0, `${name}, control: a delta of the held set asks nothing`);
    for (const [era, body] of then) await give(era, body);
    assert.equal(asks(v.sent), 1, name);
  }
});

test('T13 an ask that comes while a publish is still going: the answer isn\'t undone by it, and the asker\'s next delta stands on the set they got', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  let go = () => {}; a.f.hold = new Promise<void>((done) => { go = done; });
  const slow = a.wired.publisher.publish();
  await until(() => a.f.hold === null);
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() });
  const settling = r.settle();
  assert.equal(await within(settling, 10_000), 'done', 'control: the ask has come in, its handler doesn\'t wait');
  go(); await slow; await settling; await r.settle();
  const full = line(a.sent).filter((x) => x.peer === B && x.kind === 'full-chunk').at(-1)!;
  assert.ok(full.fullEpoch > 1, 'control: the ask was answered');
  await a.wired.publisher.publish(); await r.settle();
  const last = line(a.sent).filter((x) => x.peer === B).at(-1)!;
  assert.ok(last.kind === 'full-chunk' || last.fullEpoch === full.fullEpoch, `B holds set ${full.fullEpoch}, the next letter is a ${last.kind} of set ${last.fullEpoch}`);
});

test('T14 an ask inside the window that comes while a publish is still going is remembered past it: the next publish sends that contact a full set', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); await r.settle();
  assert.equal(line(a.sent).at(-1)!.kind, 'full-chunk', 'control: the first ask was answered, the window is open');
  let go = () => {}; a.f.hold = new Promise<void>((done) => { go = done; });
  const slow = a.wired.publisher.publish();
  await until(() => a.f.hold === null);
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); const settling = r.settle();
  assert.equal(await within(settling, 10_000), 'done', 'control: the ask has come in, its handler doesn\'t wait');
  go(); await slow; await settling; await r.settle();
  const mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[B, 'full-chunk'], [C, 'delta'], [D, 'delta']]);
});

/** Small batches and a long limit: a lock never ends, a busy machine does. */
const inBatches = async (jobs: number[], once: (offset: number) => Promise<string>) => {
  const said = new Set<string>();
  for (let i = 0; i < jobs.length && ![...said].some((x) => x.includes('HANGS')); i += 6) {
    for (const x of await Promise.all(jobs.slice(i, i + 6).map(once))) said.add(x);
  }
  return [...said];
};
const due = [['an ask', ASK, false], ['a cut', CUT, true]] as const;
for (const [name, body, cut] of due) for (const [other, body2, cut2] of [['nothing', null, false], ...due] as const) test(`T15 ${name} due again from one friend and ${other} from another, while a tick and a publish run together: nobody waits for good, and a Block still gets out`, async () => {
  const once = async (offset: number) => {
    const r = rig(); const a = r.phone(A), b = r.phone(B), c = r.phone(C); r.phone(D);
    await a.wired.publisher.publish(); await r.settle();
    for (const [from, letter, isCut] of [[b, body, cut], [c, body2, cut2]] as const) {
      if (letter === null) continue;
      a.f.failSend = 1;
      await from.raw.send({ peer: A, kind: 'letter', feature: 'line', body: letter(), ...(isCut ? { cut: true } : {}) }); await r.settle();
      assert.equal(a.f.failSend, 0, 'control: the letter\'s publish failed, so it is due again');
    }
    r.t.now += 60 * MIN;
    const tick = a.raw.tick(r.t.now); for (let i = 0; i < offset; i++) await Promise.resolve();
    const said = [await within(a.wired.publisher.publish(), 10_000), await within(tick, 10_000)];
    const mark = a.sent.length;
    said.push(await within(a.wired.publisher.onRemoveOrBlock(D), 10_000));
    return `${said.join(' ')}, cut to D: ${line(a.sent, mark).some((x) => x.peer === D && x.cut === true)}`;
  };
  assert.deepEqual(await inBatches(Array.from({ length: 60 }, (_, i) => i * 3), once), ['done done done, cut to D: true']);
});

test('T16 a cut that comes while a publish is going, and whose own publish then fails: the letter doesn\'t come again, the next publish of any kind makes it', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  let go = () => {}; a.f.hold = new Promise<void>((done) => { go = done; });
  const slow = a.wired.publisher.publish();
  await until(() => a.f.hold === null);
  a.f.failSend = 1;
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: CUT(), cut: true }); await r.settle();
  assert.equal(a.f.saved?.publishOwed, true, 'control: stored and owed while the other publish is going');
  go(); await slow; await until(() => a.f.failSend === 0);
  assert.equal(a.f.failSend, 0, 'control: its own publish failed');
  assert.equal(a.f.saved?.publishOwed, true, 'still owed');
  const mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  assert.deepEqual(line(a.sent, mark).filter((x) => x.peer !== B).map((x) => [x.peer, x.kind]), [[C, 'full-chunk'], [D, 'full-chunk']], 'a full set, as the cut calls for');
  assert.ok(a.sent.slice(mark).filter((o) => o.peer !== B).every((o) => o.breakKind === true), 'with the break mark');
  assert.equal(a.f.saved?.publishOwed, false);
});

test('T17 a second cut that comes while the first one\'s publish is being sent is not taken as done with it', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); const d = r.phone(D);
  const held = () => until(() => a.f.hold === null);
  const gate = () => { let open = () => {}; a.f.hold = new Promise<void>((done) => { open = done; }); return () => open(); };
  await a.wired.publisher.publish(); await r.settle();
  const go1 = gate(); const slow = a.wired.publisher.publish(); await held();
  const go2 = gate();
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: CUT(), cut: true }); await r.settle();
  go1(); await slow; await held();
  await d.raw.send({ peer: A, kind: 'letter', feature: 'line', body: CUT(), cut: true }); await r.settle();
  const mark = a.sent.length;
  go2(); await until(() => a.f.saved?.publishOwed === false); await r.settle();
  const toC = a.sent.slice(mark).filter((o) => o.peer === C);
  assert.deepEqual(toC.map((o) => [decodeLineCell(o.body).kind, o.breakKind]), [['full-chunk', true], ['full-chunk', true]], 'one for each cut');
  assert.equal(a.f.saved?.publishOwed, false);
});

test('T18 an ask that comes while a publish is going, and whose answer then fails: it is kept, and the next publish of any kind answers it', async () => {
  const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); r.phone(D);
  await a.wired.publisher.publish(); await r.settle();
  let go = () => {}; a.f.hold = new Promise<void>((done) => { go = done; });
  const slow = a.wired.publisher.publish();
  await until(() => a.f.hold === null);
  a.f.failSend = 1;
  await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: ASK() }); await r.settle();
  go(); await slow; await until(() => a.f.failSend === 0);
  assert.equal(a.f.failSend, 0, 'control: the answer failed');
  const mark = a.sent.length;
  await a.wired.publisher.publish(); await r.settle();
  assert.deepEqual(line(a.sent, mark).map((x) => [x.peer, x.kind]), [[B, 'full-chunk'], [C, 'delta'], [D, 'delta']]);
});

test('T19 plain letters from one friend while a change is owed and a publish is going cost nobody a letter more', async () => {
  const toC = async (n: number) => {
    const r = rig(); const a = r.phone(A), b = r.phone(B); r.phone(C); const d = r.phone(D);
    await a.wired.publisher.publish(); await r.settle();
    let go = () => {}; a.f.hold = new Promise<void>((done) => { go = done; });
    const mark = a.sent.length;
    const slow = a.wired.publisher.publish();
    await until(() => a.f.hold === null);
    await d.raw.send({ peer: A, kind: 'letter', feature: 'line', body: CUT(), cut: true }); await r.settle();
    assert.equal(a.f.saved?.publishOwed, true, 'control: owed while the other publish is going');
    for (let i = 0; i < n; i++) await b.raw.send({ peer: A, kind: 'letter', feature: 'line', body: cell({ kind: 'filler' }) });
    await r.settle();
    go(); await slow; await a.wired.publisher.publish(); await r.settle(); // the last one stands behind everything the letters left
    assert.equal(a.f.saved?.publishOwed, false, 'control: done with');
    return line(a.sent, mark).filter((x) => x.peer === C).length;
  };
  assert.deepEqual([await toC(0), await toC(5), await toC(20)], [3, 3, 3]);
});

for (const wait of [1, 2]) for (const storeFails of [false, true]) test(`T20 a cut with a bump in it comes while another cut's publish is being sent, and that publish ends in its wait ${wait}${storeFails ? ', and then the store fails once' : ''}: the cut is still published in full`, async () => {
  const lit = (peer: string, n: number): LitBond => ({ ...bond(), peer, kAB: new Uint8Array(32).fill(n) });
  const r = rig(); const a = r.phone(A, [lit(B, 3), lit(C, 4)]); r.phone(B); const c = r.phone(C), d = r.phone(D);
  const held = () => until(() => a.f.hold === null);
  const gate = () => { let open = () => {}; const until = new Promise<void>((done) => { open = done; }); return { until, open: () => open() }; };
  await a.wired.publisher.publish(); await r.settle();
  const first = gate(); a.f.hold = first.until; const slow = a.wired.publisher.publish(); await held();
  const second = gate(); a.f.hold = second.until;
  await d.raw.send({ peer: A, kind: 'letter', feature: 'line', body: CUT(), cut: true }); await r.settle();
  first.open(); await slow; await held();
  const list = gate(); a.f.listCalls = 0; a.f.listHold = { call: wait, until: list.until };
  const both = encodeLineCells({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true, eBumps: [{ peer: A, e: 5 }] })[0];
  await c.raw.send({ peer: A, kind: 'letter', feature: 'line', body: both, cut: true });
  const settling = r.settle(); await until(() => a.f.listHold === null);
  assert.equal(a.f.listHold, null, 'control: its handler waits');
  second.open(); await until(() => a.f.saved?.publishOwed === false);
  assert.equal(a.f.saved?.publishOwed, false, 'control: that publish has ended');
  if (storeFails) a.f.failStore = 1;
  const mark = a.sent.length;
  const done = () => until(() => a.f.saved?.cutPeers.includes(C) === true && a.f.saved.publishOwed === false);
  list.open(); await settling;
  if (storeFails) {
    assert.equal(a.f.failStore, 0, 'control: the store failed');
    assert.equal(a.f.saved?.cutPeers.includes(C), false, 'not stored as cut with nothing owed');
    await r.later(60 * MIN, [a.raw]);
  }
  await done(); await r.settle();
  const toB = a.sent.slice(mark).filter((o) => o.peer === B).map((o) => { const x = decodeLineCell(o.body); return [x.kind, o.breakKind === true, x.eBumps?.length ?? 0]; });
  assert.deepEqual(toB, [['full-chunk', true, 1]]);
  assert.equal(a.f.saved?.cutPeers.includes(C), true);
  assert.equal(a.f.saved?.publishOwed, false);
});
