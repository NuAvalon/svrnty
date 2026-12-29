// The line publisher over the REAL carrier (memory store, a transport stub that takes every cell). The other publisher tests use
// carriers that take everything, so they could not see that a line cell did not fit its size class, that one contact who can't be
// sent to stopped everybody's letters, or that the ended person's cell was not a cut.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { CarrierRowUnreadableError, carrierRowId, createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierOutgoing, type PeerState, type SendOutcome } from '../../carrier/update-carrier';
import { pairKeyId } from '../../carrier/update-seal';
import { createVisibilitySettings } from './settings';
import { decodeLineCell, encodeLineCell } from './wire';
import { wireLineVisibility } from './wiring';

const PAIR = new Uint8Array(32).fill(9);
const ME = 'a1'.repeat(32);
const peerN = (i: number) => (i + 1).toString(16).padStart(4, '0').padStart(64, 'c');
const ROW = (peer: string) => carrierRowId(peer, pairKeyId(PAIR));
const linkedRow = (): PeerState => ({
  nextSeq: '1', myEpoch: 'e1'.repeat(16), rowSecret: '5c'.repeat(16), opened: true, recvEpoch: 'e2'.repeat(16), takes: 1, era: 1, ackSeq: '0',
  peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false,
});

class StateStore {
  saved: unknown = null;
  constructor(private readonly log: string[] = []) {}
  async load() { return this.saved as never; }
  async save(s: unknown) { this.saved = s; this.log.push('save ' + JSON.stringify((s as { cutOwed?: string[] }).cutOwed ?? [])); }
}

async function phone(opts: { linked: number; book?: string[]; noKey?: Set<string>; litBonds?: boolean; gOf?: (peer: string) => Promise<number>; answer?: (outs: CarrierOutgoing[], a: SendOutcome[]) => SendOutcome[] }) {
  const t = { now: 2_000_000_000_000 }; // a real date, so a stamp lit 15 days ago is a positive time
  const linked = Array.from({ length: opts.linked }, (_, i) => peerN(i));
  const deposits: { peer: string; bytes: number }[] = [];
  const store = memoryCarrierStore();
  for (const p of linked) await store.putRow(ROW(p), linkedRow(), Infinity);
  const carrier = createUpdateCarrier({
    me: ME,
    keys: async (peer) => (opts.noKey?.has(peer) ? null : { current: { key: PAIR, passId: 'p1' }, others: [] }),
    transport: {
      async depositBatch(cells) {
        for (const x of cells) deposits.push({ peer: x.peer, bytes: x.sealed.length });
        return cells.map((x) => ({ peer: x.peer, mailboxAck: true }));
      },
      storedSize: (n: number) => n + 100,
    },
    store, device: memoryDeviceStore(), gOf: opts.gOf ?? (async () => 0), now: () => t.now, mono: () => t.now,
  });
  const handed: CarrierOutgoing[][] = [];
  const log: string[] = [];
  const spy = {
    ...carrier,
    sendBatch: (outs: CarrierOutgoing[]) => { handed.push(outs); return carrier.sendBatch(outs); },
    sendEach: async (outs: CarrierOutgoing[], ...rest: unknown[]) => {
      handed.push(outs);
      log.push('send');
      const a = await (carrier.sendEach as (...x: unknown[]) => ReturnType<typeof carrier.sendEach>)(outs, ...rest);
      return opts.answer ? opts.answer(outs, a) : a;
    },
  };
  const book = [...linked, ...(opts.book ?? [])];
  const blocked = new Set<string>(); // the app marks a contact blocked in its book at a Block; the rig does the same
  const state = new StateStore(log);
  // Lit bonds with every linked contact (stamp: version 1, lit 15 days ago), so a full set holds many items and spans cells.
  const stamp = () => { const b = new Uint8Array(9); b[0] = 1; new DataView(b.buffer).setBigUint64(1, BigInt(t.now - 15 * 86_400_000), false); return b; };
  const lit = opts.litBonds ? linked.map((peer, i) => ({ peer, kAB: new Uint8Array(32).fill(i + 1), g: 1, e: 0, litStamp: stamp(), trialOptIn: false })) : [];
  const wired = wireLineVisibility({
    myFp: ME, carrier: spy, getBookContacts: () => book.map((fingerprint) => ({ fingerprint, mutualTrust: true, blocked: blocked.has(fingerprint) })),
    isLinked: async () => true, stateStore: state as never, nowMs: () => t.now,
    ...(opts.litBonds ? {
      bonds: { listLit: async () => lit, bumpE: async () => 1, onChange: () => {} },
      verifyLitStamp: (b: Uint8Array) => (b.length === 9 && b[0] === 1 ? { valid: true as const, litAtMs: Number(new DataView(b.buffer, b.byteOffset, 9).getBigUint64(1, false)) } : { valid: false as const }),
      consentRecordedFor: () => true,
      // The default level is private, which shows no bond at all: the owner chose know-trust here.
      settings: (() => { const st = createVisibilitySettings(); st.setDefaultTrustLevel('know-trust'); return st; })(),
    } : {}),
  });
  const block = wired.publisher.onRemoveOrBlock.bind(wired.publisher);
  const publisher = Object.assign(wired.publisher, { onRemoveOrBlock: (peer: string) => { blocked.add(peer); return block(peer); } });
  return { t, linked, deposits, store, carrier, publisher, viewer: wired.viewer, handed, state, log, blocked };
}

const peersOf = (d: { peer: string }[]) => [...new Set(d.map((x) => x.peer))].sort();
const kindOf = (outs: CarrierOutgoing[], peer: string) => decodeLineCell(outs.find((o) => o.peer === peer)!.body).kind;

test('R1 a publish and a Block reach the relay over the real carrier, every line cell in the letter class', async () => {
  const p = await phone({ linked: 3 });
  await p.publisher.publish();
  assert.deepEqual(peersOf(p.deposits), [...p.linked].sort(), 'the publish reached every contact');
  const mark = p.deposits.length;
  await p.publisher.onRemoveOrBlock(p.linked[1]);
  assert.deepEqual(peersOf(p.deposits.slice(mark)), [...p.linked].sort(), 'the Block reached every contact, the ended one included');
  assert.ok(p.handed.flat().every((o) => o.kind === 'letter'), 'every line cell is handed over as a letter');
  assert.ok(p.deposits.every((d) => d.bytes === 1180), 'every sealed line cell is the letter class (1,180)');
});

test('R2 only the ended person\'s cell is a cut', async () => {
  const p = await phone({ linked: 4 });
  await p.publisher.publish();
  await p.publisher.onRemoveOrBlock(p.linked[2]);
  const block = p.handed.at(-1)!;
  assert.deepEqual(block.filter((o) => o.cut === true).map((o) => o.peer), [p.linked[2]], 'the ended person, and nobody else');
  assert.equal(p.handed.slice(0, -1).flat().filter((o) => o.cut === true).length, 0, 'an ordinary publish carries no cut');
});

test('R3 a contact with no key, an ended one and one whose row throws: every linked friend still gets theirs, and each skipped one gets a full set once it can be sent to', async () => {
  const NOKEY = peerN(100), ENDED = peerN(101), BAD = peerN(102);
  const noKey = new Set([NOKEY]);
  const p = await phone({ linked: 3, book: [NOKEY, ENDED, BAD], noKey });
  await p.store.putRow(ROW(ENDED), linkedRow(), Infinity);
  await p.carrier.endPeer(ENDED);
  await p.store.putRow(ROW(BAD), linkedRow(), Infinity);
  const getRow = p.store.getRow.bind(p.store);
  let broken = true;
  p.store.getRow = async (id: string) => {
    if (broken && id === ROW(BAD)) throw new CarrierRowUnreadableError(id);
    return getRow(id);
  };
  await p.publisher.publish();
  assert.deepEqual(peersOf(p.deposits), [...p.linked].sort(), 'the linked friends got theirs; the three skipped got nothing');
  await p.publisher.publish();
  assert.equal(kindOf(p.handed.at(-1)!, p.linked[0]), 'delta', 'control: a delivered friend gets a delta next');
  assert.equal(kindOf(p.handed.at(-1)!, BAD), 'full-chunk', 'a skipped contact is not marked delivered');
  noKey.delete(NOKEY);
  await p.store.putRow(ROW(NOKEY), linkedRow(), Infinity);
  broken = false;
  const mark = p.deposits.length;
  await p.publisher.publish();
  assert.deepEqual(peersOf(p.deposits.slice(mark)), [...p.linked, NOKEY, BAD].sort(), 'both reached once they can be sent to');
  assert.equal(kindOf(p.handed.at(-1)!, NOKEY), 'full-chunk');
  assert.equal(kindOf(p.handed.at(-1)!, BAD), 'full-chunk');
  assert.equal(kindOf(p.handed.at(-1)!, p.linked[0]), 'delta');
});

test('R5 a friend already delivered, then skipped once (its row throws): it is owed a FULL set, not a delta on top of what it missed', async () => {
  const p = await phone({ linked: 2 });
  const [A, B] = p.linked;
  await p.publisher.publish();
  const getRow = p.store.getRow.bind(p.store);
  let broken = true;
  p.store.getRow = async (id: string) => {
    if (broken && id === ROW(B)) throw new CarrierRowUnreadableError(id);
    return getRow(id);
  };
  await p.publisher.publish();
  assert.equal(kindOf(p.handed.at(-1)!, A), 'delta', 'control: A was delivered, so a delta');
  broken = false;
  await p.publisher.publish();
  assert.equal(kindOf(p.handed.at(-1)!, B), 'full-chunk', 'B missed one: a full set');
  assert.equal(kindOf(p.handed.at(-1)!, A), 'delta');
});

test('R6 a cut that was skipped stays owed (stored), goes again WITH the flag once the contact can be sent to, and never as a full set', async () => {
  const p = await phone({ linked: 3 });
  const B = p.linked[1];
  await p.publisher.publish();
  const getRow = p.store.getRow.bind(p.store);
  let broken = true;
  p.store.getRow = async (id: string) => {
    if (broken && id === ROW(B)) throw new CarrierRowUnreadableError(id);
    return getRow(id);
  };
  const told = await p.publisher.onRemoveOrBlock(B);
  assert.deepEqual(told, { cutRecorded: false }, 'the caller hears the cut was not recorded');
  assert.deepEqual((p.state.saved as { cutOwed?: string[] }).cutOwed, [B], 'owed, and stored so a restart keeps it');
  broken = false;
  await p.publisher.publish();
  const again = p.handed.at(-1)!.filter((o) => o.peer === B);
  assert.equal(again.length, 1);
  assert.equal(again[0].cut, true, 'the cut goes again with the flag');
  assert.equal(decodeLineCell(again[0].body).cut, true);
  assert.notEqual(decodeLineCell(again[0].body).kind, 'full-chunk');
  assert.deepEqual((p.state.saved as { cutOwed?: string[] }).cutOwed, [], 'recorded: no longer owed');
  await p.publisher.publish();
  assert.notEqual(p.handed.at(-1)!.find((o) => o.peer === B)?.cut, true, 'once recorded it is not sent again');
});

test('R7 a contact whose full set is two letters and only the second is skipped (the answer is set by the test): not delivered, a full set next', async () => {
  let skipOne: string | null = null;
  const p = await phone({ linked: 120, litBonds: true, answer: (outs, a) => {
    if (!skipOne) return a;
    const mine = outs.map((o, i) => (o.peer === skipOne ? i : -1)).filter((i) => i >= 0);
    return a.map((x, i) => (i === mine[1] ? { peer: x.peer, skipped: 'failed' as const } : x));
  } });
  const X = p.linked[5];
  skipOne = X;
  await p.publisher.publish();
  const xs = p.handed.at(-1)!.filter((o) => o.peer === X);
  assert.ok(xs.length >= 2 && decodeLineCell(xs[0].body).kind === 'full-chunk', `control: X's full set is at least two letters (${xs.length})`);
  skipOne = null;
  await p.publisher.publish();
  assert.equal(kindOf(p.handed.at(-1)!, X), 'full-chunk', 'one item skipped: X is not marked delivered');
  assert.equal(kindOf(p.handed.at(-1)!, p.linked[6]), 'delta', 'control: a friend whose letters were all recorded gets a delta');
});

test('R8 Block, then endPeer, then one more publish: the ended person has the cut and nothing after it; the friends get theirs', async () => {
  const p = await phone({ linked: 3 });
  const [A, B, C] = p.linked;
  await p.publisher.publish();
  assert.deepEqual(await p.publisher.onRemoveOrBlock(B), { cutRecorded: true });
  await p.carrier.endPeer(B);
  const mark = p.deposits.length;
  await p.publisher.publish();
  const after = p.deposits.slice(mark);
  assert.equal(after.filter((d) => d.peer === B).length, 0, 'nothing after the cut');
  assert.deepEqual(peersOf(after), [A, C].sort(), 'the friends got theirs');
});

test('R9 a cut repeated by an ordinary publish keeps its break mark, so the 24-hour resend still covers it', async () => {
  const p = await phone({ linked: 2 });
  const B = p.linked[1];
  await p.publisher.publish();
  const getRow = p.store.getRow.bind(p.store);
  let broken = true;
  p.store.getRow = async (id: string) => {
    if (broken && id === ROW(B)) throw new CarrierRowUnreadableError(id);
    return getRow(id);
  };
  await p.publisher.onRemoveOrBlock(B);
  assert.equal(p.handed.at(-1)!.find((o) => o.peer === B)?.breakKind, true, 'control: the first try has the mark');
  broken = false;
  await p.publisher.publish();
  const again = p.handed.at(-1)!.find((o) => o.peer === B);
  assert.equal(again?.cut, true, 'control: the cut goes again');
  assert.equal(again?.breakKind, true, 'the repeat has the mark too');
});

test('R10 the owed cut is stored BEFORE the carrier is asked to send it, so a stop in between still owes it', async () => {
  const p = await phone({ linked: 2 });
  const B = p.linked[1];
  await p.publisher.publish();
  p.log.length = 0;
  await p.publisher.onRemoveOrBlock(B);
  const stored = p.log.findIndex((x) => x === `save ${JSON.stringify([B])}`);
  const sent = p.log.indexOf('send');
  assert.ok(sent >= 0, 'control: the Block was sent');
  assert.ok(stored >= 0 && stored < sent, `stored first: ${p.log.join(' | ')}`);
});

test('R4 no literal cell length is left in the line-visibility source, and no line-visibility file hands over an update-class cell', () => {
  const dir = __dirname;
  for (const f of readdirSync(dir).filter((n) => /\.ts$/.test(n) && !/\.test\.ts$/.test(n))) {
    assert.doesNotMatch(readFileSync(join(dir, f), 'utf8').replace(/export const LINE_CELL_BYTES = \d+;/, ''), /\b102[24]\b/, `${f} names a cell length outside LINE_CELL_BYTES`);
  }
  for (const f of readdirSync(dir).filter((n) => /\.ts$/.test(n) && !/\.test\.ts$/.test(n))) {
    assert.doesNotMatch(readFileSync(join(dir, f), 'utf8'), /kind: 'update'\s*[,}]|'update' as const/, `${f} hands over an update-class cell`);
  }
});

// Blocked while there was no key, so the cut stays owed; later the same person is paired afresh.
async function blockedWithoutKey(rePaired: boolean) {
  const X = peerN(200); const noKey = new Set([X]);
  const p = await phone({ linked: 2, book: [X], noKey });
  await p.publisher.publish();
  await p.publisher.onRemoveOrBlock(X);
  await p.publisher.publish();
  assert.deepEqual((p.state.saved as { cutOwed?: string[] }).cutOwed, [X], 'the cut is owed while there is no key');
  noKey.delete(X);
  await p.store.putRow(ROW(X), linkedRow(), Infinity);
  if (rePaired) p.blocked.delete(X);
  return { p, X };
}
const cutTo = (p: { handed: CarrierOutgoing[][] }, X: string) => p.handed.at(-1)!.some((o) => o.peer === X && o.cut === true);

test('R11 a person paired afresh after a Block gets no old cut: onRePaired clears the owed cut and the cut mark, stored', async () => {
  const { p, X } = await blockedWithoutKey(true);
  await (p.publisher as unknown as { onRePaired(peer: string): Promise<void> }).onRePaired(X);
  const saved = p.state.saved as { cutOwed?: string[]; cutPeers?: string[] };
  assert.deepEqual([saved.cutOwed ?? [], (saved.cutPeers ?? []).includes(X)], [[], false], 'neither owed nor marked cut, and stored');
  await p.publisher.publish();
  assert.equal(cutTo(p, X), false, 'the new pair is handed no cut');
  assert.equal(decodeLineCell(p.handed.at(-1)!.find((o) => o.peer === X)!.body).kind, 'full-chunk', 'the new pair gets its lines from the start');
});

test('R12 an owed cut does not go to a person the book shows known and linked again; it still goes while the book shows them blocked', async () => {
  const still = await blockedWithoutKey(false);
  await still.p.publisher.publish();
  assert.equal(cutTo(still.p, still.X), true, 'control: still blocked, the owed cut goes once there is a key');
  const back = await blockedWithoutKey(true);
  await back.p.publisher.publish();
  assert.equal(cutTo(back.p, back.X), false, 'known and linked again: no old cut');
});

test('R13 the viewer gets a delta of a set it does not hold and its ask for a full set reaches the relay, over the real carrier', async () => {
  const p = await phone({ linked: 2 }); const X = p.linked[0];
  await p.viewer.handleIncoming({ peer: X, era: 1, seq: BigInt(1), g: 0, feature: 'line', body: encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 2, chunkIndex: 0, chunkCount: 1 }) });
  assert.deepEqual(peersOf(p.deposits), [X], 'the ask for a full set was posted to that friend');
});

test('R14 a full set with one cell skipped is sent again under a NEW epoch and class id, never the old ones', async () => {
  let n = 0, armed = false; const X = peerN(5);
  const p = await phone({ linked: 120, litBonds: true, gOf: async (q) => { if (armed && q === X && ++n === 2) throw new Error('a read failed once'); return 0; } });
  armed = true; await p.publisher.publish(); armed = false;
  const first = p.handed[0].filter((o) => o.peer === X).map((o) => decodeLineCell(o.body));
  assert.ok(first.length > 1 && first[0].kind === 'full-chunk', 'control: the full set spans several letters');
  await p.publisher.publish();
  const again = p.handed[1].filter((o) => o.peer === X).map((o) => decodeLineCell(o.body));
  assert.equal(again[0].kind, 'full-chunk', 'a full set again');
  assert.ok(again[0].fullEpoch > first[0].fullEpoch, `a new epoch (${first[0].fullEpoch} then ${again[0].fullEpoch})`);
  assert.notEqual(again[0].classId, first[0].classId, 'a new class id');
});

test('R15 a contact ended before the Block: the Block says the cut was NOT recorded, and posts nothing to them', async () => {
  const p = await phone({ linked: 2 }); const B = p.linked[1];
  await p.publisher.publish();
  await p.carrier.endPeer(B);
  const mark = p.deposits.length;
  assert.deepEqual(await p.publisher.onRemoveOrBlock(B), { cutRecorded: false });
  assert.equal(p.deposits.slice(mark).filter((d) => d.peer === B).length, 0, 'nothing posted to the ended contact');
});

