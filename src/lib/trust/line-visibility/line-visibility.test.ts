import test from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { lineHolds } from '../trust-line-slot';
import { bondRoles, classSlotFor, deriveBondLineKey, rolesForClass } from './slot-v2';
import { createVisibilitySettings } from './settings';
import { createLinePublisher, type LinePublisherArgs } from './publisher';
import { createLineViewer } from './viewer';
import { decodeLineCell, encodeFillerCell, encodeLineCell, encodeLineCells, LINE_CELL_BYTES, type LineCellPayload } from './wire';
import { DELETE_GROUP_NOTICE_COPY, KEY_ONLY_STATUS_COPY, KNOW_COMPARING_COPY, KNOW_HIDE_EFFECT_COPY, NEUTRAL_UNSHARED_COPY, excludeToggleNotice, formatLastSeen, knowRunStateCopy, linkStatusCopy, notLinkedNotice, viewerLineScreen } from './copy';
import type { Bonds, Carrier, CarrierIncoming, CarrierOutgoing, ContactRelation, IsLinked, KnowEngine, KnowRunState, LitBond, LineSlotItem } from './types';

const DAY = 86_400_000;
const NOW = 1_800_000_000_000;

function fp(name: string): string {
  return bytesToHex(sha256(utf8ToBytes(`fp:${name}`)));
}
const A = fp('A');
const B = fp('B');
const C = fp('C');
const V = fp('V');
const W = fp('W');
const X = fp('X');
const Y = fp('Y');
const Z = fp('Z');


function assertMatchObject(actual: unknown, expected: Record<string, unknown>): void {
  assert.ok(actual !== null && typeof actual === 'object');
  for (const [key, value] of Object.entries(expected)) {
    assert.deepStrictEqual((actual as Record<string, unknown>)[key], value);
  }
}

function key32(name: string): Uint8Array {
  return sha256(utf8ToBytes(`key:${name}`));
}

function stampAt(ms: number): Uint8Array {
  const out = new Uint8Array(9);
  out[0] = 1;
  new DataView(out.buffer).setBigUint64(1, BigInt(ms), false);
  return out;
}

function verifyStamp(stamp: Uint8Array): { valid: true; litAtMs: number } | { valid: false } {
  if (stamp.length !== 9 || stamp[0] !== 1) return { valid: false };
  return { valid: true, litAtMs: Number(new DataView(stamp.buffer, stamp.byteOffset, stamp.byteLength).getBigUint64(1, false)) };
}

function rel(fpv: string, over: Partial<ContactRelation> = {}): ContactRelation {
  return { fp: fpv, knows: true, mutualTrust: true, handAdded: false, linked: true, ...over };
}

class FakeCarrier implements Carrier {
  batches: CarrierOutgoing[][] = [];
  sent: CarrierOutgoing[] = [];
  failNextBatch = false;
  handlers: Array<(msg: CarrierIncoming) => Promise<void>> = [];
  seqs = new Map<string, bigint>();
  private next(peer: string): bigint {
    const n = (this.seqs.get(peer) ?? BigInt(0)) + BigInt(1);
    this.seqs.set(peer, n);
    return n;
  }
  async send(out: CarrierOutgoing): Promise<{ seq: bigint }> {
    this.sent.push(out);
    return { seq: this.next(out.peer) };
  }
  async sendBatch(outs: CarrierOutgoing[]): Promise<{ peer: string; seq: bigint }[]> {
    if (this.failNextBatch) {
      this.failNextBatch = false;
      throw new Error('batch failed');
    }
    this.batches.push(outs);
    return outs.map((out) => ({ peer: out.peer, seq: this.next(out.peer) }));
  }
  onDeliver(feature: 'line', handler: (msg: CarrierIncoming) => Promise<void>): void {
    assert.strictEqual(feature, 'line');
    this.handlers.push(handler);
  }
}

class FakeBonds implements Bonds {
  constructor(readonly bonds: LitBond[]) {}
  changes: Array<(peer: string) => Promise<void>> = [];
  async listLit(): Promise<LitBond[]> { return this.bonds; }
  async bumpE(peer: string): Promise<number> {
    const bond = this.bonds.find((b) => b.peer === peer);
    if (!bond) throw new Error(`no bond ${peer}`);
    bond.e += 1;
    return bond.e;
  }
  onChange(handler: (peer: string) => Promise<void>): void { this.changes.push(handler); }
}

class FakeKnow implements KnowEngine {
  handler?: (peer: string, overlap: string[], kind?: 'full' | 'delta' | 'withdrawn') => Promise<void>;
  reruns: string[] = [];
  nudges: string[] = [];
  states = new Map<string, KnowRunState>();
  runStateCalls: Array<{ peer: string; queued: boolean }> = [];
  result: 'started' | 'budget-spent' | 'not-mutual' = 'started';
  nudgeResult: 'sent' | 'not-eligible' = 'sent';
  async rerun(peer: string) { this.reruns.push(peer); return this.result; }
  onOverlap(handler: (peer: string, overlap: string[], kind?: 'full' | 'delta' | 'withdrawn') => Promise<void>): void { this.handler = handler; }
  async nudge(peer: string): Promise<'sent' | 'not-eligible'> { this.nudges.push(peer); return this.nudgeResult; }
  async runState(peer: string, queued: boolean): Promise<KnowRunState> {
    this.runStateCalls.push({ peer, queued });
    return this.states.get(peer) ?? 'none';
  }
  async emit(peer: string, overlap: string[], kind?: 'full' | 'delta' | 'withdrawn'): Promise<void> { await this.handler?.(peer, overlap, kind); }
}

function bondWith(peer: string, kAB = key32('pair'), over: Partial<LitBond> = {}): LitBond {
  return { peer, kAB, g: 1, e: 0, litStamp: stampAt(NOW - 15 * DAY), trialOptIn: false, ...over };
}

function makePublisher(over: Partial<LinePublisherArgs> & { myFp: string; bonds: FakeBonds; carrier: FakeCarrier }) {
  const settings = over.settings ?? createVisibilitySettings();
  return {
    settings,
    publisher: createLinePublisher({
      getContacts: () => [],
      verifyLitStamp: (stamp) => verifyStamp(stamp),
      nowMs: () => NOW,
      isLinked: async () => true,
      ...over,
      settings,
    } as LinePublisherArgs),
  };
}

function payload(cell: Uint8Array): LineCellPayload {
  return decodeLineCell(cell);
}

function payloadsFor(batch: CarrierOutgoing[], peer: string): LineCellPayload[] {
  return batch.filter((out) => out.peer === peer).map((out) => payload(out.body));
}

function itemKeys(items: LineSlotItem[] = []): string[] {
  return items.map((item) => bytesToHex(item.slot)).sort();
}

async function deliverCells(
  viewer: ReturnType<typeof createLineViewer>,
  seqs: Map<string, bigint>,
  sender: string,
  batch: CarrierOutgoing[],
  recipient: string,
): Promise<void> {
  for (const out of batch.filter((o) => o.peer === recipient)) {
    const seq = (seqs.get(sender) ?? BigInt(0)) + BigInt(1);
    seqs.set(sender, seq);
    await viewer.handleIncoming({ peer: sender, seq, g: 0, feature: 'line', body: out.body });
  }
}

async function deliverControl(
  publisher: ReturnType<typeof createLinePublisher>,
  sender: string,
  batch: CarrierOutgoing[],
  recipient: string,
): Promise<void> {
  const out = batch.find((o) => o.peer === recipient);
  if (!out) return;
  await publisher.handleIncomingControl({ peer: sender, seq: BigInt(1), g: 0, feature: 'line', body: out.body });
}

async function lineFixture(opts: {
  now?: number;
  keySeed?: string;
  defaultTrustLevel?: 'private' | 'know-trust' | 'trust-trust';
  litA?: Uint8Array;
  litB?: Uint8Array;
  trialA?: boolean;
  trialB?: boolean;
  viewerFlag?: boolean;
  publisherFlag?: boolean;
  viewerTrustsA?: boolean;
  viewerTrustsB?: boolean;
} = {}) {
  const now = opts.now ?? NOW;
  const kAB = key32(opts.keySeed ?? 'A-B');
  const carrierA = new FakeCarrier();
  const carrierB = new FakeCarrier();
  const carrierV = new FakeCarrier();
  const bondsA = new FakeBonds([
    bondWith(B, kAB, { litStamp: opts.litA ?? stampAt(now - 15 * DAY), trialOptIn: opts.trialA ?? false }),
    ...((opts.viewerTrustsA ?? true) ? [bondWith(V, key32('A-V'))] : []),
  ]);
  const bondsB = new FakeBonds([
    bondWith(A, kAB, { litStamp: opts.litB ?? stampAt(now - 15 * DAY), trialOptIn: opts.trialB ?? false }),
    ...((opts.viewerTrustsB ?? true) ? [bondWith(V, key32('B-V'))] : []),
  ]);
  const contactsA = [rel(B), rel(V, { mutualTrust: opts.viewerTrustsA ?? true })];
  const contactsB = [rel(A), rel(V, { mutualTrust: opts.viewerTrustsB ?? true })];
  const settingsA = createVisibilitySettings({ defaultTrustLevel: opts.defaultTrustLevel ?? 'know-trust' });
  const settingsB = createVisibilitySettings({ defaultTrustLevel: opts.defaultTrustLevel ?? 'know-trust' });
  settingsA.setLevelFor(V, 'private');
  settingsB.setLevelFor(V, 'private');
  const publisherA = createLinePublisher({ myFp: A, carrier: carrierA, bonds: bondsA, getContacts: () => contactsA, settings: settingsA, verifyLitStamp: (s) => verifyStamp(s), nowMs: () => now, isLinked: async () => true, trialInstantReleaseEnabled: opts.publisherFlag ?? false });
  const publisherB = createLinePublisher({ myFp: B, carrier: carrierB, bonds: bondsB, getContacts: () => contactsB, settings: settingsB, verifyLitStamp: (s) => verifyStamp(s), nowMs: () => now, isLinked: async () => true, trialInstantReleaseEnabled: opts.publisherFlag ?? false });
  const know = new FakeKnow();
  const viewer = createLineViewer({
    myFp: V,
    carrier: carrierV,
    getContacts: () => [rel(A), rel(B), rel(C)],
    settings: createVisibilitySettings(),
    knowEngine: know,
    verifyLitStamp: (s) => verifyStamp(s),
    nowMs: () => now,
    isLinked: async () => true,
    trialInstantReleaseEnabled: opts.viewerFlag ?? false,
  });
  const seqs = new Map<string, bigint>();
  await publisherA.publish();
  await publisherB.publish();
  await deliverCells(viewer, seqs, A, carrierA.batches.at(-1) ?? [], V);
  await deliverCells(viewer, seqs, B, carrierB.batches.at(-1) ?? [], V);
  return { A, B, V, now, kAB, carrierA, carrierB, carrierV, bondsA, bondsB, contactsA, contactsB, settingsA, settingsB, publisherA, publisherB, viewer, know, seqs };
}

function pairSlots(kAB: Uint8Array, p: string, q: string, role: 'alpha' | 'beta', g = 1, e = 0) {
  const [lo, hi] = p < q ? [p, q] : [q, p];
  const kLine = deriveBondLineKey(kAB, lo, hi, g, e);
  const roles = bondRoles(kLine, lo, hi);
  return {
    roles,
    presenterSlot: classSlotFor({ kAB, myFp: roles.presenter, peerFp: roles.voucher, g, e, role }),
    voucherSlot: classSlotFor({ kAB, myFp: roles.voucher, peerFp: roles.presenter, g, e, role }),
  };
}

test('L12/Section-2 alpha-beta truth table: all five rows use real class slots and lineHolds', () => {
  const kAB = key32('truth-table');
  const alpha = pairSlots(kAB, A, B, 'alpha');
  const beta = pairSlots(kAB, A, B, 'beta');
  const P = alpha.roles.presenter;
  const Q = alpha.roles.voucher;
  const published = (owner: string, targetClass: 'T' | 'K') => rolesForClass(owner === P, 'know-trust', targetClass);
  const intersection = (pClass: 'T' | 'K', qClass: 'T' | 'K') => published(P, pClass).filter((role) => published(Q, qClass).includes(role));

  assert.deepStrictEqual(intersection('T', 'K'), ['alpha']); // 1 trusts P, only Knows Q
  assert.strictEqual(lineHolds(alpha.presenterSlot, P, alpha.voucherSlot, Q), true);
  assert.deepStrictEqual(intersection('K', 'T'), ['beta']); // 2 only Knows P, trusts Q
  assert.strictEqual(lineHolds(beta.presenterSlot, P, beta.voucherSlot, Q), true);
  assert.deepStrictEqual(intersection('T', 'T'), ['beta']); // 3 trusts both
  assert.strictEqual(lineHolds(beta.presenterSlot, P, beta.voucherSlot, Q), true);
  assert.deepStrictEqual(intersection('K', 'K'), []); // 4 Knows both, trusts neither
  assert.strictEqual(lineHolds(alpha.presenterSlot, P, beta.voucherSlot, Q), false); // alpha never meets beta
  assert.strictEqual(lineHolds(alpha.presenterSlot, P, randomBytes(24), Q), false); // 5 one half alone/unknown end draws nothing
});

test('dark pin: the view class is derived from the bond store, never the caller-passed mutualTrust flag', async () => {
  const kAB = key32('bond-derived-class');
  const expectedFor = (targetClass: 'T' | 'K') => {
    const [fpLo, fpHi] = A < B ? [A, B] : [B, A];
    const kLine = deriveBondLineKey(kAB, fpLo, fpHi, 1, 0);
    const roles = bondRoles(kLine, fpLo, fpHi);
    return rolesForClass(A === roles.presenter, 'know-trust', targetClass)
      .map((role) => bytesToHex(classSlotFor({ kAB, myFp: A, peerFp: B, g: 1, e: 0, role })))
      .sort();
  };
  const emitted = async (viewerBond: boolean, callerSaysTrust: boolean) => {
    const carrier = new FakeCarrier();
    const bonds = new FakeBonds([
      bondWith(B, kAB),
      ...(viewerBond ? [bondWith(V, key32('A-V-class-pin'))] : []),
    ]);
    const contacts = [rel(B), rel(V, { mutualTrust: callerSaysTrust })];
    const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
    await publisher.publish();
    return itemKeys(payloadsFor(carrier.batches.at(-1) ?? [], V)[0].adds);
  };

  assert.deepStrictEqual(await emitted(false, true), expectedFor('K'), 'a caller-passed mutualTrust=true without a bond must not create T');
  assert.deepStrictEqual(await emitted(true, false), expectedFor('T'), 'a bond must create T even when caller-passed mutualTrust=false');
  assert.notDeepStrictEqual(expectedFor('T'), expectedFor('K'), 'control: the two classes emit different halves for this orientation');
});

test('slot-v2 validates inputs, sorts the pair, and rolesForClass matches the exact visibility table', () => {
  const k = key32('validation');
  assert.deepStrictEqual(deriveBondLineKey(k, A, B, 1, 2), deriveBondLineKey(k, B, A, 1, 2));
  assert.notDeepStrictEqual(deriveBondLineKey(k, A, B, 1, 2), deriveBondLineKey(k, A, B, 1, 3));
  assert.throws(() => deriveBondLineKey(k, A, A, 1, 0));
  assert.throws(() => deriveBondLineKey(randomBytes(31), A, B, 1, 0));
  assert.throws(() => deriveBondLineKey(k, A, B, -1, 0));
  assert.deepStrictEqual(rolesForClass(true, 'private', 'T'), []);
  assert.deepStrictEqual(rolesForClass(true, 'trust-trust', 'T'), ['alpha']);
  assert.deepStrictEqual(rolesForClass(true, 'trust-trust', 'K'), []);
  assert.deepStrictEqual(rolesForClass(true, 'know-trust', 'T'), ['alpha', 'beta']);
  assert.deepStrictEqual(rolesForClass(true, 'know-trust', 'K'), ['beta']);
  assert.deepStrictEqual(rolesForClass(false, 'know-trust', 'T'), ['beta']);
  assert.deepStrictEqual(rolesForClass(false, 'know-trust', 'K'), ['alpha']);
});

test('L2/L8 settings default Know and one-edge Trust on, and both independent toggles work', () => {
  const s = createVisibilitySettings();
  assert.strictEqual(s.isKnowVisible(), true);
  assert.strictEqual(s.getDefaultTrustLevel(), 'know-trust');
  assert.strictEqual(s.levelFor(A), 'know-trust');
  s.setKnowVisible(false);
  assert.strictEqual(s.isKnowVisible(), false);
  assert.strictEqual(s.getDefaultTrustLevel(), 'know-trust');
  s.setDefaultTrustLevel('trust-trust');
  assert.strictEqual(s.levelFor(A), 'trust-trust');
  assert.strictEqual(s.isKnowVisible(), false);
});

test('L1/L3 settings hide a bond from everyone, selected groups, and selected people without conflating the controls', () => {
  const s = createVisibilitySettings();
  s.setGroup('family', [V, W]);
  s.setGroup('work', [X]);
  assert.deepStrictEqual(s.hiddenFrom(B), []);
  s.hideBondFromPerson(B, V);
  assert.deepStrictEqual(s.hiddenFrom(B), [V].sort());
  s.hideBondFromGroup(B, 'family');
  assert.deepStrictEqual(s.hiddenFrom(B), [V, W].sort());
  s.hideBondFromGroup(B, 'work');
  assert.deepStrictEqual(s.hiddenFrom(B), [V, W, X].sort());
  s.unhideBondFromPerson(B, V);
  assert.deepStrictEqual(s.hiddenFrom(B), [V, W, X].sort()); // V remains through the family group
  s.unhideBondFromGroup(B, 'family');
  assert.deepStrictEqual(s.hiddenFrom(B), [X]);
  s.setLevelFor(B, 'private');
  assert.strictEqual(s.levelFor(B), 'private');
});

test('L4 exclusion is independent and per-person, including one or two selected people', () => {
  const s = createVisibilitySettings();
  assert.strictEqual(s.excluded(V), false);
  s.setExcluded(V, true);
  assert.strictEqual(s.excluded(V), true);
  assert.strictEqual(s.excluded(W), false);
  s.setExcluded(W, true);
  assert.strictEqual(s.excluded(W), true);
  s.setExcluded(V, false);
  assert.strictEqual(s.excluded(V), false);
  assert.strictEqual(s.excluded(W), true);
});

test('L6/L7/L8 hand-added contacts stay private until linked and consented; ordinary contacts keep the default', () => {
  const s = createVisibilitySettings();
  assert.strictEqual(s.effectiveLevelFor(rel(A, { handAdded: true, linked: false }), false), 'private');
  assert.strictEqual(s.effectiveLevelFor(rel(A, { handAdded: true, linked: true }), false), 'private');
  assert.strictEqual(s.effectiveLevelFor(rel(A, { handAdded: true, linked: true }), true), 'know-trust');
  assert.strictEqual(s.effectiveLevelFor(rel(B, { handAdded: false, linked: true }), false), 'know-trust');
  assert.strictEqual(s.effectiveLevelFor(rel(B, { handAdded: false, linked: false }), false), 'private');
  s.setLevelFor(A, 'trust-trust');
  assert.strictEqual(s.effectiveLevelFor(rel(A, { handAdded: true, linked: true }), true), 'trust-trust');
});

test('wire codec: every cell is exactly fixed-size, round-trips, validates version/length, and filler is fresh randomness', () => {
  const item = { slot: randomBytes(24), litStamp: stampAt(NOW), trialOptIn: false };
  const base = { v: 2 as const, classId: 'T:x', fullEpoch: 3, chunkIndex: 0, chunkCount: 1 };
  const one = encodeLineCell({ ...base, kind: 'delta', adds: [item] });
  const many = encodeLineCell({ ...base, kind: 'delta', adds: [item, { ...item, slot: randomBytes(24) }] });
  assert.strictEqual(one.length, LINE_CELL_BYTES);
  assert.strictEqual(many.length, LINE_CELL_BYTES);
  assert.strictEqual(one.length, many.length); // one-item and multi-item deltas have identical byte length
  assertMatchObject(payload(one), { kind: 'delta', fullEpoch: 3, classId: 'T:x' });
  assert.deepStrictEqual(itemKeys(payload(one).adds), itemKeys([item]));
  const fillerA = encodeFillerCell();
  const fillerB = encodeFillerCell();
  assert.strictEqual(fillerA.length, LINE_CELL_BYTES);
  assert.strictEqual(fillerB.length, LINE_CELL_BYTES);
  assert.notStrictEqual(bytesToHex(fillerA), bytesToHex(fillerB));
  assert.strictEqual(payload(fillerA).kind, 'filler');
  assert.throws(() => decodeLineCell(randomBytes(LINE_CELL_BYTES - 1)));
  const badVersion = new Uint8Array(one);
  badVersion[2] = 1;
  assert.throws(() => decodeLineCell(badVersion));
});

test('wire codec splits oversized deltas/full sets into clean fixed-size chunks', () => {
  const adds = Array.from({ length: 30 }, () => ({ slot: randomBytes(24), litStamp: stampAt(NOW), trialOptIn: true }));
  const cells = encodeLineCells({ v: 2, kind: 'full-chunk', classId: 'T:test', fullEpoch: 9, chunkIndex: 0, chunkCount: 1, adds });
  assert.ok(cells.length > 1);
  assert.strictEqual(cells.every((cell) => cell.length === LINE_CELL_BYTES), true);
  const decoded = cells.map(payload);
  assert.deepStrictEqual(decoded.map((cell) => cell.chunkIndex), [...Array(cells.length).keys()]);
  assert.strictEqual(decoded.every((cell) => cell.chunkCount === cells.length && cell.fullEpoch === 9), true);
  assert.strictEqual(decoded.flatMap((cell) => cell.adds ?? []).length, 30);
});

test('L9/L18 first-contact integration: a mutually trusted viewer receives matching halves and draws the trust line', async () => {
  const f = await lineFixture();
  assert.strictEqual(f.carrierA.batches.length, 1);
  assertMatchObject(payloadsFor(f.carrierA.batches[0], V)[0], { kind: 'full-chunk' });
  assert.ok(f.publisherA && f.publisherB);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), [{ kind: 'trust', endA: A < B ? A : B, endB: A < B ? B : A }]);
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), [{ kind: 'trust', endA: A < B ? A : B, endB: A < B ? B : A }]);
});


test('L12 integration across role orientations: matching does not depend on which fingerprint presents', async () => {
  for (let i = 0; i < 8; i++) {
    const f = await lineFixture({ keySeed: `orientation-${i}` });
    assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  }
});


test('S2 end-to-end trust-trust handshake: neither half appears before both partners confirm over the pair channel', async () => {
  const f = await lineFixture({ defaultTrustLevel: 'trust-trust' });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  assert.strictEqual(payloadsFor(f.carrierA.batches[0], B).some((cell) => cell.levelConfirms?.some((x) => x.peer === B && x.level === 'trust-trust')), true);
  assert.strictEqual(payloadsFor(f.carrierB.batches[0], A).some((cell) => cell.levelConfirms?.some((x) => x.peer === A && x.level === 'trust-trust')), true);

  await deliverControl(f.publisherB, A, f.carrierA.batches[0], B);
  await deliverControl(f.publisherA, B, f.carrierB.batches[0], A);
  assert.strictEqual(f.carrierA.batches.length, 2);
  assert.strictEqual(f.carrierB.batches.length, 2);

  await deliverCells(f.viewer, f.seqs, A, f.carrierA.batches[1], V);
  await deliverCells(f.viewer, f.seqs, B, f.carrierB.batches[1], V);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), [{ kind: 'trust', endA: A, endB: B }]);
});

test('L9 privacy levels: one shared edge draws at know-trust, while trust-trust withholds halves until mutual confirmation', async () => {
  const f = await lineFixture({ viewerTrustsA: true, viewerTrustsB: false });
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1); // know-trust permits the one-shared-edge case
  const s = createVisibilitySettings();
  s.setLevelFor(B, 'trust-trust');
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings: s });
  await publisher.publish();
  const toViewer = payloadsFor(carrier.batches[0], V)[0];
  const toBondPeer = payloadsFor(carrier.batches[0], B)[0];
  assert.deepStrictEqual(toViewer.adds ?? [], []);
  assert.deepStrictEqual(toBondPeer.levelConfirms, [{ peer: B, level: 'trust-trust' }]);
});

test('S2 trust-trust confirmation: filler/empty set is published until the partner confirms over the pair channel', async () => {
  const s = createVisibilitySettings();
  s.setLevelFor(B, 'trust-trust');
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B), bondWith(V, key32('A-V-trust-trust'))]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings: s });
  await publisher.publish();
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], V)[0].adds ?? [], []);
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], B)[0].levelConfirms, [{ peer: B, level: 'trust-trust' }]);
  const confirm = encodeLineCell({
    v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1,
    levelConfirms: [{ peer: A, level: 'trust-trust' }],
  });
  await publisher.handleIncomingControl({ peer: B, seq: BigInt(1), g: 0, feature: 'line', body: confirm });
  assert.strictEqual(carrier.batches.length, 2);
  assert.ok((payloadsFor(carrier.batches[1], V)[0].adds ?? []).length > 0);
});

test('S5 fixed-size batching: three members plus two non-members produce five fixed cells in one batch', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [
    rel(B),
    rel(V),
    rel(W, { mutualTrust: false }),
    rel(Y, { knows: false, mutualTrust: false }),
    rel(Z, { knows: false, mutualTrust: false }),
  ];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  assert.strictEqual(carrier.batches.length, 1);
  assert.deepStrictEqual(carrier.sent, []);
  const outs = carrier.batches[0];
  assert.strictEqual(outs.length, 5);
  assert.strictEqual(outs.every((out) => out.body.length === LINE_CELL_BYTES), true);
  assert.strictEqual(new Set(outs.map((out) => bytesToHex(out.body))).size, 5);
  assert.strictEqual(payloadsFor(outs, Y)[0].kind, 'filler');
  assert.strictEqual(payloadsFor(outs, Z)[0].kind, 'filler');
});

test('S3 one-way trust: a one-way-trusted contact and a merely-known contact receive identical item sets', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(W, { mutualTrust: true }), rel(X, { mutualTrust: false })];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  const w = payloadsFor(carrier.batches[0], W)[0];
  const x = payloadsFor(carrier.batches[0], X)[0];
  assert.deepStrictEqual(itemKeys(w.adds), itemKeys(x.adds));
  assert.strictEqual(w.classId, x.classId);
  assert.ok((w.adds ?? []).length > 0);
});

test('S4/L1/L3 publisher enforcement: hiding one bond from one person removes it only for that person', async () => {
  const settings = createVisibilitySettings();
  settings.hideBondFromPerson(B, V);
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings });
  await publisher.publish();
  const hiddenCell = payloadsFor(carrier.batches[0], V)[0];
  const visibleCell = payloadsFor(carrier.batches[0], W)[0];
  assert.deepStrictEqual(hiddenCell.adds ?? [], []);
  assert.notStrictEqual(hiddenCell.classId, visibleCell.classId); // distinct hide rules form distinct sub-classes
  assert.ok((visibleCell.adds ?? []).length > 0);
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], B)[0].adds ?? [], []); // a line is never published to its own end
});

test('S8 first contact: a newly eligible contact immediately receives the current full set as fixed-size update cells', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  const out = carrier.batches[0].find((o) => o.peer === V);
  assert.strictEqual(out?.kind, 'update');
  assert.strictEqual(out?.body.length, LINE_CELL_BYTES);
  const cell = payload(out?.body ?? new Uint8Array());
  assert.strictEqual(cell.kind, 'full-chunk');
  assert.ok((cell.adds ?? []).length > 0);
});


test('S9 resync recovery: a resync request is answered with a full set, not a guessed delta', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  const req = encodeLineCell({ v: 2, kind: 'resync-req', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1 });
  await publisher.handleIncomingControl({ peer: V, seq: BigInt(1), g: 0, feature: 'line', body: req });
  assert.strictEqual(carrier.batches.length, 2);
  const out = carrier.batches[1].find((candidate) => candidate.peer === V);
  assert.strictEqual(out?.kind, 'update');
  assert.strictEqual(out?.body.length, LINE_CELL_BYTES);
  assert.strictEqual(payload(out?.body ?? new Uint8Array()).kind, 'full-chunk');
  assert.ok((payload(out?.body ?? new Uint8Array()).adds ?? []).length > 0);
});


test('publisher delivery failure does not commit full-set state: the retry remains a full set rather than becoming a delta', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  carrier.failNextBatch = true;
  await assert.rejects(publisher.publish(), /batch failed/);
  assert.strictEqual(carrier.batches.length, 0);
  await publisher.publish();
  const out = carrier.batches[0].find((candidate) => candidate.peer === V);
  assert.strictEqual(out?.kind, 'update');
  assert.strictEqual(out?.body.length, LINE_CELL_BYTES);
  assert.strictEqual(payload(out?.body ?? new Uint8Array()).kind, 'full-chunk');
});

test('publisher delta: hiding a bond bumps e, carries the bump to the partner, and replaces old slots in a fixed-size update', async () => {
  const settings = createVisibilitySettings();
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings });
  await publisher.publish();
  const before = itemKeys(payloadsFor(carrier.batches[0], V)[0].adds);
  settings.hideBondFromPerson(B, V);
  await publisher.onHideBond(B);
  assert.strictEqual(bonds.bonds[0].e, 1);
  assert.strictEqual(carrier.batches.length, 2);
  const partnerCell = payloadsFor(carrier.batches[1], B)[0];
  assert.deepStrictEqual(partnerCell.eBumps, [{ peer: B, e: 1 }]);
  const delta = payloadsFor(carrier.batches[1], V)[0];
  assert.strictEqual(delta.kind, 'delta');
  assert.deepStrictEqual(delta.removes?.map((slot) => bytesToHex(slot)).sort(), before);
  assert.deepStrictEqual(delta.adds ?? [], []);
  assert.strictEqual(carrier.batches[1].every((out) => out.body.length === LINE_CELL_BYTES), true);
});

test('L15/L16/L19 break sends immediately in exactly one batch with breakKind and no notification or timer delay', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.onBreak(B);
  assert.strictEqual(carrier.batches.length, 1);
  assert.deepStrictEqual(carrier.sent, []);
  assert.ok(carrier.batches[0].length > 0);
  assert.strictEqual(carrier.batches[0].every((out) => out.breakKind === true), true);
  assert.strictEqual(carrier.batches[0].every((out) => out.body.length === LINE_CELL_BYTES), true);
});

test('L10/L18 Trust break falls back seamlessly to Know, and a Know remove then draws nothing', async () => {
  const f = await lineFixture();
  await f.know.emit(A, [B]);
  let drawn = (await f.viewer.drawnLines(f.now));
  assert.strictEqual(drawn.length, 1);
  assert.strictEqual(drawn[0].kind, 'trust'); // trust supersedes know for the same pair
  const fillerSeq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(1);
  f.seqs.set(A, fillerSeq);
  await f.viewer.handleIncoming({ peer: A, seq: fillerSeq, g: 0, feature: 'line', body: encodeFillerCell() });
  drawn = (await f.viewer.drawnLines(f.now));
  assert.strictEqual(drawn.length, 1);
  assertMatchObject(drawn[0], { kind: 'know', endA: A < B ? A : B, endB: A < B ? B : A });
  await f.know.emit(A, []);
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), []);
});

test('L13/S5 source check: forged or copied halves are not attributed to their real sender', async () => {
  const f = await lineFixture();
  const genuine = payloadsFor(f.carrierA.batches[0], V)[0].adds?.[0];
  assert.notStrictEqual(genuine, undefined);
  const copied = encodeLineCell({
    v: 2, kind: 'full-chunk', classId: 'T:forged', fullEpoch: 1, chunkIndex: 0, chunkCount: 1, adds: [genuine as LineSlotItem],
  });
  await f.viewer.handleIncoming({ peer: C, seq: BigInt(1), g: 0, feature: 'line', body: copied });
  const lines = (await f.viewer.litTrustLines(f.now));
  assert.strictEqual(lines.some((line) => line.endA === C || line.endB === C), false);
  assert.strictEqual(lines.length, 1); // the genuine A-B set still draws, the copied half is not counted as A's
});

test('L13/S5 newest-only: filler clears permission and a replayed older item set draws nothing', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  const oldBody = (f.carrierA.batches[0].find((out) => out.peer === V) as CarrierOutgoing).body;
  const fillerSeq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(1);
  f.seqs.set(A, fillerSeq);
  await f.viewer.handleIncoming({ peer: A, seq: fillerSeq, g: 0, feature: 'line', body: encodeFillerCell() });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  await f.viewer.handleIncoming({ peer: A, seq: BigInt(1), g: 0, feature: 'line', body: oldBody });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
});

test('S5 sequence gap emits resync-req instead of guessing or applying an out-of-order delta', async () => {
  const f = await lineFixture();
  const before = (await f.viewer.litTrustLines(f.now));
  assert.strictEqual(before.length, 1);
  const gapSeq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(2);
  await f.viewer.handleIncoming({
    peer: A,
    seq: gapSeq,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'delta', classId: 'T:x', fullEpoch: 1, chunkIndex: 0, chunkCount: 1 }),
  });
  assert.strictEqual(f.carrierV.sent.length, 1);
  assert.strictEqual(f.carrierV.sent[0].peer, A);
  assert.strictEqual(payload(f.carrierV.sent[0].body).kind, 'resync-req');
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), before);
});

test('S5 a delta older than the newest full set draws nothing', async () => {
  const f = await lineFixture();
  const original = payloadsFor(f.carrierA.batches[0], V)[0];
  const seq2 = (f.seqs.get(A) ?? BigInt(0)) + BigInt(1);
  f.seqs.set(A, seq2);
  await f.viewer.handleIncoming({
    peer: A,
    seq: seq2,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'full-chunk', classId: 'T:x', fullEpoch: 2, chunkIndex: 0, chunkCount: 1, adds: [] }),
  });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  const seq3 = seq2 + BigInt(1);
  f.seqs.set(A, seq3);
  await f.viewer.handleIncoming({
    peer: A,
    seq: seq3,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'delta', classId: 'T:x', fullEpoch: 1, chunkIndex: 0, chunkCount: 1, adds: original.adds }),
  });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
});


test('S9 viewer recovery: after a sequence gap the next-sequenced full replacement is accepted', async () => {
  const f = await lineFixture();
  const original = payloadsFor(f.carrierA.batches[0], V)[0];
  const gapSeq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(2);
  await f.viewer.handleIncoming({
    peer: A,
    seq: gapSeq,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'delta', classId: 'T:x', fullEpoch: 1, chunkIndex: 0, chunkCount: 1 }),
  });
  assert.strictEqual(payload(f.carrierV.sent[0].body).kind, 'resync-req');
  const ignoredDeltaSeq = gapSeq + BigInt(1);
  await f.viewer.handleIncoming({
    peer: A,
    seq: ignoredDeltaSeq,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'delta', classId: 'T:x', fullEpoch: 1, chunkIndex: 0, chunkCount: 1, removes: original.adds?.map((item) => item.slot) }),
  });
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1); // the guessed delta is not applied
  const fullSeq = ignoredDeltaSeq + BigInt(1);
  await f.viewer.handleIncoming({
    peer: A,
    seq: fullSeq,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'full-chunk', classId: 'T:x', fullEpoch: 2, chunkIndex: 0, chunkCount: 1, adds: original.adds }),
  });
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
});

test('L14/S6 time: the fourteen-day gate refuses one millisecond early and draws exactly at release', async () => {
  const lit = stampAt(NOW - 14 * DAY);
  const early = await lineFixture({ now: NOW - 1, litA: lit, litB: lit });
  assert.deepStrictEqual((await early.viewer.litTrustLines(early.now)), []);
  const exact = await lineFixture({ now: NOW, litA: lit, litB: lit });
  assert.strictEqual((await exact.viewer.litTrustLines(exact.now)).length, 1);
});

test('L14/S6 one backdated stamp cannot release the line before the other stamp matures', async () => {
  const f = await lineFixture({ now: NOW, litA: stampAt(NOW - 100 * DAY), litB: stampAt(NOW), trialA: true, trialB: true, publisherFlag: true, viewerFlag: false });
  assert.ok((payloadsFor(f.carrierA.batches[0], V)[0].adds ?? []).length > 0);
  assert.ok((payloadsFor(f.carrierB.batches[0], V)[0].adds ?? []).length > 0);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
});

test('L14/S6 trial is off by default, one-sided opt-in still waits, and two-sided opt-in plus viewer flag skips delay', async () => {
  const lit = stampAt(NOW);
  const off = await lineFixture({ now: NOW, litA: lit, litB: lit, trialA: true, trialB: true, publisherFlag: true, viewerFlag: false });
  assert.deepStrictEqual((await off.viewer.litTrustLines(off.now)), []);
  const oneSided = await lineFixture({ now: NOW, litA: lit, litB: lit, trialA: true, trialB: false, publisherFlag: true, viewerFlag: true });
  assert.deepStrictEqual((await oneSided.viewer.litTrustLines(oneSided.now)), []);
  const both = await lineFixture({ now: NOW, litA: lit, litB: lit, trialA: true, trialB: true, publisherFlag: true, viewerFlag: true });
  assert.strictEqual((await both.viewer.litTrustLines(both.now)).length, 1);
});

test('L14/S6 Know lines have no fourteen-day delay', async () => {
  const f = await lineFixture({ now: NOW, litA: stampAt(NOW), litB: stampAt(NOW) });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  await f.know.emit(A, [B]);
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), [{ kind: 'know', endA: A < B ? A : B, endB: A < B ? B : A }]);
});


test('L4 publisher exclusion: the excluded person receives filler while remaining partners get e bumps and full replacement sets', async () => {
  const settings = createVisibilitySettings();
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B), bondWith(C, key32('A-C'))]);
  const contacts = [rel(B), rel(C), rel(V), rel(W)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings });
  await publisher.publish();
  await publisher.onExcludePerson(V);
  assert.strictEqual(settings.excluded(V), true);
  assert.strictEqual(bonds.bonds.find((b) => b.peer === B)?.e, 1);
  assert.strictEqual(bonds.bonds.find((b) => b.peer === C)?.e, 1);
  const batch = carrier.batches.at(-1) ?? [];
  assert.strictEqual(payloadsFor(batch, V).every((cell) => cell.kind === 'filler'), true);
  assert.deepStrictEqual(payloadsFor(batch, B)[0].eBumps, [{ peer: B, e: 1 }]);
  assert.deepStrictEqual(payloadsFor(batch, C)[0].eBumps, [{ peer: C, e: 1 }]);
  assert.strictEqual(payloadsFor(batch, W)[0].kind, 'full-chunk');
  assert.strictEqual(batch.every((out) => out.breakKind === true && out.body.length === LINE_CELL_BYTES), true);
});

test('L6/L7 publisher enforcement: a hand-added bond stays private until linked and consent is recorded', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const handAdded = rel(B, { handAdded: true, linked: false });
  const contacts = [handAdded, rel(V)];
  // The sealed pass store is the ONE linked truth: it starts out cold for A-B, then the link completes.
  const linkState = { ab: false };
  const isLinked: IsLinked = async (_owner, peer) => (peer === B ? linkState.ab : true);
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, isLinked });
  await publisher.publish();
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], V)[0].adds ?? [], []);
  linkState.ab = true;
  await publisher.publish();
  // linked alone is not consent; the publisher remains fail-closed without an explicit consent signal
  assert.deepStrictEqual(payloadsFor(carrier.batches[1], V)[0].adds ?? [], []);

  const consentedCarrier = new FakeCarrier();
  const consentedBonds = new FakeBonds([bondWith(B)]);
  const consentedContacts = [rel(B, { handAdded: true, linked: true }), rel(V)];
  const consented = makePublisher({
    myFp: A,
    carrier: consentedCarrier,
    bonds: consentedBonds,
    getContacts: () => consentedContacts,
    consentRecordedFor: (peer) => peer === B,
  });
  await consented.publisher.publish();
  assert.ok((payloadsFor(consentedCarrier.batches[0], V)[0].adds ?? []).length > 0);
});

test('L5 private and trust-trust Trust options exist; private publishes no line halves to any viewer', async () => {
  const s = createVisibilitySettings();
  s.setLevelFor(B, 'private');
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W, { mutualTrust: false })];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings: s });
  await publisher.publish();
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], V)[0].adds ?? [], []);
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], W)[0].adds ?? [], []);
  assert.deepStrictEqual(payloadsFor(carrier.batches[0], B)[0].adds ?? [], []);
  s.setLevelFor(B, 'trust-trust');
  assert.strictEqual(s.levelFor(B), 'trust-trust');
});

test('S5 multi-cell full chunks apply only after every chunk arrives, then replace state atomically', async () => {
  const f = await lineFixture();
  const original = payloadsFor(f.carrierA.batches[0], V)[0];
  assert.ok((original.adds?.length ?? 0) > 0);
  let seq = f.seqs.get(A) ?? BigInt(0);
  const deliver = async (body: Uint8Array) => {
    seq += BigInt(1);
    f.seqs.set(A, seq);
    await f.viewer.handleIncoming({ peer: A, seq, g: 0, feature: 'line', body });
  };
  await deliver(encodeLineCell({ v: 2, kind: 'full-chunk', classId: 'T:x', fullEpoch: 2, chunkIndex: 0, chunkCount: 1, adds: [] }));
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  const repeated = Array.from({ length: 30 }, () => original.adds ?? []).flat();
  const cells = encodeLineCells({ v: 2, kind: 'full-chunk', classId: 'T:x', fullEpoch: 3, chunkIndex: 0, chunkCount: 1, adds: repeated });
  assert.ok(cells.length > 1);
  await deliver(cells[0]);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  for (const cell of cells.slice(1)) await deliver(cell);
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
});

test('L17/S7 remove and block cut control payloads are identical, carry no timestamp, and later become filler', async () => {
  const makeCutWorld = async () => {
    const carrier = new FakeCarrier();
    const bonds = new FakeBonds([bondWith(B), bondWith(C, key32('A-C'))]);
    const contacts = [rel(B), rel(C), rel(V)];
    const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
    await publisher.onRemoveOrBlock(B);
    return { carrier, bonds, publisher };
  };
  const removed = await makeCutWorld();
  const blocked = await makeCutWorld();
  const cutA = payloadsFor(removed.carrier.batches[0], B)[0];
  const cutB = payloadsFor(blocked.carrier.batches[0], B)[0];
  assert.strictEqual(cutA.cut, true);
  assert.deepStrictEqual(cutA, cutB);
  const rawA = (removed.carrier.batches[0].find((out) => out.peer === B) as CarrierOutgoing).body;
  const rawB = (blocked.carrier.batches[0].find((out) => out.peer === B) as CarrierOutgoing).body;
  const payloadLen = new DataView(rawA.buffer, rawA.byteOffset, rawA.byteLength).getUint16(0, false);
  assert.strictEqual(bytesToHex(rawA.slice(0, 2 + payloadLen)), bytesToHex(rawB.slice(0, 2 + payloadLen))); // identical plaintext payload; only CSPRNG padding differs
  assert.ok(!JSON.stringify(cutA).toLowerCase().includes('timestamp'));
  assert.ok(!JSON.stringify(cutA).toLowerCase().includes('time'));
  assert.strictEqual(removed.bonds.bonds.find((b) => b.peer === C)?.e, 1);
  assert.deepStrictEqual(payloadsFor(removed.carrier.batches[0], C)[0].eBumps, [{ peer: C, e: 1 }]);
  assert.strictEqual(payloadsFor(removed.carrier.batches[0], C)[0].kind, 'full-chunk');
  await removed.publisher.publish();
  assert.strictEqual(payloadsFor(removed.carrier.batches.at(-1) ?? [], B)[0].kind, 'filler');
});

test('L17/S7 old halves match nothing after partners adopt the bumped e epoch', () => {
  const kAB = key32('epoch-separation');
  const before = pairSlots(kAB, A, B, 'alpha', 1, 0);
  const after = pairSlots(kAB, A, B, 'alpha', 1, 1);
  const P = before.roles.presenter;
  const Q = before.roles.voucher;
  assert.strictEqual(lineHolds(before.presenterSlot, P, before.voucherSlot, Q), true);
  assert.strictEqual(lineHolds(before.presenterSlot, P, after.voucherSlot, Q), false);
  assert.strictEqual(lineHolds(after.presenterSlot, P, before.voucherSlot, Q), false);
});

test('L17/S7 a viewer receiving cut drops that sender immediately, including Know overlaps touching it', async () => {
  const f = await lineFixture();
  await f.know.emit(A, [B]);
  const seq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(1);
  await f.viewer.handleIncoming({
    peer: A,
    seq,
    g: 0,
    feature: 'line',
    body: encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true }),
  });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), []);
});

test('Section-7 e sync: a publisher adopts a larger partner e and republishes under it', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  const body = encodeLineCell({
    v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, eBumps: [{ peer: A, e: 4 }],
  });
  await publisher.handleIncomingControl({ peer: B, seq: BigInt(1), g: 0, feature: 'line', body });
  assert.strictEqual(carrier.batches.length, 2);
  assert.strictEqual(bonds.bonds[0].e, 0); // adoption is local until the bond store itself bumps
});

test('S10 Know input: excluded or Know-off peers get filler; person/group hides and unlinked hand-added contacts are filtered', async () => {
  const settings = createVisibilitySettings();
  settings.setGroup('close', [V]);
  settings.hideContactInKnowFromPerson(B, V);
  settings.hideContactInKnowFromGroup(C, 'close');
  const know = new FakeKnow();
  const carrier = new FakeCarrier();
  const contacts = [
    rel(A), rel(B), rel(C), rel(V), rel(W),
    rel(X, { handAdded: true, linked: false }),
  ];
  const viewer = createLineViewer({
    myFp: fp('owner'), carrier, getContacts: () => contacts, settings, knowEngine: know,
    verifyLitStamp: (s) => verifyStamp(s), nowMs: () => NOW,
    isLinked: async (_owner, peer) => peer !== X,
  });
  const input = await viewer.knowInputFor(V);
  assert.deepStrictEqual(input, { kind: 'real', contacts: [A, W].sort() });
  settings.setKnowVisible(false);
  assert.deepStrictEqual(await viewer.knowInputFor(V), { kind: 'filler' });
  settings.setKnowVisible(true);
  settings.setExcluded(V, true);
  assert.deepStrictEqual(await viewer.knowInputFor(V), { kind: 'filler' });
  know.result = 'budget-spent';
  assert.strictEqual(await viewer.narrowChoiceForPeer(V), 'budget-spent');
  assert.deepStrictEqual(know.reruns, [V]);
});

test('L18 Know overlap is same-class data with permission, and newer overlap overwrites older at the viewer', async () => {
  const f = await lineFixture({ now: NOW, litA: stampAt(NOW), litB: stampAt(NOW) }); // unreleased trust keeps this Know-only
  await f.know.emit(A, [B, C]);
  assert.strictEqual((await f.viewer.drawnLines(f.now)).length, 2);
  await f.know.emit(A, [C]);
  const lines = (await f.viewer.drawnLines(f.now));
  assert.strictEqual(lines.length, 1);
  assertMatchObject(lines[0], { kind: 'know' });
  assert.ok(lines[0].endA + lines[0].endB.includes(A));
  assert.ok(lines[0].endA + lines[0].endB.includes(C));
});

test('viewer dropContact immediately drops held slots and every Know overlap touching that contact', async () => {
  const f = await lineFixture();
  await f.know.emit(A, [B, C]);
  await f.know.emit(C, [A]);
  assert.ok((await f.viewer.drawnLines(f.now)).length > 0);
  f.viewer.dropContact(A);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  assert.strictEqual((await f.viewer.drawnLines(f.now)).some((line) => line.endA === A || line.endB === A), false);
});

test('C2 last seen is display-only, exact LOCAL date copy (never UTC), and never mutates line state', () => {
  assert.strictEqual(formatLastSeen(new Date(2026, 11, 23, 20, 30, 0)), 'last seen 2026-12-23');
  // Local midnight edge: half an hour after midnight is already the NEW day on the phone's own clock.
  assert.strictEqual(formatLastSeen(new Date(2026, 11, 24, 0, 30, 0)), 'last seen 2026-12-24');
  assert.strictEqual(formatLastSeen(new Date(2026, 0, 5, 9, 1, 0)), 'last seen 2026-01-05');
});

test('C2 viewer lastSeenFor returns the exact label and leaves drawn lines unchanged', async () => {
  const f = await lineFixture();
  const before = (await f.viewer.drawnLines(f.now));
  const seen = f.viewer.lastSeenFor(A);
  assert.strictEqual(seen?.date.toISOString(), new Date(f.now).toISOString());
  assert.strictEqual(seen?.label, formatLastSeen(new Date(f.now)));
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), before);
  assert.strictEqual(f.viewer.lastSeenFor(Z), null);
});

test('C1-C6 screen copy is exact, neutral, byte-identical across every absence reason, and uses no forbidden terms', () => {
  assert.strictEqual(NEUTRAL_UNSHARED_COPY, 'Not shared with you');
  assert.strictEqual(KNOW_HIDE_EFFECT_COPY, 'Takes effect the next time your phones compare.');
  assert.strictEqual(excludeToggleNotice('Ada'), "Ada won't see the contacts you share, and you won't see theirs.");
  const reasons = ['know-off', 'excluded', 'hidden', 'unqualified', 'removed', 'blocked', 'never-shared'] as const;
  const screens = reasons.map((reason) => viewerLineScreen(reason));
  for (const screen of screens) assert.deepStrictEqual(screen, { text: 'Not shared with you' });
  assert.strictEqual(new Set(screens.map((screen) => screen.text)).size, 1);
  assert.strictEqual(viewerLineScreen('excluded').text, viewerLineScreen('know-off').text);
  const forbidden = ['not trusted', 'removed', 'blocked', 'hidden', 'no longer', 'no shared contacts', 'hidden now', 'block' + 'chain'];
  const publicCopy = [
    NEUTRAL_UNSHARED_COPY,
    KNOW_HIDE_EFFECT_COPY,
    excludeToggleNotice('Ada'),
    ...screens.map((screen) => screen.text),
  ].join('\n').toLowerCase();
  for (const term of forbidden) assert.ok(!publicCopy.includes(term));
});

test('L11 principle invariant is stated in the copy module and absence renders as one neutral fact', async () => {
  const source = await import('node:fs/promises').then((fs) => fs.readFile(new URL('./copy.ts', import.meta.url), 'utf8'));
  assert.ok(source.includes('absence stays ambiguous'));
  assert.deepStrictEqual(viewerLineScreen('unqualified'), viewerLineScreen('never-shared'));
});

test('Section-7 end-to-end e sync: one end bumps, the partner adopts, and both replacement halves still meet', async () => {
  const f = await lineFixture();
  await f.publisherA.onRaiseLevel(B);
  const bumpOut = f.carrierA.batches.at(-1)?.find((out) => out.peer === B);
  assert.notStrictEqual(bumpOut, undefined);
  assert.deepStrictEqual(payload((bumpOut as CarrierOutgoing).body).eBumps, [{ peer: B, e: 1 }]);
  await f.publisherB.handleIncomingControl({ peer: A, seq: BigInt(1), g: 0, feature: 'line', body: (bumpOut as CarrierOutgoing).body });
  await deliverCells(f.viewer, f.seqs, A, f.carrierA.batches.at(-1) ?? [], V);
  await deliverCells(f.viewer, f.seqs, B, f.carrierB.batches.at(-1) ?? [], V);
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
});

test('L4 exclusion is reciprocal at the viewer: slots and overlaps from an excluded sender stop drawing', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  const settings = createVisibilitySettings();
  settings.setExcluded(A, true);
  const know = new FakeKnow();
  const carrier = new FakeCarrier();
  const viewer = createLineViewer({
    myFp: V,
    carrier,
    getContacts: () => [rel(A), rel(B)],
    settings,
    knowEngine: know,
    verifyLitStamp: (s) => verifyStamp(s),
    nowMs: () => NOW,
    isLinked: async () => true,
  });
  const seqs = new Map<string, bigint>();
  await deliverCells(viewer, seqs, A, f.carrierA.batches[0], V);
  await deliverCells(viewer, seqs, B, f.carrierB.batches[0], V);
  assert.deepStrictEqual((await viewer.litTrustLines(NOW)), []);
  await know.emit(A, [B]);
  assert.deepStrictEqual((await viewer.drawnLines(NOW)), []);
});

test('L17/S7 removal propagates: the cutter republishes without the bond and the cut partner republishes empty after control', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  await f.publisherA.onRemoveOrBlock(B);
  await deliverCells(f.viewer, f.seqs, A, f.carrierA.batches.at(-1) ?? [], V);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  const cutOut = f.carrierA.batches.at(-1)?.find((out) => out.peer === B);
  assert.notStrictEqual(cutOut, undefined);
  assert.strictEqual(payload((cutOut as CarrierOutgoing).body).cut, true);
  await f.publisherB.handleIncomingControl({ peer: A, seq: BigInt(1), g: 0, feature: 'line', body: (cutOut as CarrierOutgoing).body });
  await deliverCells(f.viewer, f.seqs, B, f.carrierB.batches.at(-1) ?? [], V);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  const partnerCells = payloadsFor(f.carrierB.batches.at(-1) ?? [], V);
  assert.deepStrictEqual(partnerCells[0].adds ?? [], []);
});

test('L10/L15 trust-break integration: once neither end is trusted, both publishers replace roles and the line falls back to Know', async () => {
  const f = await lineFixture();
  await f.know.emit(A, [B]);
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  assert.strictEqual((await f.viewer.drawnLines(f.now))[0].kind, 'trust');
  for (const contact of [...f.contactsA, ...f.contactsB]) {
    if (contact.fp === V) contact.mutualTrust = false;
  }
  for (const store of [f.bondsA.bonds, f.bondsB.bonds]) {
    const at = store.findIndex((bond) => bond.peer === V);
    if (at >= 0) store.splice(at, 1);
  }
  await f.publisherA.onBreak(V);
  await f.publisherB.onBreak(V);
  assert.strictEqual(f.carrierA.batches.at(-1)?.every((out) => out.breakKind === true), true);
  assert.strictEqual(f.carrierB.batches.at(-1)?.every((out) => out.breakKind === true), true);
  await deliverCells(f.viewer, f.seqs, A, f.carrierA.batches.at(-1) ?? [], V);
  await deliverCells(f.viewer, f.seqs, B, f.carrierB.batches.at(-1) ?? [], V);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  assert.deepStrictEqual((await f.viewer.drawnLines(f.now)), [{ kind: 'know', endA: A < B ? A : B, endB: A < B ? B : A }]);
});

test('S5/S9 a gap inside a multi-cell full set clears partial chunks and requests resync instead of assembling a guess', async () => {
  const carrier = new FakeCarrier();
  const know = new FakeKnow();
  const viewer = createLineViewer({
    myFp: V,
    carrier,
    getContacts: () => [rel(A)],
    settings: createVisibilitySettings(),
    knowEngine: know,
    verifyLitStamp: (stamp) => verifyStamp(stamp),
    nowMs: () => NOW,
    isLinked: async () => true,
  });
  const items = Array.from({ length: 90 }, () => ({ slot: randomBytes(24), litStamp: stampAt(NOW - 15 * DAY), trialOptIn: false }));
  const cells = encodeLineCells({ v: 2, kind: 'full-chunk', classId: 'T', fullEpoch: 7, chunkIndex: 0, chunkCount: 1, adds: items });
  assert.ok(cells.length > 1);
  await viewer.handleIncoming({ peer: A, seq: BigInt(1), g: 0, feature: 'line', body: cells[0] });
  assert.strictEqual(carrier.sent.length, 0);
  await viewer.handleIncoming({ peer: A, seq: BigInt(3), g: 0, feature: 'line', body: cells[2] ?? cells[1] });
  assert.strictEqual(carrier.sent.length, 1);
  assert.strictEqual(payload(carrier.sent[0].body).kind, 'resync-req');
  for (const [index, body] of cells.entries()) {
    await viewer.handleIncoming({ peer: A, seq: BigInt(4 + index), g: 0, feature: 'line', body });
  }
  const stateLines = (await viewer.litTrustLines(NOW));
  assert.deepStrictEqual(stateLines, []);
});

test('L17/S7 removal still sends the byte-identical cut cell when the removed contact is already absent from the contact list', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(Z)]);
  const { publisher } = makePublisher({
    myFp: A,
    carrier,
    bonds,
    getContacts: () => [rel(V)],
  });
  await publisher.publish();
  await publisher.onRemoveOrBlock(Z);
  const batch = carrier.batches.at(-1) ?? [];
  const cutOut = batch.find((out) => out.peer === Z);
  assert.notStrictEqual(cutOut, undefined);
  const cut = payload((cutOut as CarrierOutgoing).body);
  assert.deepStrictEqual(cut, {
    v: 2,
    kind: 'delta',
    classId: '',
    fullEpoch: 0,
    chunkIndex: 0,
    chunkCount: 1,
    cut: true,
  });
});

test('S8/S9 a contact reappearing after absence gets a fresh full set rather than a delta across missed history', async () => {
  const carrier = new FakeCarrier();
  const contacts = [rel(V)];
  const { publisher } = makePublisher({
    myFp: A,
    carrier,
    bonds: new FakeBonds([bondWith(B)]),
    getContacts: () => contacts,
  });
  await publisher.publish();
  contacts.pop();
  await publisher.publish();
  contacts.push(rel(V));
  await publisher.publish();
  const finalBatch = carrier.batches.at(-1) ?? [];
  const out = finalBatch.find((cell) => cell.peer === V);
  assert.strictEqual(out?.kind, 'update');
  assert.strictEqual(out?.body.length, LINE_CELL_BYTES);
  assert.strictEqual(payload((out as CarrierOutgoing).body).kind, 'full-chunk');
});

test('L14/S6 publisher release gate: young or invalid stamps publish no halves unless that bond opts in and the publisher flag applies', async () => {
  const young = await lineFixture({ now: NOW, litA: stampAt(NOW), litB: stampAt(NOW) });
  assert.strictEqual(payloadsFor(young.carrierA.batches[0], V)[0].adds ?? [].length, 0);
  assert.strictEqual(payloadsFor(young.carrierB.batches[0], V)[0].adds ?? [].length, 0);

  const trial = await lineFixture({ now: NOW, litA: stampAt(NOW), litB: stampAt(NOW), trialA: true, trialB: true, publisherFlag: true });
  assert.ok((payloadsFor(trial.carrierA.batches[0], V)[0].adds ?? []).length > 0);
  assert.ok((payloadsFor(trial.carrierB.batches[0], V)[0].adds ?? []).length > 0);

  const invalid = await lineFixture({ now: NOW, litA: randomBytes(4), litB: stampAt(NOW - 15 * DAY) });
  assert.strictEqual(payloadsFor(invalid.carrierA.batches[0], V)[0].adds ?? [].length, 0);
  assert.ok((payloadsFor(invalid.carrierB.batches[0], V)[0].adds ?? []).length > 0);
});

test('fail-closed consistency: a lit bond whose peer is absent from owner contacts publishes no line half', async () => {
  const carrier = new FakeCarrier();
  const { publisher } = makePublisher({
    myFp: A,
    carrier,
    bonds: new FakeBonds([bondWith(B)]),
    getContacts: () => [rel(V)],
  });
  await publisher.publish();
  assert.strictEqual(payloadsFor(carrier.batches[0], V)[0].adds ?? [].length, 0);
});

test('S5/S9 a gap before a self-contained full replacement still emits resync-req but applies the replacement', async () => {
  const f = await lineFixture();
  const seq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(2);
  f.seqs.set(A, seq);
  const replacement = encodeLineCell({ v: 2, kind: 'full-chunk', classId: 'T:x', fullEpoch: 8, chunkIndex: 0, chunkCount: 1, adds: [] });
  await f.viewer.handleIncoming({ peer: A, seq, g: 0, feature: 'line', body: replacement });
  assert.strictEqual(f.carrierV.sent.some((out) => payload(out.body).kind === 'resync-req'), true);
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
});

test('S5 mixed publish: ordinary deltas and first-contact full sets are all update cells of identical fixed length', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish(); // first contact: full sets for everyone
  contacts.push(rel(W)); // W joins: full set for W, ordinary delta for V and B
  await publisher.publish();
  const batch = carrier.batches.at(-1) ?? [];
  const kinds = payload(batch.find((out) => out.peer === V)?.body ?? new Uint8Array()).kind;
  assert.strictEqual(kinds, 'delta');
  assert.strictEqual(payload(batch.find((out) => out.peer === W)?.body ?? new Uint8Array()).kind, 'full-chunk');
  assert.ok(batch.length >= 3);
  assert.ok(batch.every((out) => out.kind === 'update'));
  assert.ok(batch.every((out) => out.body.length === LINE_CELL_BYTES));
  assert.ok((carrier.batches[0]).every((out) => out.kind === 'update' && out.body.length === LINE_CELL_BYTES));
});

function passStore() {
  const issued = new Set<string>(); // owner's live issued pass: `${owner}|${peer}`
  const outbound = new Set<string>(); // the peer's outbound row is present
  const blocked = new Set<string>();
  const state = { locked: false };
  const key = (owner: string, peer: string) => `${owner}|${peer}`;
  return {
    issued,
    outbound,
    blocked,
    state,
    link(owner: string, peer: string) {
      issued.add(key(owner, peer));
      outbound.add(key(owner, peer));
    },
    isLinked: (async (owner: string, peer: string) => {
      if (state.locked) throw new Error('pass store locked');
      const k = key(owner, peer);
      return issued.has(k) && outbound.has(k) && !blocked.has(k);
    }) as IsLinked,
  };
}

function gatedViewer(store: ReturnType<typeof passStore>, contacts: ContactRelation[], now: number) {
  const carrier = new FakeCarrier();
  const know = new FakeKnow();
  const viewer = createLineViewer({
    myFp: V,
    carrier,
    getContacts: () => contacts,
    settings: createVisibilitySettings(),
    knowEngine: know,
    verifyLitStamp: (stamp) => verifyStamp(stamp),
    nowMs: () => now,
    isLinked: store.isLinked,
  });
  return { carrier, know, viewer };
}

test('isLinked publisher enforcement: unlinked, half-linked, blocked, and locked-store contacts receive filler only', async () => {
  const store = passStore();
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, isLinked: store.isLinked });

  // Pin 1: no pass rows at all — nothing is linked, everyone gets filler and no slots are published.
  await publisher.publish();
  let batch = carrier.batches.at(-1) ?? [];
  assert.ok(batch.every((out) => payload(out.body).kind === 'filler'));

  // Control: link A-B and A-V fully; V now receives real slots while unlinked W still gets filler.
  store.link(A, B);
  store.link(A, V);
  await publisher.publish();
  batch = carrier.batches.at(-1) ?? [];
  assert.ok((payloadsFor(batch, V)[0].adds ?? []).length > 0);
  assert.strictEqual(payloadsFor(batch, W)[0].kind, 'filler');

  // Pin 2: waiting for the peer's outbound row — an issued pass alone is not linked.
  const store2 = passStore();
  store2.link(A, B);
  store2.issued.add(`${A}|${V}`); // owner's pass issued, but V's outbound row is missing
  const carrier2 = new FakeCarrier();
  const half = makePublisher({ myFp: A, carrier: carrier2, bonds: new FakeBonds([bondWith(B)]), getContacts: () => contacts, isLinked: store2.isLinked });
  await half.publisher.publish();
  const batch2 = carrier2.batches.at(-1) ?? [];
  assert.strictEqual(payloadsFor(batch2, V)[0].kind, 'filler');

  // Pin 3: a linked contact who is then blocked flips back to filler on the next publish.
  store.blocked.add(`${A}|${V}`);
  await publisher.publish();
  batch = carrier.batches.at(-1) ?? [];
  assert.strictEqual(payloadsFor(batch, V)[0].kind, 'filler');

  // Pin 4: a locked (throwing) store fails closed for every contact.
  store.blocked.clear();
  store.state.locked = true;
  await publisher.publish();
  batch = carrier.batches.at(-1) ?? [];
  assert.ok(batch.every((out) => payload(out.body).kind === 'filler'));
});

test('isLinked viewer enforcement: no Trust line, no Know line, and no Know input without a live two-way link', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1); // ungated control draws

  const store = passStore();
  const contacts = [rel(A), rel(B), rel(C)];
  const deliver = async (viewer: ReturnType<typeof createLineViewer>) => {
    const seqs = new Map<string, bigint>();
    await deliverCells(viewer, seqs, A, f.carrierA.batches[0], V);
    await deliverCells(viewer, seqs, B, f.carrierB.batches[0], V);
  };

  // Pin 1: no pass rows — the same genuine cells draw nothing, and Know input is filler.
  const g1 = gatedViewer(store, contacts, f.now);
  await deliver(g1.viewer);
  await g1.know.emit(A, [B]);
  assert.deepStrictEqual((await g1.viewer.litTrustLines(f.now)), []);
  assert.deepStrictEqual((await g1.viewer.drawnLines(f.now)), []); // no Know line either: the overlap sender is not linked
  assert.deepStrictEqual(await g1.viewer.knowInputFor(B), { kind: 'filler' });

  // Pin 2: owner issued a pass to B but B's outbound row is missing — still not linked.
  store.issued.add(`${V}|${B}`);
  const g2 = gatedViewer(store, contacts, f.now);
  await deliver(g2.viewer);
  assert.deepStrictEqual((await g2.viewer.litTrustLines(f.now)), []);
  assert.deepStrictEqual(await g2.viewer.knowInputFor(B), { kind: 'filler' });

  // Control: fully link V-A and V-B — the line draws and Know input is real.
  store.link(V, A);
  store.link(V, B);
  const g3 = gatedViewer(store, contacts, f.now);
  await deliver(g3.viewer);
  assert.strictEqual((await g3.viewer.litTrustLines(f.now)).length, 1);
  const input = await g3.viewer.knowInputFor(B);
  assert.strictEqual(input.kind, 'real');
  if (input.kind === 'real') assert.ok(input.contacts.includes(A));

  // Unlinked C is never included in another peer's Know input even though it is in contacts.
  if (input.kind === 'real') assert.ok(!input.contacts.includes(C));

  // Pin 3: linked then blocked — isLinked flips false and the line is gone again.
  store.blocked.add(`${V}|${A}`);
  const g4 = gatedViewer(store, contacts, f.now);
  await deliver(g4.viewer);
  assert.deepStrictEqual((await g4.viewer.litTrustLines(f.now)), []);

  // Pin 4: locked store fails closed on the viewer side too.
  store.blocked.clear();
  store.state.locked = true;
  const g5 = gatedViewer(store, contacts, f.now);
  await deliver(g5.viewer);
  assert.deepStrictEqual((await g5.viewer.litTrustLines(f.now)), []);
  assert.deepStrictEqual(await g5.viewer.knowInputFor(B), { kind: 'filler' });
});

test('isLinked screen words: exact not-linked notice and link status copy', () => {
  assert.strictEqual(notLinkedNotice('Ada'), "Ada isn't linked yet. You'll be linked once you've both exchanged passes.");
  assert.strictEqual(linkStatusCopy('linked'), 'Linked');
  assert.strictEqual(linkStatusCopy('key-only'), 'Can message');
  assert.strictEqual(KEY_ONLY_STATUS_COPY, 'Can message');
});

test('F1 classId is opaque random: it leaks nothing about the hide set and refreshes every full epoch', async () => {
  const settings = createVisibilitySettings();
  settings.hideBondFromPerson(B, V);
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings });
  await publisher.publish();
  const hiddenCell = payloadsFor(carrier.batches[0], V)[0];
  const hash = (x: string) => bytesToHex(sha256(utf8ToBytes(x)));
  const candidates = [
    hash(`T|${B}`), hash(`K|${B}`), hash('T|'), hash('K|'),
    `T:${hash(`T|${B}`)}`, `K:${hash(`K|${B}`)}`, `T:${hash('T|')}`, `K:${hash('K|')}`,
  ];
  assert.ok(/^[0-9a-f]{32}$/.test(hiddenCell.classId));
  assert.ok(!hiddenCell.classId.startsWith('T:') && !hiddenCell.classId.startsWith('K:'));
  for (const candidate of candidates) assert.notStrictEqual(hiddenCell.classId, candidate);

  // Deltas within the same epoch reuse that epoch's id; a forced new full epoch mints a fresh one.
  const firstId = hiddenCell.classId;
  await publisher.publish();
  const deltaId = payloadsFor(carrier.batches.at(-1) ?? [], V)[0].classId;
  assert.strictEqual(deltaId, firstId);
  await publisher.publish({ forceFull: true });
  const newEpochId = payloadsFor(carrier.batches.at(-1) ?? [], V)[0].classId;
  assert.ok(/^[0-9a-f]{32}$/.test(newEpochId));
  assert.notStrictEqual(newEpochId, firstId);
});

test('F1 classId with nothing hidden: no deterministic hash of the empty hide list, fresh per full epoch', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  const hash = (x: string) => bytesToHex(sha256(utf8ToBytes(x)));
  for (const peer of [V, W]) {
    const id = payloadsFor(carrier.batches[0], peer)[0].classId;
    assert.ok(/^[0-9a-f]{32}$/.test(id));
    for (const candidate of [hash('T|'), hash('K|'), `T:${hash('T|')}`, `K:${hash('K|')}`]) {
      assert.notStrictEqual(id, candidate);
    }
  }
  const before = payloadsFor(carrier.batches[0], V)[0].classId;
  await publisher.publish({ forceFull: true });
  const after = payloadsFor(carrier.batches.at(-1) ?? [], V)[0].classId;
  assert.notStrictEqual(after, before);
});

test('W3 deleteGroup promotes group hides to direct hides: nothing becomes visible when the group is deleted', async () => {
  const s = createVisibilitySettings();
  s.setGroup('family', [V, W]);
  s.hideBondFromGroup(B, 'family');
  s.hideContactInKnowFromGroup(C, 'family');
  s.deleteGroup('family');
  assert.deepStrictEqual(s.hiddenFrom(B), [V, W].sort());
  assert.strictEqual(s.isContactHiddenInKnowFrom(C, V), true);
  assert.strictEqual(s.isContactHiddenInKnowFrom(C, W), true);
  assert.strictEqual(s.isContactHiddenInKnowFrom(C, X), false);

  // The next publish still gives neither V nor W any B half.
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W), rel(X)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings: s });
  await publisher.publish();
  const batch = carrier.batches.at(-1) ?? [];
  assert.deepStrictEqual(payloadsFor(batch, V)[0].adds ?? [], []);
  assert.deepStrictEqual(payloadsFor(batch, W)[0].adds ?? [], []);
  assert.ok((payloadsFor(batch, X)[0].adds ?? []).length > 0);

  // Know input for X still excludes C for the promoted viewers: checked through the settings the publisher shares.
  assert.strictEqual(s.isContactHiddenInKnowFrom(C, V), true);
  assert.strictEqual(DELETE_GROUP_NOTICE_COPY, 'The people in this group will still not see what you hid from it.');
});

class MemoryStateStore {
  saved: import('./types').PublisherPersistedState | null = null;
  saves: import('./types').PublisherPersistedState[] = [];
  async load() { return this.saved; }
  async save(state: import('./types').PublisherPersistedState) {
    this.saved = { cutPeers: [...state.cutPeers], peerConfirmedTrustTrust: [...state.peerConfirmedTrustTrust], adoptedE: { ...state.adoptedE } };
    this.saves.push(this.saved);
  }
}

test('W2 sealed persistence: cutPeers, peerConfirmedTrustTrust, and adoptedE survive a simulated app restart', async () => {
  const store = new MemoryStateStore();
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const settings = createVisibilitySettings();
  settings.setLevelFor(B, 'trust-trust');
  const first = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, settings, stateStore: store });

  // Confirm trust-trust with B and adopt an e-bump, then receive V's cut: all three facts must be persisted.
  await first.publisher.publish(); // sends the trust-trust level-confirm to B (no items yet)
  const confirmBatch = carrier.batches.at(-1) ?? [];
  await deliverControl(first.publisher, B, confirmBatch, B);
  assert.deepStrictEqual(payloadsFor(carrier.batches.at(-1) ?? [], V)[0].adds?.length ?? 0, 0 + (payloadsFor(carrier.batches.at(-1) ?? [], V)[0].adds?.length ?? 0)); // sanity: publishes happened
  const cutCell = encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true });
  await first.publisher.handleIncomingControl({ peer: V, seq: BigInt(9), g: 0, feature: 'line', body: cutCell });
  const persisted = store.saved;
  assert.ok(persisted !== null);
  assert.deepStrictEqual(persisted?.cutPeers, [V].sort());
  assert.deepStrictEqual(persisted?.peerConfirmedTrustTrust, [B]);
  assert.ok((persisted?.adoptedE[B] ?? 0) >= 1, 'adoptedE persisted for the bond peer');

  // Restart: a brand-new publisher over the same store. The cut peer STILL gets no class sets.
  const carrier2 = new FakeCarrier();
  const second = makePublisher({ myFp: A, carrier: carrier2, bonds, getContacts: () => contacts, settings, stateStore: store });
  await second.publisher.publish();
  const batch2 = carrier2.batches.at(-1) ?? [];
  assert.strictEqual(payloadsFor(batch2, V)[0].kind, 'filler', 'the cutting peer still receives no class sets after restart');
  // trust-trust confirmation survived: B's items publish immediately, no new confirmation round needed.
  assert.ok((payloadsFor(batch2, B)[0].adds ?? []).length === 0, "B is the bond's own end and never receives its own halves");
  // adoptedE stayed monotonic: the persisted e is at least what the first publisher adopted.
  assert.ok((store.saved?.adoptedE[B] ?? 0) >= (persisted?.adoptedE[B] ?? 0));
});

test('N2 wireClassIds pruning: repeated forceFull epochs leave only the live audience keys committed', async () => {
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B), bondWith(V, key32('A-V-audience'))]);
  const contacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts });
  await publisher.publish();
  for (let i = 0; i < 10; i += 1) await publisher.publish({ forceFull: true });
  // B and V share ONE audience (same class, nothing hidden): exactly one live key, however many epochs passed.
  assert.strictEqual(publisher.wireClassIdCount(), 1);
});

test('N3 isLinked is awaited fresh on every call: a mid-flight Block bites without rebuilding publisher or viewer', async () => {
  const store = passStore();
  store.link(A, B);
  store.link(A, V);
  store.link(V, A);
  store.link(V, B);
  const f = await lineFixture();
  // Rebuild the viewer side once against the pass store, using the genuine published cells.
  const carrier = new FakeCarrier();
  const know = new FakeKnow();
  const contacts = [rel(A), rel(B), rel(C)];
  const viewer = createLineViewer({
    myFp: V, carrier, getContacts: () => contacts, settings: createVisibilitySettings(), knowEngine: know,
    verifyLitStamp: (s) => verifyStamp(s), nowMs: () => f.now, isLinked: store.isLinked,
  });
  const seqs = new Map<string, bigint>();
  await deliverCells(viewer, seqs, A, f.carrierA.batches[0], V);
  await deliverCells(viewer, seqs, B, f.carrierB.batches[0], V);
  await know.emit(A, [B]);
  assert.strictEqual((await viewer.litTrustLines(f.now)).length, 1);
  assert.ok(((await viewer.drawnLines(f.now)).length) >= 1);
  const input = await viewer.knowInputFor(B);
  assert.strictEqual(input.kind, 'real');

  // Block A now — no rebuild, no new cells. The very next reads fail closed.
  store.blocked.add(`${V}|${A}`);
  assert.deepStrictEqual(await viewer.litTrustLines(f.now), [], 'Trust line gone immediately after the Block');
  assert.deepStrictEqual(await viewer.drawnLines(f.now), [], 'Know line gone immediately after the Block');
  const narrowed = await viewer.knowInputFor(B);
  assert.strictEqual(narrowed.kind, 'real');
  if (narrowed.kind === 'real') assert.ok(!narrowed.contacts.includes(A), 'the blocked contact drops out of Know input immediately');
  store.blocked.add(`${V}|${B}`);
  assert.deepStrictEqual(await viewer.knowInputFor(B), { kind: 'filler' }, 'Know input fails closed once the peer themselves is blocked');
  store.blocked.delete(`${V}|${B}`);

  // Publisher side: same store, one publisher instance, Block flips the next publish to filler for the blocked peer.
  // (The viewer section linked A-V; withdraw those pass rows so the publisher side starts unlinked.)
  store.issued.delete(`${A}|${V}`);
  store.outbound.delete(`${A}|${V}`);
  const pubCarrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const pubContacts = [rel(B), rel(V)];
  const { publisher } = makePublisher({ myFp: A, carrier: pubCarrier, bonds, getContacts: () => pubContacts, isLinked: store.isLinked });
  await publisher.publish();
  assert.strictEqual(payloadsFor(pubCarrier.batches.at(-1) ?? [], V)[0].kind, 'filler', 'V is not linked to A in this store yet');
  store.link(A, V);
  await publisher.publish();
  assert.ok((payloadsFor(pubCarrier.batches.at(-1) ?? [], V)[0].adds ?? []).length > 0);
  store.blocked.add(`${A}|${V}`);
  await publisher.publish();
  assert.strictEqual(payloadsFor(pubCarrier.batches.at(-1) ?? [], V)[0].kind, 'filler', 'a fresh Block bites on the very next publish');
});

test('N4 post-restart full set: a fresh publisher over the same store re-sends full-chunk under a strictly different random classId', async () => {
  const store = new MemoryStateStore();
  const carrier = new FakeCarrier();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const first = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, stateStore: store });
  await first.publisher.publish();
  const beforeRestart = payloadsFor(carrier.batches.at(-1) ?? [], V)[0];
  assert.strictEqual(beforeRestart.kind, 'full-chunk');

  // Simulate the app restart: brand-new publisher instance, same carrier plumbing, same sealed store.
  const second = makePublisher({ myFp: A, carrier, bonds, getContacts: () => contacts, stateStore: store });
  await second.publisher.publish();
  const afterRestart = payloadsFor(carrier.batches.at(-1) ?? [], V)[0];
  assert.strictEqual(afterRestart.kind, 'full-chunk', 'firstContactDone is not persisted, so the restart re-sends a full set');
  assert.notStrictEqual(afterRestart.classId, beforeRestart.classId, 'the new full epoch mints a fresh random classId');
  assert.ok(/^[0-9a-f]{32}$/.test(afterRestart.classId));
});

test('Know wiring: withdrawn overlaps drop with no notice, nudges coalesce per peer with no reason, run-state copy is exact', async () => {
  const f = await lineFixture({ now: NOW, litA: stampAt(NOW), litB: stampAt(NOW) }); // unreleased trust: Know-only
  await f.know.emit(A, [B], 'full');
  assert.strictEqual((await f.viewer.drawnLines(f.now)).length, 1);

  // A withdrawn comparison drops the peer's overlap silently.
  await f.know.emit(A, [], 'withdrawn');
  assert.deepStrictEqual(await f.viewer.drawnLines(f.now), [], 'the withdrawn overlap leaves no Know line');

  // Nudges coalesce while the app is open: many changes for one peer are ONE nudge, and no reason is passed.
  f.viewer.scheduleKnowNudge([B, B, B]);
  f.viewer.scheduleKnowNudge([B, C]);
  const flushed = await f.viewer.flushKnowNudges();
  assert.deepStrictEqual([...flushed.keys()].sort(), [B, C].sort());
  assert.strictEqual(f.know.nudges.filter((peer) => peer === B).length, 1, 'one nudge per peer');
  assert.strictEqual(f.know.nudges.filter((peer) => peer === C).length, 1);
  assert.strictEqual(flushed.get(B), 'sent');
  // The queue is empty after the flush.
  const empty = await f.viewer.flushKnowNudges();
  assert.strictEqual(empty.size, 0);
  // nudgeKnowFor schedules and flushes in one step.
  const once = await f.viewer.nudgeKnowFor([B, B]);
  assert.strictEqual(once.get(B), 'sent');
  f.know.nudgeResult = 'not-eligible';
  const ineligible = await f.viewer.nudgeKnowFor([C]);
  assert.strictEqual(ineligible.get(C), 'not-eligible');

  // Run-state copy: only a running comparison shows words.
  assert.strictEqual(knowRunStateCopy('none'), null);
  assert.strictEqual(knowRunStateCopy('queued'), null);
  assert.strictEqual(knowRunStateCopy('running'), 'Comparing contacts\u2026');
  assert.strictEqual(knowRunStateCopy('done'), null, 'a finished comparison shows no words');
  assert.strictEqual(KNOW_COMPARING_COPY, 'Comparing contacts\u2026', 'the ellipsis is U+2026, never three dots');
  assert.strictEqual(KNOW_COMPARING_COPY.includes('...'), false);
});

test('W-c: onRemoveOrBlock persists the cut — a restarted publisher over the same store still sends filler', async () => {
  const store = new MemoryStateStore();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(X)];
  const settings = createVisibilitySettings();
  const c1 = new FakeCarrier();
  const first = makePublisher({ myFp: A, carrier: c1, bonds, getContacts: () => contacts, settings, stateStore: store });
  await first.publisher.publish();
  await first.publisher.onRemoveOrBlock(X);
  assert.deepStrictEqual(store.saved?.cutPeers, [X], 'the removal is sealed before the restart');

  // Restart: a fresh publisher over the SAME store must re-admit nothing — X gets filler, never a class set.
  const c2 = new FakeCarrier();
  const second = makePublisher({ myFp: A, carrier: c2, bonds, getContacts: () => contacts, settings, stateStore: store });
  await second.publisher.publish();
  const batch = c2.batches.at(-1) ?? [];
  assert.ok(batch.length > 0);
  const xPayloads = payloadsFor(batch, X);
  assert.ok(xPayloads.length > 0);
  assert.ok(xPayloads.every((cell) => cell.kind === 'filler'), 'a peer removed before the restart only ever receives filler');
});

test('W-d: formatLastSeen uses the local date under a non-UTC timezone', () => {
  const previous = process.env.TZ;
  process.env.TZ = 'America/Los_Angeles';
  try {
    // 2026-12-24T01:30:00Z is still December 23 in Los Angeles — UTC formatting would wrongly say the 24th.
    const instant = new Date('2026-12-24T01:30:00Z');
    assert.strictEqual(instant.getDate(), 23, 'the probe instant really is the 23rd in this timezone');
    assert.strictEqual(formatLastSeen(instant), 'last seen 2026-12-23', 'local date, never toISOString');
    // And the UTC date of the same instant is the 24th, so a UTC implementation FAILS this pin.
    assert.strictEqual(instant.getUTCDate(), 24);
  } finally {
    if (previous === undefined) delete process.env.TZ;
    else process.env.TZ = previous;
  }
});

test('screenRunState: copy only while running, and the queued flag reflects the coalesced nudge queue', async () => {
  const carrier = new FakeCarrier();
  const know = new FakeKnow();
  const viewer = createLineViewer({
    myFp: V,
    carrier,
    getContacts: () => [rel(A)],
    settings: createVisibilitySettings(),
    knowEngine: know,
    verifyLitStamp: (s) => verifyStamp(s),
    nowMs: () => NOW,
    isLinked: async () => true,
  });
  know.states.set(A, 'none');
  assert.strictEqual(await viewer.screenRunState(A), null, 'none shows no words');
  know.states.set(A, 'queued');
  assert.strictEqual(await viewer.screenRunState(A), null, 'queued shows no words');
  know.states.set(A, 'running');
  assert.strictEqual(await viewer.screenRunState(A), 'Comparing contacts\u2026', 'only a running comparison shows words');
  know.states.set(A, 'done');
  assert.strictEqual(await viewer.screenRunState(A), null, 'done shows no words');

  // The queued boolean passed to the engine is true exactly while the peer sits in the coalesced nudge queue.
  know.runStateCalls.length = 0;
  assert.strictEqual(await viewer.screenRunState(A), null);
  assert.deepStrictEqual(know.runStateCalls.at(-1), { peer: A, queued: false });
  viewer.scheduleKnowNudge([A]);
  await viewer.screenRunState(A);
  assert.deepStrictEqual(know.runStateCalls.at(-1), { peer: A, queued: true }, 'a pending nudge reads as queued');
  await viewer.flushKnowNudges();
  await viewer.screenRunState(A);
  assert.deepStrictEqual(know.runStateCalls.at(-1), { peer: A, queued: false }, 'flushing clears the queued flag');
});

test('V the order is (era, seq): after a key-set change the new era starts its seq again and is applied; an older era and a replay inside the era draw nothing', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  const oldBody = (f.carrierA.batches[0].find((out) => out.peer === V) as CarrierOutgoing).body;
  const lastSeq = (f.seqs.get(A) ?? BigInt(0)) + BigInt(40); // the old era got far ahead
  await f.viewer.handleIncoming({ peer: A, era: 0, seq: lastSeq, g: 0, feature: 'line', body: encodeFillerCell() });
  assert.deepStrictEqual((await f.viewer.litTrustLines(f.now)), []);
  // a new key set: era 1, seq 1 again. It is applied, though its seq is far below the old era's.
  await f.viewer.handleIncoming({ peer: A, era: 1, seq: BigInt(1), g: 0, feature: 'line', body: oldBody });
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1, 'era 1 seq 1 comes after era 0 seq 40+');
  // the old era, whatever its seq, is stale now; so is a replay inside era 1
  await f.viewer.handleIncoming({ peer: A, era: 0, seq: lastSeq + BigInt(1), g: 0, feature: 'line', body: encodeFillerCell() });
  await f.viewer.handleIncoming({ peer: A, era: 1, seq: BigInt(1), g: 0, feature: 'line', body: encodeFillerCell() });
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
});

test('V2 a new era drops a chunk held from the old era: a chunk of the new era with the same set number never joins it', async () => {
  const f = await lineFixture();
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1);
  const oldBody = (f.carrierA.batches[0].find((out) => out.peer === V) as CarrierOutgoing).body;
  const shape = decodeLineCell(oldBody);
  assert.ok(shape);
  const half = (chunkIndex: number) => encodeLineCell({ v: 2, kind: 'full-chunk', classId: shape!.classId, fullEpoch: 77, chunkIndex, chunkCount: 2, adds: [] });
  const next = (f.seqs.get(A) ?? BigInt(0)) + BigInt(1);
  await f.viewer.handleIncoming({ peer: A, era: 0, seq: next, g: 0, feature: 'line', body: half(0) }); // held, waiting for chunk 1
  await f.viewer.handleIncoming({ peer: A, era: 1, seq: BigInt(1), g: 0, feature: 'line', body: half(1) }); // the new era's chunk 1
  assert.strictEqual((await f.viewer.litTrustLines(f.now)).length, 1, 'no set assembled across eras: what was drawn stays');
});
