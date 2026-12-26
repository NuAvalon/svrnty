/* eslint-disable @typescript-eslint/no-unused-vars -- Archie's verbatim probe block carries the shared test helpers it was written against */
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
  result: 'started' | 'budget-spent' | 'not-mutual' = 'started';
  nudgeResult: 'sent' | 'not-eligible' = 'sent';
  async rerun(peer: string) { this.reruns.push(peer); return this.result; }
  onOverlap(handler: (peer: string, overlap: string[], kind?: 'full' | 'delta' | 'withdrawn') => Promise<void>): void { this.handler = handler; }
  async nudge(peer: string): Promise<'sent' | 'not-eligible'> { this.nudges.push(peer); return this.nudgeResult; }
  async runState(peer: string, _queued: boolean): Promise<KnowRunState> { void _queued; return this.states.get(peer) ?? 'none'; }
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

class MemoryStateStore {
  saved: import('./types').PublisherPersistedState | null = null;
  saves: import('./types').PublisherPersistedState[] = [];
  async load() { return this.saved; }
  async save(state: import('./types').PublisherPersistedState) {
    this.saved = { cutPeers: [...state.cutPeers], peerConfirmedTrustTrust: [...state.peerConfirmedTrustTrust], adoptedE: { ...state.adoptedE } };
    this.saves.push(this.saved);
  }
}


class FlakyStore extends MemoryStateStore {
  fail = 0;
  async load() { if (this.fail > 0) { this.fail--; throw new Error('locked'); } return this.saved; }
}
test('PROBE W2-F1: an unreadable store must not re-admit a cut peer after restart', async () => {
  const store = new FlakyStore();
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V)];
  const settings = createVisibilitySettings();
  const c1 = new FakeCarrier();
  const first = makePublisher({ myFp: A, carrier: c1, bonds, getContacts: () => contacts, settings, stateStore: store });
  await first.publisher.publish();
  const cutCell = encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true });
  await first.publisher.handleIncomingControl({ peer: V, seq: BigInt(9), g: 0, feature: 'line', body: cutCell });
  assert.deepStrictEqual(store.saved?.cutPeers, [V]);
  store.fail = 1;   // the restart's first read fails (locked vault, transient error)
  const c2 = new FakeCarrier();
  const second = makePublisher({ myFp: A, carrier: c2, bonds, getContacts: () => contacts, settings, stateStore: store });
  let threw = false;
  try { await second.publisher.publish(); } catch { threw = true; }
  const batch = c2.batches.at(-1) ?? [];
  const vKind = threw || batch.length === 0 ? 'nothing-sent' : payloadsFor(batch, V)[0].kind;
  console.log('# PROBE F1 publish threw:', threw, 'V gets:', vKind);
  assert.ok(vKind === 'filler' || vKind === 'nothing-sent', 'cut peer V must not get real class sets when the store was unreadable');
});
test('PROBE W2-F2: a failed load must never let a later save overwrite the stored cut list', async () => {
  const store = new FlakyStore();
  store.saved = { cutPeers: [V], peerConfirmedTrustTrust: [], adoptedE: {} };
  store.fail = 1;
  const bonds = new FakeBonds([bondWith(B)]);
  const contacts = [rel(B), rel(V), rel(W)];
  const c = new FakeCarrier();
  const p = makePublisher({ myFp: A, carrier: c, bonds, getContacts: () => contacts, settings: createVisibilitySettings(), stateStore: store });
  try { await p.publisher.publish(); } catch {}
  const cutCell = encodeLineCell({ v: 2, kind: 'delta', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1, cut: true });
  try { await p.publisher.handleIncomingControl({ peer: W, seq: BigInt(3), g: 0, feature: 'line', body: cutCell }); } catch {}
  console.log('# PROBE F2 stored cutPeers now:', JSON.stringify(store.saved?.cutPeers));
  assert.ok((store.saved?.cutPeers ?? []).includes(V), 'V was cut before the restart; it must still be in the stored list');
});
