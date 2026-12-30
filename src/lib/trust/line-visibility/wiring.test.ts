// Piece 4b wiring pins: W1 contact truth, the UpdateCarrier-shaped seam, dark stubs, and the copy contract.
import test from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { NOT_LINKED_COPY } from '../../../components/contacts/not-linked-line';
import type { UpdateCarrier, CarrierIncoming, CarrierOutgoing, ReceiveResult, Hop, LinkState } from '../../carrier/update-carrier';
import { buildContactRelations, createDarkBondsStub, createDarkKnowEngineStub, createDarkLitStampVerifier, wireLineVisibility } from './wiring';
import { decodeLineCell } from './wire';
import { formatLastSeen, linkStatusCopy, notLinkedNotice } from './copy';

function fp(name: string): string {
  return bytesToHex(sha256(utf8ToBytes(`wiring-fp:${name}`)));
}
const OWNER = fp('owner');
const ALICE = fp('alice');
const BOB = fp('bob');
const CAROL = fp('carol');
const DAVE = fp('dave');
const ERIK = fp('erik');
const HANA = fp('hana');

class FakeUpdateCarrier implements UpdateCarrier {
  batches: CarrierOutgoing[][] = [];
  sent: CarrierOutgoing[] = [];
  handlers = new Map<string, Array<(msg: CarrierIncoming) => Promise<void>>>();
  private seqs = new Map<string, bigint>();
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
    this.batches.push(outs);
    return outs.map((out) => ({ peer: out.peer, seq: this.next(out.peer) }));
  }
  async receive(): Promise<ReceiveResult> { return 'delivered'; }
  onDeliver(feature: string, handler: (msg: CarrierIncoming) => Promise<void>): void {
    const list = this.handlers.get(feature) ?? [];
    list.push(handler);
    this.handlers.set(feature, list);
  }
  async tick(): Promise<void> {}
  async keysChanged(): Promise<void> {}
  async hop(): Promise<Hop> { return 'stopped'; }
  async relayHealthNotice(): Promise<boolean> { return false; }
  async endPeer(): Promise<void> {}
  async endSet(): Promise<void> {}
  async announce(): Promise<boolean> { return false; }
  onRelinkNeeded(): void {}
  async relinkNeeded(): Promise<boolean> { return false; }
  async heldRowIds(): Promise<string[]> { return []; }
  onPeerRestored(): void {}
  async linkState(): Promise<LinkState> { return 'ok'; }
  async relinkReading(): Promise<boolean> { return false; }
  onRowReset(): void {}
  onResetHeld(): void {}
  async repair(): Promise<'none' | 'reset' | 'held'> { return 'none'; }
  onPhoneAcked(): void {}
  slotFaults(): number { return 0; }
  sizeFaults(): number { return 0; }
  deliveryFaults(): { thrown: number; unknownTag: number; hooks: number } { return { thrown: 0, unknownTag: 0, hooks: 0 }; }
  partingFaults(): number { return 0; }
  eraFloorFaults(): number { return 0; }
  sendEach(outs: Parameters<UpdateCarrier['sendEach']>[0]): ReturnType<UpdateCarrier['sendEach']> { return this.sendBatch(outs); }
  batchRecorded(): ReturnType<UpdateCarrier['batchRecorded']> { return Promise.resolve(false); }
}

class MemoryStateStore {
  saved: import('./types').PublisherPersistedState | null = null;
  async load() { return this.saved; }
  async save(state: import('./types').PublisherPersistedState) {
    this.saved = { cutPeers: [...state.cutPeers], peerConfirmedTrustTrust: [...state.peerConfirmedTrustTrust], adoptedE: { ...state.adoptedE } };
  }
}

test('the wiring module imports cleanly in Node (no browser-only code pulled in at import time)', async () => {
  const mod = await import('./wiring');
  assert.strictEqual(typeof mod.wireLineVisibility, 'function');
  assert.strictEqual(typeof mod.buildContactRelations, 'function');
});

test('W1 buildContactRelations: knows is true ONLY while isLinked holds; blocked/removed/latched never count', async () => {
  const linkedPeers = new Set([ALICE, BOB, CAROL, DAVE, HANA]); // the pass store says linked for everyone but ERIK
  const isLinked = async (_owner: string, peer: string) => linkedPeers.has(peer);
  const isLatched = async (_owner: string, peer: string) => peer === DAVE;
  const relations = await buildContactRelations({
    myFp: OWNER,
    bookContacts: [
      { fingerprint: ALICE, mutualTrust: true },
      { fingerprint: BOB, blocked: true, mutualTrust: true },
      { fingerprint: CAROL, removed: true, mutualTrust: true },
      { fingerprint: DAVE, mutualTrust: true }, // latched
      { fingerprint: ERIK, mutualTrust: true }, // not linked at all
      { fingerprint: HANA, metadata: { share_settings: { know_origin: 'hand' } } },
    ],
    isLinked,
    isLatched,
  });
  const byFp = new Map(relations.map((r) => [r.fp, r]));
  assert.deepStrictEqual(byFp.get(ALICE), { fp: ALICE, knows: true, linked: true, mutualTrust: true, handAdded: false });
  for (const fpv of [BOB, CAROL, DAVE, ERIK]) {
    assert.deepStrictEqual(byFp.get(fpv), { fp: fpv, knows: false, linked: false, mutualTrust: false, handAdded: false }, `${fpv}: never known`);
  }
  assert.strictEqual(byFp.get(HANA)?.knows, true);
  assert.strictEqual(byFp.get(HANA)?.handAdded, true, 'the hand-added road reads through metadata');
  assert.strictEqual(byFp.get(ALICE)?.handAdded, false);

  // A throwing store fails closed for everyone.
  const throwing = await buildContactRelations({
    myFp: OWNER,
    bookContacts: [{ fingerprint: ALICE, mutualTrust: true }],
    isLinked: async () => { throw new Error('locked'); },
  });
  assert.strictEqual(throwing[0].knows, false);
  assert.strictEqual(throwing[0].linked, false);
});

test('W1 end-to-end: blocked/removed/latched/unlinked contacts get filler only and never enter Know input', async () => {
  const linkedPeers = new Set([ALICE, BOB, CAROL, DAVE, HANA]);
  const isLinked = async (_owner: string, peer: string) => linkedPeers.has(peer);
  const isLatched = async (_owner: string, peer: string) => peer === DAVE;
  const carrier = new FakeUpdateCarrier();
  const book = [
    { fingerprint: ALICE, mutualTrust: true },
    { fingerprint: BOB, blocked: true },
    { fingerprint: CAROL, removed: true },
    { fingerprint: DAVE },
    { fingerprint: ERIK },
    { fingerprint: HANA },
  ];
  const { publisher, viewer } = wireLineVisibility({
    myFp: OWNER,
    carrier,
    getBookContacts: () => book,
    isLinked,
    isLatched,
    stateStore: new MemoryStateStore(),
  });
  await publisher.publish();
  const batch = carrier.batches.at(-1) ?? [];
  assert.ok(batch.length > 0);
  const kindFor = (peer: string) => decodeLineCell((batch.find((out) => out.peer === peer) as CarrierOutgoing).body).kind;
  assert.strictEqual(kindFor(ALICE), 'full-chunk', 'the genuinely linked contact receives a real set');
  for (const peer of [BOB, CAROL, DAVE, ERIK]) {
    assert.strictEqual(kindFor(peer), 'filler', `${peer}: no class membership, filler only`);
  }
  // Every cell is a fixed-length update cell on the line feature.
  for (const out of batch) {
    assert.strictEqual(out.kind, 'letter');
    assert.strictEqual(out.feature, 'line');
  }
  // Know input for ALICE contains none of the blocked/removed/latched/unlinked contacts.
  const input = await viewer.knowInputFor(ALICE);
  assert.strictEqual(input.kind, 'real');
  if (input.kind === 'real') {
    for (const peer of [BOB, CAROL, DAVE, ERIK]) assert.ok(!input.contacts.includes(peer), `${peer} never enters Know input`);
    assert.ok(input.contacts.includes(HANA));
  }
  // And the unlinked/blocked/latched/removed peers themselves get filler Know input.
  for (const peer of [BOB, CAROL, DAVE, ERIK]) {
    assert.deepStrictEqual(await viewer.knowInputFor(peer), { kind: 'filler' });
  }
});

test('carrier seam: breakKind marks remove/block/hide/break publishes; Trust lines stay dark with the stub bonds', async () => {
  const isLinked = async () => true;
  const carrier = new FakeUpdateCarrier();
  const book = [{ fingerprint: ALICE, mutualTrust: true }, { fingerprint: HANA }];
  const { publisher, viewer } = wireLineVisibility({ myFp: OWNER, carrier, getBookContacts: () => book, isLinked, stateStore: new MemoryStateStore() });
  await publisher.publish();
  const ordinary = carrier.batches.at(-1) ?? [];
  assert.ok(ordinary.every((out) => out.breakKind !== true), 'an ordinary publish is not break-kind');

  await publisher.onRemoveOrBlock(HANA);
  const breaking = carrier.batches.at(-1) ?? [];
  assert.ok(breaking.length > 0);
  assert.ok(breaking.every((out) => out.breakKind === true), 'remove/block publishes are break-kind');
  assert.ok(breaking.every((out) => out.kind === 'letter' && out.feature === 'line'));

  await publisher.onHideBond(ALICE);
  const hidden = carrier.batches.at(-1) ?? [];
  assert.ok(hidden.every((out) => out.breakKind === true), 'hide publishes are break-kind');

  // Dark stubs: no lit bonds -> no halves ever published, and the viewer draws no Trust lines.
  assert.deepStrictEqual(await viewer.litTrustLines(), [], 'Trust lines stay dark until the bond store lands');
  assert.deepStrictEqual(await viewer.drawnLines(), []);
  const bondsStub = createDarkBondsStub();
  assert.deepStrictEqual(await bondsStub.listLit(), []);
  assert.strictEqual(await bondsStub.bumpE(ALICE), 1);
  assert.strictEqual(await bondsStub.bumpE(ALICE), 2, 'in-memory epoch increments');
  assert.strictEqual(createDarkLitStampVerifier()(new Uint8Array(9), OWNER).valid, false);
  const knowStub = createDarkKnowEngineStub();
  assert.strictEqual(await knowStub.rerun(ALICE), 'not-mutual');
  assert.strictEqual(await knowStub.nudge(ALICE), 'not-eligible');
  assert.strictEqual(await knowStub.runState(ALICE, false), 'none');
  assert.strictEqual(await knowStub.runState(ALICE, true), 'none', 'the dark stub reads none even while queued');
});

test('copy contract: single source for the not-linked words, capitalised Linked, local-date last seen', () => {
  assert.strictEqual(notLinkedNotice('Ada'), NOT_LINKED_COPY.line('Ada'));
  assert.strictEqual(notLinkedNotice('Ada'), "Ada isn't linked yet. You'll be linked once you've both exchanged passes.");
  assert.strictEqual(linkStatusCopy('linked'), 'Linked');
  assert.strictEqual(linkStatusCopy('key-only'), 'Can message');
  assert.strictEqual(formatLastSeen(new Date(2026, 11, 24, 0, 30, 0)), 'last seen 2026-12-24', 'local midnight edge: already the new day');
  assert.strictEqual(formatLastSeen(new Date(2026, 11, 23, 23, 59, 0)), 'last seen 2026-12-23');
});
