// src/lib/identity/is-linked.test.ts
// Gate for isLinked, the one authoritative LINKED reading: not latched, their outbound row held, a live pass issued to them; every doubt is false.
// The real-store cases run the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/is-linked.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { blockLatchPortsFor, createCarrierStorePorts, initSessionKey, isLinked, issueGatePass, linkedOrThrow, linkedPortsForMany, lockSession, setLinkedCarrierStoresHolder, setOutboundGatePass, type LinkedPorts } from '@/lib/identity/client-store';
import { carrierRelinkReading, carrierRowId, createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierKeySets, type CarrierTransport, type PeerState } from '@/lib/carrier/update-carrier';
import { pairKeyId } from '@/lib/carrier/update-seal';
import { peerTagFor, sealedSide, type SealedSide } from '@/lib/carrier/carrier-store-test-fixture';
import type { SealedCarrierStores } from '@/lib/carrier/carrier-store';
import { testStoredSize } from '@/lib/carrier/carrier-size-test-kit';

const PASS = 'is-linked-test-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ab`.repeat(16);
const P = 'c1'.repeat(32);
const OTHER = 'e3'.repeat(32);
const NOT_LATCHED = async () => false;

/** Fake facts: each one true, false, or a throw ('x'). */
function ports(f: { latched: boolean | 'x'; relink?: boolean | 'x'; outbound: boolean | 'x'; issued: string[] | 'x' }): LinkedPorts {
  const val = <T,>(v: T | 'x'): Promise<T> => (v === 'x' ? Promise.reject(new Error('unreadable')) : Promise.resolve(v));
  return { latched: () => val(f.latched), relink: () => val(f.relink ?? false), hasOutbound: () => val(f.outbound), issuedPeers: () => val(f.issued) };
}

const PAIR_KEY = new Uint8Array(32).fill(9);
const carrierRowOf = (peer: string) => carrierRowId(peer, pairKeyId(PAIR_KEY));

function peerState(over: Partial<PeerState> = {}): PeerState {
  return { nextSeq: '1', recvEpoch: null, out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false, ...over };
}

function repairPorts(restoredAt: number | null) {
  return {
    canaryOpens: async () => true,
    resetRow: async () => 'absent' as const,
    resetsAt: async () => [] as number[],
    noteReset: async () => undefined,
    rebaseResets: async () => undefined,
    restoredAt: async () => restoredAt,
  };
}

/** A carrier store holder row set for one pair; rowsOf is the sealed-store shape the default Linked port asks for. */
async function carrierHolder(peer: string, opts: { relinkRow?: boolean; relinkOwed?: boolean; relinkUnreadable?: boolean; rowUnreadable?: boolean; restoredAt?: number | null; proved?: boolean } = {}) {
  const store = memoryCarrierStore();
  const row = carrierRowOf(peer);
  await store.putRow(row, peerState({ relinkOwed: opts.relinkOwed === true, recvEpoch: opts.proved ? 'aa'.repeat(16) : null }));
  if (opts.relinkRow) await store.setRelink(peer, 'pass1');
  store.rowsOf = async (p) => (await store.rows()).filter((r) => r.startsWith(`${p}:`));
  if (opts.relinkUnreadable) store.getRelink = async () => { throw new Error('unreadable relink row'); };
  if (opts.rowUnreadable) store.getRow = async () => { throw new Error('unreadable carrier row'); };
  const restoredAt = opts.restoredAt ?? null;
  const device = Object.assign(memoryDeviceStore(), {
    getRestoredAt: async () => restoredAt,
    setRestoredAt: async () => undefined,
  });
  const repairs = repairPorts(restoredAt);
  const stores: SealedCarrierStores = {
    store,
    device,
    repairs,
    resetRow: async () => 'absent',
    canaryOpens: async () => true,
    layout: async () => ({ gen: '00', row: '', relink: '', count: '', resets: '', owner: '', canary: '', restored: '', due: '', sent: '', parting: '', era: '' }),
  };
  const carrier = createUpdateCarrier({
    me: OTHER,
    keys: async () => ({ current: { key: PAIR_KEY, passId: 'pass1' }, others: [] }),
    transport: { storedSize: testStoredSize, depositBatch: async (cells: { peer: string; sealed: Uint8Array }[]) => cells.map((c) => ({ peer: c.peer, mailboxAck: true })) } as unknown as CarrierTransport,
    store,
    device: memoryDeviceStore(),
    repairs,
    gOf: async () => 0,
    now: () => 0,
  });
  return { store, stores, carrier, row };
}

async function realLinkedOwner(o: string, peer = P): Promise<void> {
  await issueGatePass(o, peer);
  await setOutboundGatePass(o, { peer, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
}

const OLD_PAIR_KEY = new Uint8Array(32).fill(7);
const ackTransport = (): CarrierTransport => ({ storedSize: testStoredSize,
  depositBatch: async (cells) => cells.map((c) => ({ peer: c.peer, mailboxAck: true })),
});

/** A real sealed carrier store (AES-GCM rows over the in-memory KV fixture) with its carrier, for the round-2 Linked readings. */
function realSealedCarrier(o: string, keys?: (peer: string) => Promise<CarrierKeySets | null>) {
  const side = sealedSide(o);
  const carrier = createUpdateCarrier({
    me: o,
    keys: keys ?? (async () => ({ current: { key: PAIR_KEY, passId: 'pass1' }, others: [] })),
    transport: ackTransport(),
    store: side.store,
    device: side.device,
    repairs: side.repairs,
    gOf: async () => 0,
    now: () => 0,
  });
  return { side, carrier };
}

async function sealedRowStorageKey(side: SealedSide, peer: string, key = PAIR_KEY): Promise<string> {
  return `${(await side.layout()).row}${await peerTagFor(side.owner)(peer)}:${pairKeyId(key)}`;
}

async function sealedRelinkStorageKey(side: SealedSide, peer: string): Promise<string> {
  return `${(await side.layout()).relink}${await peerTagFor(side.owner)(peer)}`;
}

/** Flip one character of the stored ciphertext so the row is there, sealed-store listing can drop it, and opening it fails. */
function tamperSealedBytes(side: SealedSide, key: string): void {
  const parsed = JSON.parse(side.kv.map.get(key)!) as { ciphertext: string };
  parsed.ciphertext = (parsed.ciphertext[0] === 'A' ? 'B' : 'A') + parsed.ciphertext.slice(1);
  side.kv.map.set(key, JSON.stringify(parsed));
}

test('L1 TABLE: linked only when not latched AND outbound held AND a pass issued to them; each fact missing or unreadable alone is not linked', async () => {
  const o = owner();
  const cases: Array<[Parameters<typeof ports>[0], boolean]> = [
    [{ latched: false, outbound: true, issued: [P] }, true],
    [{ latched: true, outbound: true, issued: [P] }, false],
    [{ latched: 'x', outbound: true, issued: [P] }, false],
    [{ latched: false, outbound: false, issued: [P] }, false],
    [{ latched: false, outbound: 'x', issued: [P] }, false],
    [{ latched: false, outbound: true, issued: [] }, false],
    [{ latched: false, outbound: true, issued: 'x' }, false],
  ];
  for (const [f, want] of cases) assert.equal(await isLinked(o, P, ports(f)), want, JSON.stringify(f));
});

test('L2 SAME PERSON: a pass issued to a different fingerprint does not link this one; a non-canonical id is never linked', async () => {
  const o = owner();
  assert.equal(await isLinked(o, P, ports({ latched: false, outbound: true, issued: [OTHER] })), false);
  assert.equal(await isLinked(o, P.toUpperCase(), ports({ latched: false, outbound: true, issued: [P.toUpperCase()] })), false);
  assert.equal(await isLinked(o, 'Alice', ports({ latched: false, outbound: true, issued: ['Alice'] })), false);
});

test('L3 LATCHED IS READ FIRST: a latched person is not linked, and their lists are not even read', async () => {
  const o = owner();
  let read = 0;
  const p: LinkedPorts = { latched: async () => true, relink: async () => (read++, false), hasOutbound: async () => (read++, true), issuedPeers: async () => (read++, [P]) };
  assert.equal(await isLinked(o, P, p), false);
  assert.equal(read, 0);
});

test('L4 REAL STORE, real wiring: issued + outbound reads linked; issued alone, outbound alone or someone else\'s row does not; locked reads not linked', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await isLinked(o, P), false, 'nothing held');
  await issueGatePass(o, P);
  assert.equal(await isLinked(o, P), false, 'issued alone');
  await setOutboundGatePass(o, { peer: OTHER, passId: 'aa'.repeat(16), pass: 'bb'.repeat(32), peerMailboxId: `mbx2_${'cc'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  assert.equal(await isLinked(o, P), false, "someone else's outbound row");
  await setOutboundGatePass(o, { peer: P, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  assert.equal(await isLinked(o, P), true, 'both lists name them, no latch');
  assert.equal(await isLinked(o, OTHER), false, 'outbound alone');
  lockSession();
  assert.equal(await isLinked(o, P), false, 'locked');
});

test('L5 REAL STORE, real latch: a linked person who is then latched (blocked or removed) is not linked, though both lists still name them', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await issueGatePass(o, P);
  await setOutboundGatePass(o, { peer: P, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  assert.equal(await isLinked(o, P), true);
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  await latch.setLatched(await pairIdFor(P), 'local');
  assert.equal(await isLinked(o, P), false, 'latched + listed both ways = not linked');
});

test('L6 REAL STORE, their side: a person who removed ME (a remote latch row on this device) is not linked either', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await issueGatePass(o, P);
  await setOutboundGatePass(o, { peer: P, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  assert.equal(await isLinked(o, P), true);
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  await latch.setLatched(await pairIdFor(P), 'remote');
  assert.equal(await isLinked(o, P), false, 'a bond the other side ended is not a channel');
});

test('L7 THE THROWING READ, one rule: the same answers as isLinked when every fact reads; each fact that can not be read REJECTS instead of answering not linked', async () => {
  const o = owner();
  const reads: Array<[Parameters<typeof ports>[0], boolean]> = [
    [{ latched: false, outbound: true, issued: [P] }, true],
    [{ latched: true, outbound: true, issued: [P] }, false],
    [{ latched: false, relink: true, outbound: true, issued: [P] }, false],
    [{ latched: false, outbound: false, issued: [P] }, false],
    [{ latched: false, outbound: true, issued: [OTHER] }, false],
  ];
  for (const [f, want] of reads) {
    assert.equal(await linkedOrThrow(o, P, ports(f)), want, JSON.stringify(f));
    assert.equal(await isLinked(o, P, ports(f)), want, `isLinked agrees: ${JSON.stringify(f)}`);
  }
  const fails: Array<Parameters<typeof ports>[0]> = [
    { latched: 'x', outbound: true, issued: [P] },
    { latched: false, relink: 'x', outbound: true, issued: [P] },
    { latched: false, outbound: 'x', issued: [P] },
    { latched: false, outbound: true, issued: 'x' },
  ];
  for (const f of fails) {
    await assert.rejects(linkedOrThrow(o, P, ports(f)), /unreadable/, JSON.stringify(f));
    assert.equal(await isLinked(o, P, ports(f)), false, `isLinked still answers false: ${JSON.stringify(f)}`);
  }
  // A latched person's lists are not read here either: unreadable lists behind a latch still answer, not linked.
  assert.equal(await linkedOrThrow(o, P, ports({ latched: true, outbound: 'x', issued: 'x' })), false);
  // An id that is not canonical reads nothing and is not linked.
  assert.equal(await linkedOrThrow(o, 'not-an-id', ports({ latched: 'x', outbound: 'x', issued: 'x' })), false);
});

test('L8 REAL STORE, the throwing read: linked reads true unlocked; with the session LOCKED it rejects, where isLinked answers false', async () => {
  const o = owner();
  await initSessionKey(PASS);
  await issueGatePass(o, P);
  await setOutboundGatePass(o, { peer: P, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  assert.equal(await linkedOrThrow(o, P), true, 'control: linked while unlocked');
  lockSession();
  await assert.rejects(linkedOrThrow(o, P), 'locked is not an answer');
  assert.equal(await isLinked(o, P), false);
});

test('L9 READ ORDER: relink is asked after the latch and before either pass list, and relink true ends the reading there', async () => {
  const o = owner();
  let read = 0;
  const p: LinkedPorts = {
    latched: async () => false,
    relink: async () => true,
    hasOutbound: async () => (read++, true),
    issuedPeers: async () => (read++, [P]),
  };
  assert.equal(await linkedOrThrow(o, P, p), false);
  assert.equal(await isLinked(o, P, p), false);
  assert.equal(read, 0, 'the pass facts are not read once relink answers true');

  read = 0;
  const latched: LinkedPorts = {
    latched: async () => true,
    relink: async () => (read++, true),
    hasOutbound: async () => (read++, true),
    issuedPeers: async () => (read++, [P]),
  };
  assert.equal(await linkedOrThrow(o, P, latched), false);
  assert.equal(read, 0, 'the latch still wins before relink');
});

test('L10 NON-CANONICAL ID: plainly not linked and no port is called', async () => {
  const o = owner();
  const calls: string[] = [];
  const p: LinkedPorts = {
    latched: async () => (calls.push('latched'), false),
    relink: async () => (calls.push('relink'), false),
    hasOutbound: async () => (calls.push('outbound'), true),
    issuedPeers: async () => (calls.push('issued'), [P]),
  };
  assert.equal(await linkedOrThrow(o, 'not-an-id', p), false);
  assert.equal(await isLinked(o, 'not-an-id', p), false);
  assert.deepEqual(calls, []);
});

test('L11 CARRIER READING ITSELF: no record is fine, a relink row or an owed row answers yes, and an unreadable row rejects', async () => {
  const plain = await carrierHolder(P);
  assert.equal(await carrierRelinkReading(P, plain.store, plain.store.rowsOf!), false, 'no relink row and no owed row');

  const flagged = await carrierHolder(P, { relinkRow: true });
  assert.equal(await carrierRelinkReading(P, flagged.store, flagged.store.rowsOf!), true, 'the standing row answers yes whatever its pass id');

  const owed = await carrierHolder(P, { relinkOwed: true });
  assert.equal(await carrierRelinkReading(P, owed.store, owed.store.rowsOf!), true, 'a held row owing the report answers yes');

  const badRelink = await carrierHolder(P, { relinkUnreadable: true });
  await assert.rejects(carrierRelinkReading(P, badRelink.store, badRelink.store.rowsOf!), /unreadable relink row/, 'no catch inside the one reading');
  assert.equal(await badRelink.carrier.linkState(P), 'relink', 'the carrier keeps its own fail-closed answer');

  const badRow = await carrierHolder(P, { rowUnreadable: true });
  await assert.rejects(carrierRelinkReading(P, badRow.store, badRow.store.rowsOf!), /unreadable carrier row/);
  assert.equal(await badRow.carrier.linkState(P), 'relink');
});

test('L12 DEFAULT HOLDER, STATE TABLE: relink hides a fully mutual pair through both readers; reconnecting and ok change nothing', async () => {
  await initSessionKey(PASS);
  try {
    const cases: Array<{ name: string; opts: Parameters<typeof carrierHolder>[1]; linked: boolean; state: string }> = [
      { name: 'relink row present', opts: { relinkRow: true }, linked: false, state: 'relink' },
      { name: 'held row owing relink', opts: { relinkOwed: true }, linked: false, state: 'relink' },
      { name: 'reconnecting', opts: { restoredAt: 1 }, linked: true, state: 'reconnecting' },
      { name: 'ok', opts: { restoredAt: 1, proved: true }, linked: true, state: 'ok' },
    ];
    for (const c of cases) {
      const o = owner();
      await realLinkedOwner(o);
      const h = await carrierHolder(P, c.opts);
      setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
      assert.equal(await h.carrier.linkState(P), c.state, c.name);
      assert.equal(await linkedOrThrow(o, P), c.linked, `${c.name}: throwing read`);
      assert.equal(await isLinked(o, P), c.linked, `${c.name}: quiet read`);
    }
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L13 DEFAULT HOLDER, UNREADABLE RELINK: isLinked answers false, linkedOrThrow rejects, and the carrier still answers relink', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o);
    const h = await carrierHolder(P, { relinkUnreadable: true });
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
    assert.equal(await isLinked(o, P), false);
    await assert.rejects(linkedOrThrow(o, P), /unreadable relink row/);
    assert.equal(await h.carrier.linkState(P), 'relink');
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L14 HOLDER EMPTIES: not expected says nothing; expected but missing, another owner, or locked all refuse the reading', async () => {
  await initSessionKey(PASS);
  try {
    const dark = owner();
    await realLinkedOwner(dark);
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
    assert.equal(await linkedOrThrow(dark, P), true, 'not expected: unchanged');
    assert.equal(await isLinked(dark, P), true, 'not expected: unchanged');

    const empty = owner();
    await realLinkedOwner(empty);
    setLinkedCarrierStoresHolder({ state: 'expected', owner: null });
    assert.equal(await isLinked(empty, P), false, 'expected but not there');
    await assert.rejects(linkedOrThrow(empty, P), /expected/);

    const a = owner();
    const b = owner();
    await realLinkedOwner(b);
    const h = await carrierHolder(P);
    setLinkedCarrierStoresHolder({ state: 'expected', owner: a, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
    assert.equal(await isLinked(b, P), false, 'stores filled for another owner never answer');
    await assert.rejects(linkedOrThrow(b, P), /none are filled/);

    const locked = owner();
    await realLinkedOwner(locked);
    setLinkedCarrierStoresHolder({ state: 'expected', owner: locked, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
    assert.equal(await linkedOrThrow(locked, P), true, 'control: filled for this owner');
    lockSession();
    assert.equal(await isLinked(locked, P), false, 'after a lock');
    await assert.rejects(linkedOrThrow(locked, P));
    await initSessionKey(PASS);
    assert.equal(await isLinked(locked, P), false, 'the lock left it expected but empty');
    await assert.rejects(linkedOrThrow(locked, P), /none are filled/);
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L15 REAL CARRIER STORES IN THE HOLDER: the carrier-held row reading carries the standing row and an owed row into both Linked readers', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o);
    const stores = createCarrierStorePorts(o);
    const carrier = createUpdateCarrier({
      me: o,
      keys: async () => ({ current: { key: PAIR_KEY, passId: 'pass1' }, others: [] }),
      transport: { storedSize: testStoredSize, depositBatch: async (cells: { peer: string; sealed: Uint8Array }[]) => cells.map((c) => ({ peer: c.peer, mailboxAck: true })) } as unknown as CarrierTransport,
      store: stores.store,
      device: stores.device,
      repairs: stores.repairs,
      gOf: async () => 0,
      now: () => 0,
    });
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores, heldRowIds: carrier.heldRowIds });
    assert.equal(await linkedOrThrow(o, P), true, 'control: no carrier record says nothing');
    assert.equal(await isLinked(o, P), true);

    await stores.store.setRelink(P, 'pass1');
    assert.equal(await linkedOrThrow(o, P), false, 'the sealed standing row wins');
    assert.equal(await isLinked(o, P), false);

    await stores.store.setRelink(P, null);
    await stores.store.putRow(carrierRowOf(P), peerState({ relinkOwed: true }));
    assert.equal((await stores.store.rowsOf!(P)).length, 1, 'the sealed store lists the pair row');
    assert.equal(await linkedOrThrow(o, P), false, 'the sealed owed row wins');
    assert.equal(await isLinked(o, P), false);
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L17 REAL SEALED STORE, DAMAGED HELD ROW: intact owed row is not linked; one changed character makes the throwing read reject while the carrier still answers relink', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o);
    const { side, carrier } = realSealedCarrier(o);
    const row = carrierRowOf(P);
    await side.store.putRow(row, peerState({ relinkOwed: true }));
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: side, heldRowIds: carrier.heldRowIds });

    assert.equal(await carrier.linkState(P), 'relink', 'control: the carrier reads the owed row');
    assert.equal(await carrier.relinkReading(P), true, 'control: a real yes');
    assert.equal(await linkedOrThrow(o, P), false, 'control: the intact owed row is not linked');
    assert.equal(await isLinked(o, P), false);
    assert.deepEqual(await side.store.rowsOf!(P), [row], 'control: the intact row is listed');

    tamperSealedBytes(side, await sealedRowStorageKey(side, P));
    assert.deepEqual(await side.store.rowsOf!(P), [], 'the open-only listing drops the damaged row');
    assert.equal(await carrier.linkState(P), 'relink', 'the carrier still fails closed');
    await assert.rejects(carrier.relinkReading(P), 'the reading for a sentence throws, it is no yes');
    await assert.rejects(linkedOrThrow(o, P), 'the damaged row is never read as absent');
    assert.equal(await isLinked(o, P), false);
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L18 REAL SEALED STORE, LEFTOVER ROW: a row of a key set the keys no longer name does not count against the pair', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o);
    const { side, carrier } = realSealedCarrier(o);
    const leftover = carrierRowId(P, pairKeyId(OLD_PAIR_KEY));
    await side.store.putRow(leftover, peerState({ relinkOwed: true }));
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: side, heldRowIds: carrier.heldRowIds });

    assert.deepEqual(await side.store.rowsOf!(P), [leftover], 'the pair-tag listing can still see the leftover row');
    assert.deepEqual(await carrier.heldRowIds(P), [carrierRowOf(P)], 'the carrier reads only the key set its keys name today');
    assert.equal(await carrier.linkState(P), 'ok');
    assert.equal(await linkedOrThrow(o, P), true, 'Linked reads the same rows as the carrier');
    assert.equal(await isLinked(o, P), true);
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L19 ANYTHING BUT PLAIN FALSE IS NOT LINKED: undefined, null and a string from the relink port fail closed through both readers', async () => {
  const o = owner();
  for (const answer of [undefined, null, 'relink'] as unknown[]) {
    const p: LinkedPorts = {
      latched: async () => false,
      relink: async () => answer as boolean,
      hasOutbound: async () => true,
      issuedPeers: async () => [P],
    };
    assert.equal(await linkedOrThrow(o, P, p), false, String(answer));
    assert.equal(await isLinked(o, P, p), false, String(answer));
  }
});

test('L20 SETTER REFUSES A FILLED HOLDER WITHOUT heldRowIds', async () => {
  const h = await carrierHolder(P);
  assert.throws(
    () => setLinkedCarrierStoresHolder({ state: 'expected', owner: owner(), stores: h.stores } as unknown as Parameters<typeof setLinkedCarrierStoresHolder>[0]),
    /malformed store holder/,
  );
  setLinkedCarrierStoresHolder({ state: 'not-expected' });
});

test('L21 heldRowIds ONLY READS: Linked asking about an unhandled peer does not make the carrier visit that peer on its next full pass', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    const q = 'd4'.repeat(32);
    await realLinkedOwner(o, q);
    const { side, carrier } = realSealedCarrier(o);
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: side, heldRowIds: carrier.heldRowIds });
    assert.equal(await linkedOrThrow(o, q), true, 'control: Linked can ask about the peer');
    assert.equal(await isLinked(o, q), true);

    const original = side.store.getRow.bind(side.store);
    const reads: string[] = [];
    side.store.getRow = async (row: string) => {
      reads.push(row);
      return original(row);
    };
    await carrier.tick(0);
    assert.equal(reads.includes(carrierRowOf(q)), false, 'the peer was never registered by the read-only export');
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L22 REAL SEALED STORE, DAMAGED RELINK ROW: linkedOrThrow rejects and isLinked answers false', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o);
    const { side, carrier } = realSealedCarrier(o);
    await side.store.setRelink(P, 'pass1');
    tamperSealedBytes(side, await sealedRelinkStorageKey(side, P));
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: side, heldRowIds: carrier.heldRowIds });

    assert.equal(await carrier.linkState(P), 'relink', 'the carrier keeps its fail-closed answer');
    await assert.rejects(linkedOrThrow(o, P), 'the standing row is never read as absent');
    assert.equal(await isLinked(o, P), false);
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L23 ONE TABLE, REAL SEALED STORE: Linked is not-linked-or-throws exactly when the carrier answers relink', async () => {
  await initSessionKey(PASS);
  try {
    const cases: Array<'none' | 'relink-row' | 'held-owing' | 'damaged-held' | 'leftover'> = ['none', 'relink-row', 'held-owing', 'damaged-held', 'leftover'];
    for (const kind of cases) {
      const o = owner();
      await realLinkedOwner(o);
      const { side, carrier } = realSealedCarrier(o);
      if (kind === 'relink-row') await side.store.setRelink(P, 'pass1');
      if (kind === 'held-owing' || kind === 'damaged-held') await side.store.putRow(carrierRowOf(P), peerState({ relinkOwed: true }));
      if (kind === 'damaged-held') tamperSealedBytes(side, await sealedRowStorageKey(side, P));
      if (kind === 'leftover') await side.store.putRow(carrierRowId(P, pairKeyId(OLD_PAIR_KEY)), peerState({ relinkOwed: true }));
      setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: side, heldRowIds: carrier.heldRowIds });

      const carrierRelink = (await carrier.linkState(P)) === 'relink';
      let threw = false;
      let answer: boolean | null = null;
      try {
        answer = await linkedOrThrow(o, P);
      } catch {
        threw = true;
      }
      assert.equal(threw || answer === false, carrierRelink, `${kind}: the throwing reader agrees`);
      assert.equal(await isLinked(o, P), !carrierRelink, `${kind}: the quiet reader agrees`);
    }
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L24 heldRowIds EXPORT: current, waiting and leaving row ids in the carrier reading order; no keys is empty and unreadable keys throw', async () => {
  const waitingKey = new Uint8Array(32).fill(3);
  const leavingKey = new Uint8Array(32).fill(4);
  const keys = async (peer: string): Promise<CarrierKeySets | null> => peer === P
    ? {
        current: { key: PAIR_KEY, passId: 'current-pass' },
        others: [
          { key: waitingKey, state: 'waiting', passId: 'waiting-pass' },
          { key: leavingKey, state: 'leaving', passId: 'leaving-pass' },
        ],
      }
    : null;
  const { carrier } = realSealedCarrier(owner(), keys);
  assert.deepEqual(await carrier.heldRowIds(P), [
    carrierRowId(P, pairKeyId(PAIR_KEY)),
    carrierRowId(P, pairKeyId(waitingKey)),
    carrierRowId(P, pairKeyId(leavingKey)),
  ]);
  assert.deepEqual(await carrier.heldRowIds(OTHER), [], 'no keys means no rows');

  const bad = realSealedCarrier(owner(), async () => {
    throw new Error('keys unreadable');
  });
  await assert.rejects(bad.carrier.heldRowIds(P), /keys unreadable/);
});

test('L16 NO PERSON-STEP WORD: the new Linked and carrier-reading sections carry none', () => {
  const needle = ['in', 'vite'].join('');
  const client = readFileSync(join(__dirname, 'client-store.ts'), 'utf8');
  const holder = client.slice(client.indexOf('The carrier stores Linked may read'), client.indexOf('/** Lock the session'));
  const gate = client.slice(client.indexOf('The four facts LINKED reads'), client.indexOf('export type GrantTrustResult'));
  const linked = holder + gate;
  const carrier = readFileSync(join(__dirname, '../carrier/update-carrier.ts'), 'utf8');
  const reading = carrier.slice(carrier.indexOf('export async function carrierRelinkReading'), carrier.indexOf('/** Marker payload'));
  assert.ok(holder.length > 0 && gate.length > 0 && reading.length > 0, 'the guarded sections were found');
  assert.equal(linked.includes(needle), false);
  assert.equal(reading.includes(needle), false);
});

const id = (b: number): string => b.toString(16).padStart(2, '0').repeat(32);
const out = (peer: string) => ({ peer, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${peer}`, seq: 1 });

test('L25 REAL STORE, the ports for many: one set of ports gives every person the answer the single read gives, each state beside the others', async () => {
  await initSessionKey(PASS);
  const o = owner();
  const [LINKED, ISSUED_ONLY, OUT_ONLY, LOCAL, REMOTE, NOBODY, LINKED2] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7].map(id);
  for (const p of [LINKED, ISSUED_ONLY, LOCAL, REMOTE, LINKED2]) await issueGatePass(o, p);
  for (const p of [LINKED, OUT_ONLY, LOCAL, REMOTE, LINKED2]) await setOutboundGatePass(o, out(p), NOT_LATCHED);
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  await latch.setLatched(await pairIdFor(LOCAL), 'local');
  await latch.setLatched(await pairIdFor(REMOTE), 'remote');
  const many = linkedPortsForMany(o);
  const want: Array<[string, boolean]> = [[LINKED, true], [ISSUED_ONLY, false], [OUT_ONLY, false], [LOCAL, false], [REMOTE, false], [NOBODY, false], [LINKED2, true]];
  for (const [p, linked] of want) {
    assert.equal(await linkedOrThrow(o, p), linked, `CONTROL, the single read: ${p.slice(0, 2)}`);
    assert.equal(await linkedOrThrow(o, p, many), linked, `the ports for many: ${p.slice(0, 2)}`);
  }
  // Asked a second time and in another order, the same ports give the same answers.
  for (const [p, linked] of [...want].reverse()) assert.equal(await linkedOrThrow(o, p, many), linked, `again: ${p.slice(0, 2)}`);
});

test('L26 REAL STORE, the ports for many are ONE reading: a latch set later shows in new ports; a locked session rejects and never reads as not linked', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await issueGatePass(o, P);
  await setOutboundGatePass(o, out(P), NOT_LATCHED);
  await issueGatePass(o, OTHER);
  await setOutboundGatePass(o, out(OTHER), NOT_LATCHED);
  const first = linkedPortsForMany(o);
  assert.equal(await linkedOrThrow(o, P, first), true, 'CONTROL: linked');
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  await latch.setLatched(await pairIdFor(P), 'local');
  await latch.setLatched(await pairIdFor(OTHER), 'local');
  // What these ports read stays what they read; a person they have not read yet is read now. So a caller makes new ports for every pass.
  assert.equal(await linkedOrThrow(o, P, first), true, 'the first ports keep their one reading of this person');
  assert.equal(await linkedOrThrow(o, OTHER, first), false, 'a person not read before is read now, latched');
  assert.equal(await linkedOrThrow(o, P, linkedPortsForMany(o)), false, 'new ports read the latch');
  const o2 = owner();
  await issueGatePass(o2, P);
  await setOutboundGatePass(o2, out(P), NOT_LATCHED);
  lockSession();
  await assert.rejects(linkedOrThrow(o2, P, linkedPortsForMany(o2)), 'locked is not an answer through the ports for many either');
});

/** Puts a value that can't be opened where a sealed list is stored (the row is there, its contents are not a sealed record). */
async function plantUnreadable(key: string): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put({ key, value: 'not a sealed record' }); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); });
  db.close();
}

test('L26b REAL STORE, each pass list alone: with the latch readable, a list that can not be opened REJECTS through the ports for many, as through the single read; never an empty list', async () => {
  for (const key of ['gate_outbound', 'gate_passes']) {
    await initSessionKey(PASS);
    const o = owner();
    await issueGatePass(o, P);
    await setOutboundGatePass(o, out(P), NOT_LATCHED);
    await setOutboundGatePass(o, out(OTHER), NOT_LATCHED); // the rule reads the pass book only for a person whose outbound row is held
    assert.equal(await linkedOrThrow(o, P, linkedPortsForMany(o)), true, `CONTROL (${key}): linked while both lists open`);
    await plantUnreadable(`${key}:${o}`);
    await assert.rejects(linkedOrThrow(o, P), /unreadable/, `CONTROL (${key}): the single read rejects`);
    const many = linkedPortsForMany(o);
    assert.equal(await many.latched(P), false, `CONTROL (${key}): the latch still reads`);
    await assert.rejects(linkedOrThrow(o, P, many), /unreadable/, `${key}: the ports for many reject`);
    await assert.rejects(linkedOrThrow(o, OTHER, many), /unreadable/, `${key}: and again for the next person, from the one reading`);
  }
});

test('L26c REAL STORE, the ports for many hand out a COPY of the issued list: a caller that empties its list or adds to it changes no later answer of that pass', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await issueGatePass(o, P);
  await setOutboundGatePass(o, out(P), NOT_LATCHED);
  await setOutboundGatePass(o, out(OTHER), NOT_LATCHED); // OTHER holds an outbound row and NO issued pass: not linked
  const many = linkedPortsForMany(o);
  const first = await many.issuedPeers();
  assert.deepEqual(first, [P], 'CONTROL: the list as stored');
  first.length = 0;
  assert.equal(await linkedOrThrow(o, P, many), true, 'emptied by its caller: the next person still reads linked');
  (await many.issuedPeers()).push(OTHER);
  assert.equal(await linkedOrThrow(o, OTHER, many), false, 'an id pushed by a caller: nobody reads linked from it');
  assert.deepEqual(await many.issuedPeers(), [P], 'and the list handed out next is the stored one');
});

test('L27 static: the ports for many are made inside one book read and never kept (know-fill.ts makes them once, as a local of the pass)', () => {
  const fill = readFileSync(new URL('../trust/know-fill.ts', import.meta.url), 'utf8');
  const uses = fill.split('\n').filter((l) => /\blinkedPortsForMany\b/.test(l));
  assert.equal(uses.length, 2, 'the import and one call');
  assert.ok(uses.includes('  const ports = linkedPortsForMany(owner);'), 'made as a local of the book read, new for every pass');
  assert.doesNotMatch(fill, /\bports\b[^\n]*=>[^\n]*\bports\b|return \{[^}]*\bports\b/, 'and not handed out of it');
});

test('L28 REAL STORE, the ports for many hear the relink fact as the single read does: the same answer, or the same refusal, in every carrier state', async () => {
  await initSessionKey(PASS);
  /** What a read gives: its answer, or 'throws' when it rejects. */
  const said = (p: Promise<boolean>): Promise<boolean | 'throws'> => p.then((v) => v, () => 'throws' as const);
  const cases: Array<{ name: string; opts?: Parameters<typeof carrierHolder>[1]; holder?: 'not-expected' | 'other-owner'; want: boolean | 'throws' }> = [
    { name: 'nothing stored', want: true },
    { name: 'relink row present', opts: { relinkRow: true }, want: false },
    { name: 'held row owing relink', opts: { relinkOwed: true }, want: false },
    { name: 'reconnecting', opts: { restoredAt: 1 }, want: true },
    { name: 'ok', opts: { restoredAt: 1, proved: true }, want: true },
    { name: 'relink row unreadable', opts: { relinkUnreadable: true }, want: 'throws' },
    { name: 'carrier row unreadable', opts: { rowUnreadable: true }, want: 'throws' },
    { name: 'no carrier expected', opts: { relinkRow: true }, holder: 'not-expected', want: true },
    { name: 'holder of another owner', holder: 'other-owner', want: 'throws' },
  ];
  try {
    for (const c of cases) {
      const o = owner();
      await realLinkedOwner(o);
      const h = await carrierHolder(P, c.opts);
      if (c.holder === 'not-expected') setLinkedCarrierStoresHolder({ state: 'not-expected' });
      else setLinkedCarrierStoresHolder({ state: 'expected', owner: c.holder === 'other-owner' ? owner() : o, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
      assert.equal(await said(linkedOrThrow(o, P)), c.want, `CONTROL, the single read: ${c.name}`);
      const many = linkedPortsForMany(o);
      assert.equal(await said(linkedOrThrow(o, P, many)), c.want, `the ports for many: ${c.name}`);
      assert.equal(await said(linkedOrThrow(o, P, many)), c.want, `the same ports asked again: ${c.name}`);
    }
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});

test('L29 REAL STORE, the ports for many read the relink fact ONCE per person, and one person\'s failure is never another\'s answer', async () => {
  await initSessionKey(PASS);
  try {
    const o = owner();
    await realLinkedOwner(o, P);
    await realLinkedOwner(o, OTHER);
    const h = await carrierHolder(P);
    await h.store.setRelink(OTHER, 'pass1');
    const reads = new Map<string, number>();
    const getRelink = h.store.getRelink.bind(h.store);
    h.store.getRelink = async (peer) => {
      reads.set(peer, (reads.get(peer) ?? 0) + 1);
      if (peer === P) throw new Error('unreadable relink row');
      return getRelink(peer);
    };
    setLinkedCarrierStoresHolder({ state: 'expected', owner: o, stores: h.stores, heldRowIds: h.carrier.heldRowIds });
    const many = linkedPortsForMany(o);
    await assert.rejects(linkedOrThrow(o, P, many), /unreadable relink row/);
    await assert.rejects(linkedOrThrow(o, P, many), /unreadable relink row/, 'the failure is kept for the pass: it throws again, it never turns into an answer');
    assert.equal(await linkedOrThrow(o, OTHER, many), false, 'the other person: their own relink row, not linked');
    assert.equal(await linkedOrThrow(o, OTHER, many), false);
    assert.deepEqual([reads.get(P), reads.get(OTHER)], [1, 1], 'one read of the relink fact per person in one pass');
  } finally {
    setLinkedCarrierStoresHolder({ state: 'not-expected' });
  }
});
