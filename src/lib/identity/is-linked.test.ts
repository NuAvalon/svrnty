// src/lib/identity/is-linked.test.ts
// Gate for isLinked, the one authoritative LINKED reading: not latched, their outbound row held, a live pass issued to them; every doubt is false.
// The real-store cases run the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/is-linked.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { blockLatchPortsFor, initSessionKey, isLinked, issueGatePass, linkedOrThrow, linkedPortsForMany, lockSession, setOutboundGatePass, type LinkedPorts } from '@/lib/identity/client-store';

const PASS = 'is-linked-test-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ab`.repeat(16);
const P = 'c1'.repeat(32);
const OTHER = 'e3'.repeat(32);
const NOT_LATCHED = async () => false;

/** Fake facts: each one true, false, or a throw ('x'). */
function ports(f: { latched: boolean | 'x'; outbound: boolean | 'x'; issued: string[] | 'x' }): LinkedPorts {
  const val = <T,>(v: T | 'x'): Promise<T> => (v === 'x' ? Promise.reject(new Error('unreadable')) : Promise.resolve(v));
  return { latched: () => val(f.latched), hasOutbound: () => val(f.outbound), issuedPeers: () => val(f.issued) };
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
  const p: LinkedPorts = { latched: async () => true, hasOutbound: async () => (read++, true), issuedPeers: async () => (read++, [P]) };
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
    [{ latched: false, outbound: false, issued: [P] }, false],
    [{ latched: false, outbound: true, issued: [OTHER] }, false],
  ];
  for (const [f, want] of reads) {
    assert.equal(await linkedOrThrow(o, P, ports(f)), want, JSON.stringify(f));
    assert.equal(await isLinked(o, P, ports(f)), want, `isLinked agrees: ${JSON.stringify(f)}`);
  }
  const fails: Array<Parameters<typeof ports>[0]> = [
    { latched: 'x', outbound: true, issued: [P] },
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

const id = (b: number): string => b.toString(16).padStart(2, '0').repeat(32);
const out = (peer: string) => ({ peer, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${peer}`, seq: 1 });

test('L9 REAL STORE, the ports for many: one set of ports gives every person the answer the single read gives, each state beside the others', async () => {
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

test('L10 REAL STORE, the ports for many are ONE reading: a latch set later shows in new ports; a locked session rejects and never reads as not linked', async () => {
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

test('L10b REAL STORE, each pass list alone: with the latch readable, a list that can not be opened REJECTS through the ports for many, as through the single read; never an empty list', async () => {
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

test('L10c REAL STORE, the ports for many hand out a COPY of the issued list: a caller that empties its list or adds to it changes no later answer of that pass', async () => {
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

test('L11 static: the ports for many are made inside one book read and never kept (know-fill.ts makes them once, as a local of the pass)', () => {
  const fill = readFileSync(new URL('../trust/know-fill.ts', import.meta.url), 'utf8');
  const uses = fill.split('\n').filter((l) => /\blinkedPortsForMany\b/.test(l));
  assert.equal(uses.length, 2, 'the import and one call');
  assert.ok(uses.includes('  const ports = linkedPortsForMany(owner);'), 'made as a local of the book read, new for every pass');
  assert.doesNotMatch(fill, /\bports\b[^\n]*=>[^\n]*\bports\b|return \{[^}]*\bports\b/, 'and not handed out of it');
});
