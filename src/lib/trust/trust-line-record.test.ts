// src/lib/trust/trust-line-record.test.ts
// The at-rest form of the trust-line matcher state: round trip through JSON, strict refusal of every other form, and
// dropping a removed or blocked sender (the line goes dark at once).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { TRUST_LINE_SLOT_BYTES, mySlotFor } from './trust-line-slot';
import { TRUST_LINE_TABLE_VERSION, acceptTable, litLines, type HeldTable, type MatcherState } from './trust-line-matcher';
import { TRUST_LINE_RECORD_VERSION, dropSender, parseTables, serializeTables, type TrustLineTablesRecord } from './trust-line-record';

const bob = '1'.repeat(64);
const sally = '5'.repeat(64);
const carol = '7'.repeat(64);
const alice = '9'.repeat(64);
const R = 20061;
const pairSecret = (a: string, b: string) => sha256(utf8ToBytes(a < b ? a + b : b + a));

const L = TRUST_LINE_SLOT_BYTES;

function table(sender: string, roll: number, peers: string[], rollSeq = 0): HeldTable {
  const slots = peers.map((peer) =>
    mySlotFor({ kBS: pairSecret(sender, peer), myFp: sender, peerFp: peer, viewerFp: alice, roll, role: 'alpha' }),
  );
  while (slots.length < 4) slots.push(randomBytes(L));
  return { roll, rollSeq, version: TRUST_LINE_TABLE_VERSION, slots };
}

function state(): MatcherState {
  let s: MatcherState = new Map();
  for (const [who, t] of [[carol, table(carol, R - 1, [], 3)], [bob, table(bob, R, [sally], 1)], [sally, table(sally, R, [bob], 2)]] as const) {
    const r = acceptTable(s, who, t, R);
    assert.equal(r.outcome, 'accepted');
    s = r.state;
  }
  return s;
}

const same = (a: MatcherState, b: MatcherState) => JSON.stringify(serializeTables(a)) === JSON.stringify(serializeTables(b));

test('round trip through JSON gives the same state and the same lit lines; senders ascend; an empty state round-trips', () => {
  const s = state();
  const rec = serializeTables(s);
  assert.equal(rec.v, TRUST_LINE_RECORD_VERSION);
  assert.deepEqual(rec.tables.map((t) => t.sender), [bob, sally, carol]);
  const back = parseTables(JSON.parse(JSON.stringify(rec)));
  assert.ok(back);
  assert.ok(same(back, s));
  assert.deepEqual(litLines(back, R), litLines(s, R));
  assert.equal(litLines(back, R).length, 1);
  for (const [sender, t] of s) assert.deepEqual(back.get(sender)!.slots.map(bytesToHex), t.slots.map(bytesToHex));
  assert.equal(parseTables(serializeTables(new Map()))!.size, 0);
});

test('strict: every other form is unreadable (null), never partly used', () => {
  const good = (): TrustLineTablesRecord => JSON.parse(JSON.stringify(serializeTables(state())));
  const bad: [string, (r: TrustLineTablesRecord) => unknown][] = [
    ['not an object', () => 'x'],
    ['array', () => []],
    ['null', () => null],
    ['extra top field', (r) => ({ ...r, x: 1 })],
    ['missing tables', (r) => ({ v: r.v })],
    ['record version 2', (r) => ({ ...r, v: 2 })],
    ['tables not an array', (r) => ({ ...r, tables: {} })],
    ['table not an object', (r) => ({ ...r, tables: [1] })],
    ['extra table field', (r) => ({ ...r, tables: [{ ...r.tables[0]!, x: 1 }] })],
    ['missing table field', (r) => ({ ...r, tables: [{ sender: bob, roll: R, rollSeq: 0, version: 1 }] })],
    ['uppercase sender', (r) => ({ ...r, tables: [{ ...r.tables[0]!, sender: 'A'.repeat(64) }] })],
    ['short sender', (r) => ({ ...r, tables: [{ ...r.tables[0]!, sender: '1'.repeat(63) }] })],
    ['long sender', (r) => ({ ...r, tables: [{ ...r.tables[0]!, sender: '1'.repeat(65) }] })],
    ['prefixed sender', (r) => ({ ...r, tables: [{ ...r.tables[0]!, sender: `x${'1'.repeat(64)}` }] })],
    ['senders out of order', (r) => ({ ...r, tables: [r.tables[1]!, r.tables[0]!] })],
    ['sender repeated', (r) => ({ ...r, tables: [r.tables[0]!, r.tables[0]!] })],
    ['negative roll', (r) => ({ ...r, tables: [{ ...r.tables[0]!, roll: -1 }] })],
    ['roll over u32', (r) => ({ ...r, tables: [{ ...r.tables[0]!, roll: 2 ** 32 }] })],
    ['fractional rollSeq', (r) => ({ ...r, tables: [{ ...r.tables[0]!, rollSeq: 0.5 }] })],
    ['string roll', (r) => ({ ...r, tables: [{ ...r.tables[0]!, roll: String(R) }] })],
    ['table version 2', (r) => ({ ...r, tables: [{ ...r.tables[0]!, version: 2 }] })],
    ['slots not an array', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: 'ab' }] })],
    ['short slot', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: ['ab'.repeat(L - 1)] }] })],
    ['long slot', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: ['ab'.repeat(L + 1)] }] })],
    ['32-byte slot (pre-roles size)', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: ['ab'.repeat(32)] }] })],
    ['uppercase slot', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: ['AB'.repeat(L)] }] })],
    ['numeric slot', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: [7] }] })],
    ['too many slots', (r) => ({ ...r, tables: [{ ...r.tables[0]!, slots: new Array(65_536).fill('ab'.repeat(L)) }] })],
  ];
  // assert.ok(=== null), not assert.equal: a wrongly accepted 65,536-slot record must fail fast, not print itself.
  for (const [name, f] of bad) assert.ok(parseTables(f(good())) === null, name);
  // The boundaries are accepted.
  const edge = good();
  edge.tables = [{ ...edge.tables[0]!, roll: 2 ** 32 - 1, rollSeq: 0, slots: new Array(65_535).fill('ab'.repeat(L)) }];
  assert.ok(parseTables(edge));
  assert.ok(parseTables({ v: 1, tables: [] }));
});

test('dropSender: the dropped sender\'s lines go dark at once and nothing of its table is held; others stay', () => {
  const s = state();
  assert.equal(litLines(s, R).length, 1);
  const bobsSlot = bytesToHex(s.get(bob)!.slots[0]!);
  const r = dropSender(s, bob);
  assert.equal(r.dropped, true);
  assert.deepEqual(litLines(r.state, R), []);
  assert.deepEqual([...r.state.keys()].sort(), [sally, carol].sort());
  const held = [...r.state.values()].flatMap((t) => t.slots.map(bytesToHex));
  assert.equal(held.includes(bobsSlot), false);
  assert.equal(s.has(bob), true, 'the input state is never changed');
  const none = dropSender(r.state, bob);
  assert.equal(none.dropped, false);
  assert.equal(none.state, r.state, 'nothing held: the same state');
  assert.throws(() => dropSender(s, 'B'.repeat(64)), /64 lowercase hex/);
});
