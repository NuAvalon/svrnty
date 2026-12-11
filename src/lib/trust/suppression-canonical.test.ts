// src/lib/trust/suppression-canonical.test.ts
// One person = one id in the owner's suppression record, from the Block write to the sealed vault. A contact's fingerprint may be stored as typed (capitals, colons, spaced groups); the
// record must name the person by the canonical id (person-id.ts), or the strict carry parser refuses the entry and the WHOLE record, removed list included, is left out of the vault.
// Cases C1-C12 are the first fix of the vault carry. C6 and C7 are the two frozen measurements (a colon-form entry; the canonical-only control) at unit level.
// Run: npx tsx --test src/lib/trust/suppression-canonical.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyBlockSuppression, decideBlock, type SuppressionStoreSeam } from '@/lib/trust/block-suppression';
import { repairBlockedButUnsuppressed } from '@/lib/trust/block-latch';
import { carrySuppression, parseCarriedSuppression } from '@/lib/trust/suppression-carry';
import { makeUpdate, suppressionCarryStatus, suppressionToCarry, type SealedRead } from '@/lib/trust/suppression-restore';
import { emptySuppression, type SuppressionRecord } from '@/lib/trust/suppression';

const OWNER = 'f'.repeat(64);
const PEER = 'a1'.repeat(32); // a canonical person id: 64 lower-case hex
const OTHER = 'b2'.repeat(32);
const REMOVED = 'c3'.repeat(32);
const pairs = (hex: string, sep: string): string => hex.replace(/(..)/g, `$1${sep}`).slice(0, -sep.length);
const COLONS_UPPER = pairs(PEER, ':').toUpperCase();
const COLONS_LOWER = pairs(PEER, ':');
const SPACED = pairs(PEER, ' ');

const rec = (persons: string[], extra: Partial<SuppressionRecord> = {}): SuppressionRecord => ({ global: false, groups: [], persons, ...extra });
const ok = (value: SuppressionRecord): SealedRead<SuppressionRecord> => ({ state: 'ok', value });
const written = (d: ReturnType<typeof decideBlock>): SuppressionRecord => (d as { write: SuppressionRecord }).write;

function oneRecordStore(initial: SuppressionRecord): { store: SuppressionStoreSeam; current: () => SuppressionRecord; writes: () => number; opened: () => number } {
  let value = initial;
  let writes = 0;
  let opened = 0;
  return {
    opened: () => opened,
    store: { updateSuppression: () => { opened += 1; return makeUpdate<SuppressionRecord>({ read: async () => ({ token: writes, held: { state: 'ok', value } }), commit: async (_t, v) => { value = v; writes += 1; return true; } }); } },
    current: () => value,
    writes: () => writes,
  };
}

// ---- piece 1: the Block write names the person by the canonical id ----
test('C1 Block of a capitals-and-colons id writes the CANONICAL id (flips the M26 pin)', () => {
  const d = decideBlock(ok(emptySuppression()), COLONS_UPPER, true);
  assert.equal(d.result, 'added');
  assert.deepEqual(written(d).persons, [PEER]);
});

test('C2 Block of a spaced-group id writes the canonical id too', () => {
  assert.deepEqual(written(decideBlock(ok(emptySuppression()), SPACED, true)).persons, [PEER]);
});

test('C3 Block of something the rule refuses writes NOTHING and says there is no durable id (63 hex, 40-hex OpenPGP, a word, an empty string)', () => {
  for (const bad of [PEER.slice(1), 'ab'.repeat(20), 'not-an-id', '', '   ']) {
    const d = decideBlock(ok(emptySuppression()), bad, true);
    assert.equal(d.result, 'no-durable-id', JSON.stringify(bad));
    assert.equal('write' in d, false, JSON.stringify(bad));
  }
});

test('C4 Unblock by the canonical id removes an entry an older Block stored in colon form, and leaves other persons alone', () => {
  const d = decideBlock(ok(rec([COLONS_LOWER, OTHER])), PEER, false);
  assert.equal(d.result, 'removed');
  assert.deepEqual(written(d).persons, [OTHER]);
});

test('C5 Unblock by a colon-form id removes the canonical entry', () => {
  const d = decideBlock(ok(rec([PEER, OTHER])), COLONS_UPPER, false);
  assert.equal(d.result, 'removed');
  assert.deepEqual(written(d).persons, [OTHER]);
});

test('C5b Unblock of an id the rule refuses changes nothing', () => {
  const d = decideBlock(ok(rec([COLONS_LOWER, OTHER])), 'junk', false);
  assert.equal('write' in d, false);
});

test('C8 re-Block when only the colon-form entry is stored REPLACES it with the canonical id (one entry, the record is cleaned)', () => {
  const d = decideBlock(ok(rec([COLONS_LOWER, OTHER])), PEER, true);
  assert.equal(d.result, 'added');
  assert.deepEqual(written(d).persons.slice().sort(), [PEER, OTHER].sort());
});

test('C9 applyBlockSuppression end to end through the real atomic-update loop: a colon-form peer ends as the canonical id in the stored record', async () => {
  const m = oneRecordStore(emptySuppression());
  const r = await applyBlockSuppression(OWNER, COLONS_UPPER, true, m.store);
  assert.deepEqual([r.wrote, r.outcome], [true, 'added']);
  assert.deepEqual(m.current().persons, [PEER]);
  const bad = await applyBlockSuppression(OWNER, 'ab'.repeat(20), true, m.store);
  assert.deepEqual([bad.wrote, bad.outcome], [false, 'no-durable-id']);
  assert.equal(m.writes(), 1);
  assert.equal(m.opened(), 1, 'an id the rule refuses never opens the store (no read of the sealed record for nothing)');
});

// ---- piece 2: the carry names every person by the canonical id ----
test('C6 FROZEN COLON CASE at unit level: a stored colon-form entry is carried as its canonical id, with the removed list and the other person', () => {
  const c = carrySuppression(rec([COLONS_LOWER, OTHER]), [REMOVED]);
  assert.ok(c, 'the record is carried, not left out');
  assert.deepEqual(c.persons, [PEER, OTHER]);
  assert.deepEqual(c.removed, [REMOVED]);
  assert.equal(c.global, false);
  assert.deepEqual(parseCarriedSuppression(c), c, 'what is carried passes the strict reader as it is');
});

test('C7 FROZEN CONTROL: a record of canonical ids only is carried exactly as before', () => {
  const c = carrySuppression(rec([PEER, OTHER], { global: true, groups: ['family'] }), [REMOVED]);
  assert.deepEqual(c, { v: 1, global: true, groups: ['family'], persons: [PEER, OTHER], removed: [REMOVED] });
});

test('C10 two spellings of one person become ONE carried entry (de-duplicated, first position kept)', () => {
  const c = carrySuppression(rec([COLONS_UPPER, OTHER, PEER, SPACED]), []);
  assert.deepEqual(c?.persons, [PEER, OTHER]);
});

test('C11 the carry does not guess: an entry the rule refuses is NOT turned into an id; it is set aside whole and the rest of the record is carried (part B of the block-list carry)', () => {
  assert.deepEqual(carrySuppression(rec([PEER, 'ab'.repeat(20)]), [REMOVED])?.persons, [PEER]);
  assert.deepEqual(carrySuppression(rec([PEER, PEER.slice(1)]), [])?.persons, [PEER]);
  assert.deepEqual(carrySuppression(rec([PEER, `${PEER.slice(0, 63)}g`]), [])?.persons, [PEER], 'a non-hex character is never dropped to make an id: the entry is set aside, not repaired');
  assert.deepEqual(carrySuppression(rec([PEER, 'ab'.repeat(20)]), [REMOVED])?.removed, [REMOVED], 'the removed list goes with it');
});

test('C12 the export status and the vault payload agree on a colon-form record: carried, not left-out', () => {
  const removed: SealedRead<string[]> = { state: 'ok', value: [REMOVED] };
  assert.equal(suppressionCarryStatus(ok(rec([COLONS_LOWER])), removed), 'carried');
  assert.deepEqual(suppressionToCarry(rec([COLONS_LOWER]), removed)?.persons, [PEER]);
});

test('C12b the left-out triggers stay: an unreadable record and a Remove with no record; an entry the rule refuses no longer leaves the record out', () => {
  const removed: SealedRead<string[]> = { state: 'ok', value: [REMOVED] };
  assert.equal(suppressionCarryStatus({ state: 'unreadable' }, removed), 'left-out');
  assert.equal(suppressionCarryStatus({ state: 'absent' }, removed), 'left-out');
  assert.equal(suppressionCarryStatus(ok(rec(['ab'.repeat(20)])), removed), 'carried', 'the refused entry is set aside; the owner is told about it by its own count, not by the left-out notice');
});

// ---- the unlock repair is the other writer of the record: with a colon-form entry already stored it replaces it with the canonical id (one entry per person), and the carry ends with ONE entry ----
test('C13 the unlock repair + the carry: a blocked contact stored with colons, an old colon-form entry in the record: repair replaces it with the canonical id, the record and the carry each hold one entry', async () => {
  const m = oneRecordStore(rec([COLONS_LOWER]));
  const r = await repairBlockedButUnsuppressed({ contacts: async () => [{ durableId: COLONS_UPPER, blocked: true }], updateSuppression: m.store.updateSuppression(OWNER) });
  assert.equal(r.outcome, 'repaired');
  assert.deepEqual(m.current().persons, [PEER], 'the old entry is replaced, not left beside it');
  assert.equal(m.writes(), 1, 'the replace is ONE write: the person is never absent from the record in between');
  assert.deepEqual(carrySuppression(m.current(), [])?.persons, [PEER]);
});

// ---- an Unblock must still clear an OLD entry of a row whose id the rule refuses (the old Block stored trim + lower-case of any non-empty id: a 40-hex row, a 16 to 63 hex prefix row) ----
const FORTY = 'ab'.repeat(20);
const PREFIX = 'cd'.repeat(10);
const REFUSED = [FORTY, PREFIX];

test('S1a Unblock of a row the rule refuses removes the old entry that equals it (trim + lower-case), whatever the case of the row, and leaves everyone else', () => {
  for (const id of REFUSED) {
    const d = decideBlock(ok(rec([id, PEER, OTHER])), id.toUpperCase(), false);
    assert.equal(d.result, 'removed', id.length + ' hex');
    assert.deepEqual(written(d).persons, [PEER, OTHER], id.length + ' hex');
    assert.ok(carrySuppression(written(d), [REMOVED]), 'after the Unblock the record is carried again (removed list included)');
  }
});

test('S1b Block of a row the rule refuses still writes nothing, and touches no entry', () => {
  for (const id of REFUSED) {
    const d = decideBlock(ok(rec([id, PEER])), id, true);
    assert.equal(d.result, 'no-durable-id');
    assert.equal('write' in d, false);
  }
});

test('S1c Unblock of a refused row that matches no entry writes nothing', () => {
  for (const id of REFUSED) {
    const d = decideBlock(ok(rec([PEER, OTHER])), id.toUpperCase(), false);
    assert.equal('write' in d, false);
  }
});

test('S1d applyBlockSuppression end to end: Unblock of the 40-hex row clears its old entry and the record is carried; Block of the same row never opens the store', async () => {
  const m = oneRecordStore(rec([FORTY, PEER]));
  const un = await applyBlockSuppression(OWNER, FORTY.toUpperCase(), false, m.store);
  assert.deepEqual([un.wrote, un.outcome], [true, 'removed']);
  assert.deepEqual(m.current().persons, [PEER]);
  assert.ok(carrySuppression(m.current(), [REMOVED]), 'S1e: the record is carried after the Unblock');
  const opened = m.opened();
  const bl = await applyBlockSuppression(OWNER, FORTY, true, m.store);
  assert.deepEqual([bl.wrote, bl.outcome], [false, 'no-durable-id']);
  assert.equal(m.opened(), opened, 'a Block of an id the rule refuses never opens the store');
});
