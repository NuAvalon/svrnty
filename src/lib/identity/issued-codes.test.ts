// src/lib/identity/issued-codes.test.ts
// Run: npx tsx --test src/lib/identity/issued-codes.test.ts
//
// Giver-side issued Grow-code accept-oracle (R1 pending-joiner, MULTI-USE).
// Pure logic only — the async wrappers (recordIssuedGrowCode /
// recordAcceptedJoiner / loadIssuedCodeMap) are thin over the proven 'settings'
// store, so the risk lives in the pruning + acceptance-window + cap + accepted-set
// math, which is what this pins.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';
import {
  pruneIssuedCodes,
  isCodeOutstanding,
  codeUnderCap,
  alreadyAccepted,
  markAcceptedInMap,
  issuedCodeChannel,
  issuedCodeSpent,
  type IssuedCodeMap,
} from './client-store';

const NOW = 1_000_000_000_000; // fixed "now" in ms
/** pruneIssuedCodes returns null-prototype MAPS on purpose; compare their portable value here and pin the prototypes separately. */
const portable = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const future = NOW + 60_000;
const past = NOW - 60_000;
const gone = NOW - RELAY_ENVELOPE_HOLD_MS - 60_000; // past the window AND the relay's hold
const entry = (acceptUntil: number, accepted: string[] = [], cap = 1, channel: 'in_person' | 'remote' = 'remote') => ({
  acceptUntil,
  accepted,
  cap,
  channel,
});

test('pruneIssuedCodes keeps in-window entries, keeps expired ones until the relay hold is over (used or not), then drops them', () => {
  const map: IssuedCodeMap = { alice: { live: entry(future, ['j1']), expired: entry(past), dead: entry(gone) } };
  const pruned = pruneIssuedCodes(map, NOW);
  assert.equal(Object.getPrototypeOf(pruned), null, 'the owner map itself is null-prototype');
  assert.equal(Object.getPrototypeOf(pruned.alice), null, 'and each code bag');
  assert.deepEqual(portable(pruned), { alice: { live: entry(future, ['j1']), expired: entry(past) } });
});

test('pruneIssuedCodes removes owners left with no live entries', () => {
  const map: IssuedCodeMap = { alice: { dead: entry(gone) }, bob: { live: entry(future) } };
  assert.deepEqual(portable(pruneIssuedCodes(map, NOW)), { bob: { live: entry(future) } });
});

test('pruneIssuedCodes normalizes malformed entries (fail-closed)', () => {
  const map = { alice: { bad: { acceptUntil: 'nope' } as any, live: entry(future) } } as IssuedCodeMap;
  assert.deepEqual(portable(pruneIssuedCodes(map, NOW)), { alice: { live: entry(future) } });
});

test('pruneIssuedCodes defaults a missing accepted[] to []', () => {
  const map = { alice: { c: { acceptUntil: future } as any } } as IssuedCodeMap;
  assert.deepEqual(portable(pruneIssuedCodes(map, NOW)), { alice: { c: entry(future, []) } });
});

test('isCodeOutstanding: in-window true; expired / missing code / wrong owner false', () => {
  const map: IssuedCodeMap = { alice: { c: entry(future), d: entry(past) } };
  assert.equal(isCodeOutstanding(map, 'alice', 'c', NOW), true);
  assert.equal(isCodeOutstanding(map, 'alice', 'd', NOW), false);
  assert.equal(isCodeOutstanding(map, 'alice', 'zzz', NOW), false);
  assert.equal(isCodeOutstanding(map, 'bob', 'c', NOW), false);
});

test('codeUnderCap: reads the PER-CODE cap — under true, at cap false, missing false', () => {
  const map: IssuedCodeMap = {
    alice: {
      big: entry(future, ['j1', 'j2'], 7),   // 2 of 7 → under
      tight: entry(future, ['j1', 'j2'], 2),  // 2 of 2 → at cap
      solo: entry(future, [], 1),             // 0 of 1 → under (fresh single-use)
    },
  };
  assert.equal(codeUnderCap(map, 'alice', 'big'), true);
  assert.equal(codeUnderCap(map, 'alice', 'tight'), false);
  assert.equal(codeUnderCap(map, 'alice', 'solo'), true);
  assert.equal(codeUnderCap(map, 'alice', 'zzz'), false); // missing code
});

test('codeUnderCap: a legacy entry with no cap fails safe to 1 (single-use)', () => {
  const fresh = { alice: { c: { acceptUntil: future, accepted: [] } as any } } as IssuedCodeMap;
  assert.equal(codeUnderCap(fresh, 'alice', 'c'), true); // 0 < default 1
  const used = { alice: { c: { acceptUntil: future, accepted: ['j1'] } as any } } as IssuedCodeMap;
  assert.equal(codeUnderCap(used, 'alice', 'c'), false); // 1 of default-1 → at cap (no retroactive multi-use)
});

test('alreadyAccepted: present joiner true, absent false', () => {
  const map: IssuedCodeMap = { alice: { c: entry(future, ['j1']) } };
  assert.equal(alreadyAccepted(map, 'alice', 'c', 'j1'), true);
  assert.equal(alreadyAccepted(map, 'alice', 'c', 'j2'), false);
  assert.equal(alreadyAccepted(map, 'alice', 'zzz', 'j1'), false);
});

test('markAcceptedInMap: adds new joiner, idempotent, no-op on missing code', () => {
  const map: IssuedCodeMap = { alice: { c: entry(future, ['j1']) } };
  markAcceptedInMap(map, 'alice', 'c', 'j2');
  assert.deepEqual(map.alice.c.accepted, ['j1', 'j2']);
  markAcceptedInMap(map, 'alice', 'c', 'j2'); // idempotent — no duplicate
  assert.deepEqual(map.alice.c.accepted, ['j1', 'j2']);
  markAcceptedInMap(map, 'alice', 'zzz', 'j3'); // missing code → no throw, no create
  assert.equal(map.alice.zzz, undefined);
});

test('multi-use accept flow: distinct joiners accumulate up to the PER-CODE cap, replay blocked', () => {
  const map: IssuedCodeMap = { alice: { link: entry(future, [], 3) } }; // per-code cap = 3
  const canAccept = (joiner: string) =>
    isCodeOutstanding(map, 'alice', 'link', NOW) &&
    codeUnderCap(map, 'alice', 'link') &&
    !alreadyAccepted(map, 'alice', 'link', joiner);
  for (const j of ['j1', 'j2', 'j3']) {
    assert.equal(canAccept(j), true);
    markAcceptedInMap(map, 'alice', 'link', j);
  }
  assert.equal(canAccept('j4'), false); // per-code cap 3 reached → 4th distinct joiner refused
  assert.equal(canAccept('j1'), false); // replay of an already-accepted joiner
});

test('default cap 1 = single-use: 2nd distinct joiner refused', () => {
  const map: IssuedCodeMap = { alice: { link: entry(future, [], 1) } }; // default single-use
  const canAccept = (joiner: string) =>
    isCodeOutstanding(map, 'alice', 'link', NOW) &&
    codeUnderCap(map, 'alice', 'link') &&
    !alreadyAccepted(map, 'alice', 'link', joiner);
  assert.equal(canAccept('j1'), true);
  markAcceptedInMap(map, 'alice', 'link', 'j1');
  assert.equal(canAccept('j2'), false); // cap 1 reached → single-use
});

test('expired code refuses accepts even under cap', () => {
  const map: IssuedCodeMap = { alice: { link: entry(past, [], 7) } };
  const canAccept = (joiner: string) =>
    isCodeOutstanding(map, 'alice', 'link', NOW) &&
    codeUnderCap(map, 'alice', 'link') &&
    !alreadyAccepted(map, 'alice', 'link', joiner);
  assert.equal(canAccept('j1'), false);
});

test('issuedCodeChannel: missing / junk is remote; in_person only when stored', () => {
  const map: IssuedCodeMap = {
    alice: {
      table: entry(future, [], 1, 'in_person'),
      list: entry(future, [], 3, 'remote'),
    },
  };
  assert.equal(issuedCodeChannel(map, 'alice', 'table'), 'in_person');
  assert.equal(issuedCodeChannel(map, 'alice', 'list'), 'remote');
  assert.equal(issuedCodeChannel(map, 'alice', 'zzz'), 'remote');
});

test('issuedCodeSpent: in-person cap 1 is spent after one accept', () => {
  const map: IssuedCodeMap = { alice: { c: entry(future, [], 1, 'in_person') } };
  assert.equal(issuedCodeSpent(map, 'alice', 'c'), false);
  markAcceptedInMap(map, 'alice', 'c', 'j1');
  assert.equal(issuedCodeSpent(map, 'alice', 'c'), true);
});
