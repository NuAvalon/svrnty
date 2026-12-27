// import-apply tests — plan→ops mapping + the never-silent-merge fail-safe on review rows.
// Run: npx tsx --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyImportPlan, infoFieldsOf } from './import-apply';
import { dedupeContacts, type DedupPlan } from './import-dedup';
import type { TrustEdge } from '../trust/types';

// Default edge is KNOWN-living (trusted:false, has fingerprint = rank 1) so plain auto-merge tests
// don't trip the chaos#32 trusted-target guard (the guard itself is exercised in import-dedup.test.ts).
const edge = (over: Partial<TrustEdge> = {}): TrustEdge => ({
  id: 'e', peer_fingerprint: 'FP', peer_name: 'X', peer_email: '', peer_public_key: '',
  contact_info: { phones: [], emails: [] }, trusted: false, trusted_since: null,
  last_interaction: '', decay_days: 730, trust_history: [],
  verification: { method: 'none', verified_at: null },
  mutual: { they_trust_me: null, last_sync: null, reciprocal: false },
  tags: [], notes: '', connection_channels: [], added_at: '', ...over,
});

test('autoMerge → update(existing.id, survivor); fresh → add', () => {
  const plan: DedupPlan = {
    autoMerge: [{ survivor: edge({ id: 'a', peer_name: 'Ada' }), existing: edge({ id: 'a' }), incoming: { peer_name: 'Ada' } }],
    review: [],
    fresh: [{ peer_name: 'New' }],
  };
  const ops = applyImportPlan(plan);
  assert.equal(ops.updates.length, 1);
  assert.equal(ops.updates[0].id, 'a');
  assert.equal(ops.updates[0].survivor.peer_name, 'Ada');
  assert.deepEqual(ops.adds.map((a) => a.peer_name), ['New']);
});

test('review + merge choice → update into the chosen candidate (livingWinsMerge)', () => {
  const cand = edge({ id: 'c1', peer_name: 'Grace', contact_info: { phones: ['+13015550100'], emails: [] } });
  const plan: DedupPlan = {
    autoMerge: [], fresh: [],
    review: [{ incoming: { peer_name: 'G.', contact_info: { phones: [], emails: ['grace@navy.mil'] } }, candidates: [cand, edge({ id: 'c2' })] }],
  };
  const ops = applyImportPlan(plan, [{ action: 'merge', candidateId: 'c1' }]);
  assert.equal(ops.updates.length, 1);
  assert.equal(ops.updates[0].id, 'c1');
  assert.equal(ops.updates[0].survivor.peer_name, 'Grace');                          // living wins
  assert.deepEqual(ops.updates[0].survivor.contact_info?.emails, ['grace@navy.mil']); // unioned
  assert.equal(ops.adds.length, 0);
});

test('review + skip → add as fresh (not merged)', () => {
  const plan: DedupPlan = {
    autoMerge: [], fresh: [],
    review: [{ incoming: { peer_name: 'Maybe' }, candidates: [edge({ id: 'c1' })] }],
  };
  const ops = applyImportPlan(plan, [{ action: 'skip' }]);
  assert.equal(ops.updates.length, 0);
  assert.deepEqual(ops.adds.map((a) => a.peer_name), ['Maybe']);
});

test('never-silent-merge: review row with NO choice falls back to fresh (not merged)', () => {
  const plan: DedupPlan = {
    autoMerge: [], fresh: [],
    review: [{ incoming: { peer_name: 'Ambiguous' }, candidates: [edge({ id: 'c1' }), edge({ id: 'c2' })] }],
  };
  const ops = applyImportPlan(plan, []);   // no choices provided
  assert.equal(ops.updates.length, 0);     // NOT silently merged
  assert.equal(ops.adds.length, 1);
});

test('fail-safe: invalid candidateId → fresh (never guess which to merge)', () => {
  const plan: DedupPlan = {
    autoMerge: [], fresh: [],
    review: [{ incoming: { peer_name: 'Z' }, candidates: [edge({ id: 'c1' })] }],
  };
  const ops = applyImportPlan(plan, [{ action: 'merge', candidateId: 'nope' }]);
  assert.equal(ops.updates.length, 0);
  assert.equal(ops.adds.length, 1);
});

test('integration: dedupeContacts → applyImportPlan end-to-end', () => {
  const existing = [edge({ id: 'a', peer_name: 'Grace Hopper', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { peer_name: 'G. Hopper', contact_info: { phones: ['+13015550100'], emails: ['grace@navy.mil'] } }, // → auto-merge
    { peer_name: 'Stranger', contact_info: { phones: ['+13015559999'], emails: [] } },                  // → fresh
  ];
  const ops = applyImportPlan(dedupeContacts(incoming, existing));
  assert.equal(ops.updates.length, 1);
  assert.equal(ops.updates[0].id, 'a');
  assert.deepEqual(ops.adds.map((a) => a.peer_name), ['Stranger']);
});

test('same: a merge that changes nothing says so, and any field it can write takes that away', () => {
  const have = edge({ id: 'c1', peer_name: 'Ada', peer_email: 'a@x', notes: 'n', tags: ['t'], contact_info: { phones: ['+1'], emails: ['a@x'], urls: ['u'], handles: { signal: 's' } } as TrustEdge['contact_info'] });
  const sameOf = (survivor: TrustEdge) => applyImportPlan({ autoMerge: [{ existing: have, survivor, incoming: {} }], review: [], fresh: [] }).updates[0].same;
  assert.equal(sameOf({ ...have }), true);
  assert.equal(sameOf({ ...have, trust_history: [] }), true);
  const info = (more: object) => ({ ...have, contact_info: { ...have.contact_info, ...more } }) as TrustEdge;
  const changed: Array<[string, TrustEdge]> = [
    ['name', { ...have, peer_name: 'Ada L' }], ['e-mail', { ...have, peer_email: 'b@x' }], ['note', { ...have, notes: 'n2' }], ['key', { ...have, peer_public_key: 'k' }],
    ['something else in the contact info', info({ address: 'Main St 1' })], ['phone', info({ phones: ['+1', '+2'] })], ['second e-mail', info({ emails: ['a@x', 'b@x'] })], ['link', info({ urls: ['u', 'v'] })], ['handle', info({ handles: { signal: 's', threema: 't' } })],
  ];
  for (const [what, survivor] of changed) assert.equal(sameOf(survivor), false, what);
  assert.equal(sameOf(info({ address: '', more: [], other: {} })), true, 'nothing in it is nothing new');
  assert.equal(sameOf({ ...have, tags: ['t', 'u'] }), true, 'an import writes no groups, so a group is nothing to write');
});

test('same: the same address book a second time changes nobody, a new number for one person changes that one; also through a review choice', () => {
  const book = [1, 2, 3].map((i) => edge({ id: `c${i}`, peer_fingerprint: '', peer_name: `P${i}`, contact_info: { phones: [`+1301555010${i}`], emails: [] } }));
  const card = (i: number, more: string[] = []) => ({ peer_name: `P${i}`, contact_info: { phones: [`+1301555010${i}`, ...more], emails: [] } });
  const again = applyImportPlan(dedupeContacts([card(1), card(2), card(3)], book));
  assert.deepEqual(again.updates.map((u) => u.same), [true, true, true]);
  const one = applyImportPlan(dedupeContacts([card(1), card(2, ['+13015550199'])], book));
  assert.deepEqual(one.updates.map((u) => [u.id, u.same]), [['c1', true], ['c2', false]]);
  const review = (incoming: Partial<TrustEdge>) => applyImportPlan({ autoMerge: [], fresh: [], review: [{ incoming, candidates: [book[0]] }] }, [{ action: 'merge', candidateId: 'c1' }]).updates[0].same;
  assert.equal(review(card(1)), true);
  assert.equal(review(card(1, ['+13015550199'])), false);
});

test('what an import writes about a person holds no trust field, whatever the edge says', () => {
  const e = edge({ peer_name: 'Ada', trusted: true, open_visibility: true, blocked: true, contact_info: { phones: ['+1'], emails: ['a@x'] } } as Partial<TrustEdge>);
  assert.deepEqual(infoFieldsOf(e), { fingerprint: 'FP', name: 'Ada', email: 'a@x', public_key: '', phone: '+1', phones: ['+1'], emails: ['a@x'], notes: '', contact_info: { phones: ['+1'], emails: ['a@x'] } });
});
