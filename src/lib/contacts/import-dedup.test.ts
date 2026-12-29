// import-dedup tests — exact-key auto-merge, living-wins field-union, review-not-silent, idempotency.
// Phones must be valid E.164 (8-15 digits) or normalizeChannel drops them (no dedup key).
// Run: npx tsx --test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dedupeContacts } from './import-dedup';
import { livingWinsMerge, sharesChannel } from './dedup';
import type { TrustEdge } from '../trust/types';

// Default edge is KNOWN-living (trusted:false, has fingerprint = rank 1) so the plain auto-merge
// tests don't trip the trusted-target guard; the tests set trusted:true explicitly.
const edge = (over: Partial<TrustEdge> = {}): TrustEdge => ({
  id: 'e', peer_fingerprint: 'FP', peer_name: 'Existing', peer_email: '', peer_public_key: '',
  contact_info: { phones: [], emails: [] }, trusted: false, trusted_since: null,
  last_interaction: '', decay_days: 730, trust_history: [],
  verification: { method: 'none', verified_at: null },
  mutual: { they_trust_me: null, last_sync: null, reciprocal: false },
  tags: [], notes: '', connection_channels: [], added_at: '', ...over,
});

test('exact-key: incoming sharing a phone auto-merges (not fresh); living name wins; email unions', () => {
  const existing = [edge({ id: 'a', peer_name: 'Grace Hopper', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { peer_name: 'G. Hopper', contact_info: { phones: ['+13015550100'], emails: ['grace@navy.mil'] } },
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.autoMerge.length, 1);
  assert.equal(plan.fresh.length, 0);
  assert.equal(plan.autoMerge[0].survivor.peer_name, 'Grace Hopper');            // living wins
  assert.deepEqual(plan.autoMerge[0].survivor.contact_info?.emails, ['grace@navy.mil']); // unioned
});

test('living-wins: attested scalar NOT overwritten; living non-empty email wins; phones union', () => {
  const existing = edge({ notes: 'met at conf', peer_email: 'a@x.com', contact_info: { phones: ['+13015550100'], emails: [] } });
  const incoming: Partial<TrustEdge> = { notes: 'stale', peer_email: 'b@x.com', contact_info: { phones: ['+13015550100', '+442071838750'], emails: [] } };
  const m = livingWinsMerge(existing, incoming);
  assert.equal(m.notes, 'met at conf');                                    // attested not overwritten
  assert.equal(m.peer_email, 'a@x.com');                                   // living non-empty wins
  assert.deepEqual(m.contact_info?.phones, ['+13015550100', '+442071838750']); // union
});

test('living-wins: empty living scalar is filled from incoming', () => {
  const m = livingWinsMerge(edge({ notes: '' }), { notes: 'first note' });
  assert.equal(m.notes, 'first note');
});

test('ambiguous: incoming matching >1 existing → review, NEVER a silent merge', () => {
  const existing = [
    edge({ id: 'a', contact_info: { phones: ['+13015550100'], emails: [] } }),
    edge({ id: 'b', contact_info: { phones: [], emails: ['shared@x.com'] } }),
  ];
  const incoming: Partial<TrustEdge>[] = [
    { peer_email: 'shared@x.com', contact_info: { phones: ['+13015550100'], emails: [] } }, // shares phone w/ a, email w/ b
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.review.length, 1);
  assert.equal(plan.autoMerge.length, 0);
  assert.equal(plan.review[0].candidates.length, 2);
});

test('no channel match → fresh (gray) contact', () => {
  const existing = [edge({ contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [{ peer_name: 'Stranger', contact_info: { phones: ['+13015559999'], emails: [] } }];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.fresh.length, 1);
  assert.equal(plan.autoMerge.length, 0);
});

test('idempotent: re-importing the merged survivor yields no new fresh row', () => {
  const existing = [edge({ id: 'a', peer_name: 'Ada', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [{ peer_name: 'Ada', contact_info: { phones: ['+13015550100'], emails: ['ada@x.com'] } }];
  const first = dedupeContacts(incoming, existing);
  const merged = first.autoMerge.map((m) => m.survivor);
  const second = dedupeContacts(incoming, merged);   // re-import same against merged book
  assert.equal(second.fresh.length, 0);              // no dupe
  assert.equal(second.autoMerge.length, 1);          // re-matches its own channel
});

// ─── trusted-target channel-injection guard ───
// A gray import that shares ONE channel with a TRUSTED edge (→ single match) but carries an EXTRA
// reachability channel would, on silent auto-merge, UNION that channel onto the trusted edge. Guard:
// an add into a trusted target → review (never silent). The unnormalizable cases are the regression a
// normalized-key guard would MISS (bare national phone / custom-platform handle raw-unioned by livingWinsMerge).
const trusted = (over: Partial<TrustEdge> = {}): TrustEdge => edge({ trusted: true, ...over });

test('net-new channel into a TRUSTED target → review (reason trusted-net-new), not silent auto-merge', () => {
  const existing = [trusted({ id: 'v', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { contact_info: { phones: ['+13015550100'], emails: ['added@x.com'] } }, // shares phone, ADDS an email
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.autoMerge.length, 0);                 // NOT silently merged
  assert.equal(plan.review.length, 1);
  assert.equal(plan.review[0].reason, 'trusted-net-new'); // security copy, not disambiguation
  assert.deepEqual(plan.review[0].candidates.map((c) => c.id), ['v']);
});

test('REGRESSION: a bare national phone (UNNORMALIZABLE) injected into a trusted target → review', () => {
  // The vuln a normalized-key guard misses: '555-1234' has no E.164 form → no dedup key → dropped from a
  // normalized-key net-new check, yet livingWinsMerge raw-UNIONs it onto the trusted edge. Must route to review.
  const existing = [trusted({ id: 'v', peer_email: 'grace@navy.mil', contact_info: { phones: [], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { peer_email: 'grace@navy.mil', contact_info: { phones: ['555-1234'], emails: [] } }, // shares email, injects bare phone
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.autoMerge.length, 0, 'bare-phone injection must NOT silently auto-merge into a trusted edge');
  assert.equal(plan.review.length, 1);
  assert.equal(plan.review[0].reason, 'trusted-net-new');
});

test('REGRESSION: a custom-platform handle (UNNORMALIZABLE) injected into a trusted target → review', () => {
  const existing = [trusted({ id: 'v', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { contact_info: { phones: ['+13015550100'], handles: { myapp: '@attacker' } } }, // shares phone, injects custom handle
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.autoMerge.length, 0, 'custom-handle injection must NOT silently auto-merge into a trusted edge');
  assert.equal(plan.review.length, 1);
  assert.equal(plan.review[0].reason, 'trusted-net-new');
});

test('idempotent re-import into a TRUSTED target adds nothing → auto-merge (guard does not over-trigger)', () => {
  const existing = [trusted({ id: 'v', peer_email: 'x@y.com', contact_info: { phones: ['+13015550100'], emails: [] } })];
  const incoming: Partial<TrustEdge>[] = [
    { peer_email: 'x@y.com', contact_info: { phones: ['+13015550100'], emails: [] } }, // same channels, nothing new
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.review.length, 0);
  assert.equal(plan.autoMerge.length, 1);
});

test('net-new channel into a NON-trusted (known-living) target → auto-merge (convenience preserved)', () => {
  const existing = [edge({ id: 'k', contact_info: { phones: ['+13015550100'], emails: [] } })]; // edge() = trusted:false
  const incoming: Partial<TrustEdge>[] = [
    { contact_info: { phones: ['+13015550100'], emails: ['added@x.com'] } }, // adds an email
  ];
  const plan = dedupeContacts(incoming, existing);
  assert.equal(plan.review.length, 0);
  assert.equal(plan.autoMerge.length, 1); // non-trusted target → guard does not fire
});

// The book is read once instead of once per imported row. This asks the old rule (sharesChannel of every entry) and the plan the same random books.
test('the same people match, in the same order, as when every entry is asked', () => {
  let seed = 20261227;
  const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor((seed / 2147483648) * n); };
  const phones = ['+15550001111', '+1 (555) 000-1111', '+15550002222', '555-0001', '+4915112345678', ''];
  const mails = ['a@x.org', ' A@X.org ', 'b@x.org', 'not a mail', 'c@x.org'];
  const names = ['@Ann', 'ann', 'bob', ''];
  const some = <T,>(from: T[]) => Array.from({ length: rnd(3) }, () => from[rnd(from.length)]);
  const channels = () => ({
    peer_email: rnd(2) ? mails[rnd(mails.length)] : '',
    contact_info: { phones: some(phones), emails: some(mails), handles: rnd(2) ? { signal: names[rnd(4)], telegram: names[rnd(4)], custom: 'x' } : {} },
  });
  const seen = { none: 0, one: 0, more: 0 };
  for (let round = 0; round < 400; round++) {
    const book = Array.from({ length: rnd(8) }, (_, i) => ({ id: `e${i}`, peer_name: `P${i}`, trusted: false, ...channels() }) as unknown as TrustEdge);
    const rows = Array.from({ length: 1 + rnd(4) }, (_, i) => ({ peer_name: `R${i}`, ...channels() }) as Partial<TrustEdge>);
    const plan = dedupeContacts(rows, book);
    for (const row of rows) {
      const old = book.filter((e) => sharesChannel({ peer_email: row.peer_email ?? '', contact_info: row.contact_info }, e)).map((e) => e.id);
      const got = plan.fresh.includes(row) ? []
        : plan.autoMerge.filter((m) => m.incoming === row).map((m) => m.existing.id)
          .concat(plan.review.filter((v) => v.incoming === row).flatMap((v) => v.candidates.map((c) => c.id)));
      assert.deepEqual(got, old);
      seen[old.length === 0 ? 'none' : old.length === 1 ? 'one' : 'more']++;
    }
  }
  assert.ok(seen.none > 50 && seen.one > 50 && seen.more > 50, JSON.stringify(seen)); // all three answers were really asked for
});

test('a large book is read once, not once per imported row', () => {
  let reads = 0;
  const book = Array.from({ length: 300 }, (_, i) => ({ id: `e${i}`, peer_name: `P${i}`, trusted: false, get peer_email() { reads++; return `p${i}@x.org`; } }) as unknown as TrustEdge);
  const rows = Array.from({ length: 300 }, (_, i) => ({ peer_name: `R${i}`, peer_email: `new${i}@x.org` }) as Partial<TrustEdge>);
  assert.equal(dedupeContacts(rows, book).fresh.length, 300);
  assert.ok(reads <= 300 * 4, `the book's entries were read ${reads} times`);
});

const nameOnly = (id: string, name: string, over: Partial<TrustEdge> = {}): TrustEdge => edge({ id, peer_name: name, peer_fingerprint: '', ...over });
const card = (name: string, over: Partial<TrustEdge> = {}): Partial<TrustEdge> => ({ peer_name: name, contact_info: { phones: [], emails: [], handles: {}, urls: [], extras: [] }, ...over });

test('somebody with only a name is found again by exactly that name, so the same file twice adds nobody', () => {
  const plan = dedupeContacts([card('Aunt May'), card('Ben')], [nameOnly('a', 'Aunt May'), nameOnly('b', 'Ben')]);
  assert.deepEqual(plan.autoMerge.map((m) => m.existing.id), ['a', 'b']);
  assert.equal(plan.fresh.length + plan.review.length, 0);
});

test('two people of one name in a file stay two people: each book entry answers for one row', () => {
  assert.equal(dedupeContacts([card('Ben'), card('Ben')], []).fresh.length, 2);
  const again = dedupeContacts([card('Ben'), card('Ben')], [nameOnly('a', 'Ben'), nameOnly('b', 'Ben')]);
  assert.deepEqual(again.autoMerge.map((m) => m.existing.id), ['a', 'b']);
  assert.equal(dedupeContacts([card('Ben'), card('Ben')], [nameOnly('a', 'Ben')]).fresh.length, 1);
});

test('a name is never enough when either side holds anything else', () => {
  const book = (over: Partial<TrustEdge>) => dedupeContacts([card('Ben')], [nameOnly('a', 'Ben', over)]).fresh.length;
  assert.equal(book({ peer_fingerprint: 'FP' }), 1);
  assert.equal(book({ peer_public_key: 'KEY' }), 1);
  assert.equal(book({ peer_email: 'ben@x.com' }), 1);
  assert.equal(book({ contact_info: { phones: ['555-0100'], emails: [] } }), 1); // no key can be made of it, and it is still a number
  assert.equal(book({ contact_info: { phones: [], emails: [], handles: { signal: '@ben' } } }), 1);
  assert.equal(book({ notes: 'the plumber' }), 1);
  assert.equal(dedupeContacts([card('Ben', { contact_info: { phones: ['555-0100'], emails: [] } })], [nameOnly('a', 'Ben')]).fresh.length, 1);
  assert.equal(dedupeContacts([card('ben')], [nameOnly('a', 'Ben')]).fresh.length, 1);
  assert.equal(dedupeContacts([card('')], [nameOnly('a', '')]).fresh.length, 1);
  assert.equal(dedupeContacts([card('Ben', { notes: 'the plumber' })], [nameOnly('a', 'Ben', { notes: 'the plumber' })]).autoMerge.length, 1);
});
