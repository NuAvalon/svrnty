// src/lib/contacts/known-card-backfill.test.ts: what a valid card may add to somebody already in the book. Each value stands on its own: a record that lacks one
// of the three never has another one replaced. Run: npx tsx --test src/lib/contacts/known-card-backfill.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { knownCardBackfill, type CardValues } from './known-card-backfill';

const mb = (c: string, sealed?: true) => ({ mailbox_fp: c.repeat(64), mailbox_x25519_pk: c.repeat(64), mailbox_mlkem1024_pk: c.repeat(3136), ...(sealed ? { sealed } : {}) });
const CARD: CardValues = { pq: { pq_kem_public_key: 'KEM-card', pq_sig_public_key: 'SIG-card' }, deviceMailbox: mb('c', true), authorityPin: 'p'.repeat(64) };
const KEYS = { pq_kem_public_key: 'KEM-held', pq_sig_public_key: 'SIG-held' };

test('K1 a record that lacks everything gets everything, and a full one nothing', () => {
  assert.deepEqual(knownCardBackfill({}, CARD), { ...CARD.pq, device_mailbox: CARD.deviceMailbox, next_authority_commitment: CARD.authorityPin });
  assert.equal(knownCardBackfill({ ...KEYS, device_mailbox: mb('h', true), next_authority_commitment: 'h' }, CARD), null);
  assert.equal(knownCardBackfill({}, { pq: null, deviceMailbox: null, authorityPin: null }), null, 'an empty card gives nothing to write');
});

test('K2 lacking ONE value never replaces the two others', () => {
  const full = { ...KEYS, device_mailbox: mb('h', true), next_authority_commitment: 'h' };
  assert.deepEqual(knownCardBackfill({ ...full, next_authority_commitment: undefined }, CARD), { next_authority_commitment: CARD.authorityPin }, 'lacks the pin');
  assert.deepEqual(knownCardBackfill({ ...full, device_mailbox: undefined }, CARD), { device_mailbox: CARD.deviceMailbox }, 'lacks the block');
  assert.deepEqual(knownCardBackfill({ ...full, pq_kem_public_key: undefined }, CARD), { ...CARD.pq }, 'lacks the keys');
});

test('K3 an unmarked block held: a marked one takes its place, alone; an unmarked one does not', () => {
  const held = { ...KEYS, device_mailbox: mb('h'), next_authority_commitment: 'h' };
  assert.deepEqual(knownCardBackfill(held, CARD), { device_mailbox: CARD.deviceMailbox });
  assert.equal(knownCardBackfill(held, { ...CARD, deviceMailbox: mb('c') }), null);
});

test('K4 both screens use this rule, on the record the write is applied to, and write none of the three by hand for a known contact', () => {
  for (const [file, card] of [['ContactManagement', 'd'], ['JoinerCeremony', 'peer']]) {
    const s = readFileSync(`src/components/${file}.tsx`, 'utf8');
    assert.equal(s.split(`await updateContact(existing.id, (held) => knownCardBackfill(held, ${card}) ?? {});`).length - 1, 1, `${file}: the one generic write for a known contact`);
    assert.doesNotMatch(s, /updateContact\(existing\.id, \{/, `${file}: no hand-made patch for a known contact`);
    assert.doesNotMatch(s, /!existing\.(device_mailbox|pq_kem_public_key|next_authority_commitment)\b/, `${file}: no second copy of the rule`);
  }
});
