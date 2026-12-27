// src/lib/trust/contact-edge.test.ts
// The projection carries pq to the edge — the end-to-end half of the "PQ-keys-dropped-on-every-edge".
// Run: npx tsx --test src/lib/trust/contact-edge.test.ts
import { test } from 'node:test';
import { ownerHasVerified } from './trust-recipe';
import assert from 'node:assert/strict';
import { contactRecordToEdge } from './contact-edge';

const kem = 'AAAA-ml-kem-pubkey-b64';
const sig = 'BBBB-ml-dsa-pubkey-b64';

test('carries pq from a ContactRecord (pq_*_public_key) → edge.peer_pq_*_public_key', () => {
  const edge = contactRecordToEdge({
    id: 'x', fingerprint: 'fp1', name: 'Bob', public_key: 'PK',
    pq_kem_public_key: kem, pq_sig_public_key: sig,
  });
  assert.equal(edge.peer_pq_kem_public_key, kem);
  assert.equal(edge.peer_pq_sig_public_key, sig);
  assert.equal(edge.peer_fingerprint, 'fp1');
  assert.equal(edge.peer_public_key, 'PK');
});

test('carries pq from an already-edge-shaped source (peer_pq_*) unchanged', () => {
  const edge = contactRecordToEdge({
    id: 'y', peer_fingerprint: 'fp2', peer_name: 'Ada', peer_public_key: 'PK2',
    peer_pq_kem_public_key: kem, peer_pq_sig_public_key: sig,
  });
  assert.equal(edge.peer_pq_kem_public_key, kem);
  assert.equal(edge.peer_pq_sig_public_key, sig);
});

test('carries owner_verify from metadata for the trust prereq', () => {
  const edge = contactRecordToEdge({
    id: 'v',
    fingerprint: 'fp4',
    name: 'Eli',
    public_key: 'PK4',
    metadata: { owner_verify: { owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', fingerprint: 'fp4' } },
  });
  assert.equal(edge.owner_verify?.method, 'in_person');
  assert.equal(ownerHasVerified(edge), true, 'the edge shape (peer_fingerprint) is checked against the stamp\'s own key');
});

test('a stamp on the record is checked against the record\'s CURRENT key: another key, or no fingerprint on the stamp, does not count', () => {
  const stamp = (fingerprint?: string) => ({ owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', ...(fingerprint ? { fingerprint } : {}) });
  const edgeFor = (fp: string, s: unknown) => contactRecordToEdge({ id: 'v', fingerprint: fp, name: 'Eli', public_key: 'PK4', metadata: { owner_verify: s } });
  assert.equal(ownerHasVerified(edgeFor('fp4', stamp('fp4'))), true);
  assert.equal(ownerHasVerified(edgeFor('fp5', stamp('fp4'))), false, 'a stamp for another key');
  assert.equal(ownerHasVerified(edgeFor('fp4', stamp())), false, 'a legacy stamp: it never said which key');
});

test('a contact without keys goes by its own id on the map, and a stamp for a number in its metadata does not count', () => {
  const edge = contactRecordToEdge({ id: 'd1', name: 'Demo', public_key: '', metadata: { sample_fingerprint: 'standin', owner_verify: { owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', fingerprint: 'standin' } } } as never);
  assert.equal(edge.peer_fingerprint, '');
  assert.equal(edge.id, 'd1');
  assert.equal(ownerHasVerified(edge), false);
});

test('carries they_trust and open_visibility for witnessed peer springs', () => {
  const edge = contactRecordToEdge({
    id: 't',
    fingerprint: 'fp-sally',
    name: 'Sally',
    public_key: 'PK',
    they_trust: ['fp-joe'],
    metadata: { share_settings: { open_visibility: true } },
  });
  assert.deepEqual(edge.they_trust, ['fp-joe']);
  assert.equal(edge.open_visibility, true);
});

test('carries Gate provenance on metadata without making it a star flag by default', () => {
  const edge = contactRecordToEdge({
    id: 'g',
    fingerprint: 'fp-gate',
    name: 'Pat',
    public_key: 'PK',
    metadata: { grow_invite_nonce: 'CODE1', grow_mint_channel: 'remote' },
  });
  assert.equal(edge.metadata?.grow_invite_nonce, 'CODE1');
  assert.equal(edge.metadata?.grow_mint_channel, 'remote');
  assert.equal(edge.metadata?.grow_gate, undefined);
});

test('carries inbound distress as a witnessed receipt', () => {
  const edge = contactRecordToEdge({
    id: 'd',
    fingerprint: 'fp5',
    name: 'Ada',
    public_key: 'PK5',
    metadata: { distress_inbound: true },
  });
  assert.equal(edge.distress_inbound, true);
});

test('a contact without keys keeps its id and its peer chords', () => {
  const edge = contactRecordToEdge({
    id: 'uuid-ada',
    name: 'Ada',
    public_key: '',
    metadata: {
      sample: true,
      sample_fingerprint: 'a11a10e1ace00000000000000000000000000001',
      they_trust: ['61ace00000000000000000000000000000000003'],
      disclosed_circle: ['61ace00000000000000000000000000000000003'],
      share_settings: { open_visibility: true },
    },
  });
  assert.equal(edge.peer_fingerprint, '');
  assert.equal(edge.id, 'uuid-ada');
  assert.deepEqual(edge.they_trust, ['61ace00000000000000000000000000000000003']);
  assert.deepEqual(edge.disclosed_circle, ['61ace00000000000000000000000000000000003']);
  assert.equal(edge.open_visibility, true);
});

test('mutual_contacts is not projected as disclosed_circle', () => {
  const edge = contactRecordToEdge({
    id: 'm',
    fingerprint: 'fp-m',
    name: 'Mo',
    public_key: 'PK',
    metadata: { mutual_contacts: ['fp-other'] },
  });
  assert.equal(edge.disclosed_circle, undefined);
});

test('a contact with no pq → edge pq is undefined (no crash, classical-only edge)', () => {
  const edge = contactRecordToEdge({ id: 'z', fingerprint: 'fp3', name: 'Cy', public_key: 'PK3' });
  assert.equal(edge.peer_pq_kem_public_key, undefined);
  assert.equal(edge.peer_pq_sig_public_key, undefined);
  assert.equal(edge.peer_fingerprint, 'fp3');
});
