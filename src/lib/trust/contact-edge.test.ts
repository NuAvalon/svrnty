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

test('a keyless demo row\'s edge is checked against its stand-in (the fallback the projection already makes)', () => {
  const edge = contactRecordToEdge({ id: 'd1', name: 'Demo', public_key: '', metadata: { sample_fingerprint: 'standin', owner_verify: { owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', fingerprint: 'standin' } } } as never);
  assert.equal(edge.peer_fingerprint, 'standin');
  assert.equal(ownerHasVerified(edge), true);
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

test('keyless sample rows keep a stable demo fingerprint for peer chords', () => {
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
  assert.equal(edge.peer_fingerprint, 'a11a10e1ace00000000000000000000000000001');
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

// ── One precedence for the two places a block lives and the two places a share flag lives ──────────────
// blocked: a block in EITHER the record or its metadata is a block (the same rule as isContactBlocked).
// open_visibility / trust_visibility: a grant needs one source to say yes and NO source to say no.
// Both are the fail-safe reading: a block is never lost, a "no" is never overridden by a stale "yes".
const odd: unknown[] = [undefined, null, true, false, 0, 1, '', 'yes'];
const present = (v: unknown) => v !== undefined && v !== null;

test('a block kept only in metadata still makes the edge blocked, even when the record says false', () => {
  assert.equal(contactRecordToEdge({ id: 'b1', blocked: false, metadata: { blocked: true } }).blocked, true);
  assert.equal(contactRecordToEdge({ id: 'b2', blocked: true, metadata: { blocked: false } }).blocked, true);
  assert.equal(contactRecordToEdge({ id: 'b3', metadata: { blocked: true } }).blocked, true);
  assert.equal(contactRecordToEdge({ id: 'b4', blocked: true }).blocked, true);
  assert.equal(contactRecordToEdge({ id: 'b5', blocked: false, metadata: { blocked: false } }).blocked, false);
  assert.equal(contactRecordToEdge({ id: 'b6' }).blocked, false);
});

test('a stale record-level open_visibility true cannot override share_settings saying false', () => {
  const e = (top: unknown, ss: unknown) =>
    contactRecordToEdge({ id: 'o', open_visibility: top, metadata: { share_settings: { open_visibility: ss } } }).open_visibility;
  assert.equal(e(true, false), false);
  assert.equal(e(false, true), false);
  assert.equal(e(true, true), true);
  assert.equal(e(undefined, true), true);
  assert.equal(e(true, undefined), true);
  assert.equal(e(undefined, undefined), false);
  assert.equal(e(false, false), false);
});

test('trust_visibility reads the same way as open_visibility', () => {
  const e = (top: unknown, ss: unknown) =>
    contactRecordToEdge({ id: 't', trust_visibility: top, metadata: { share_settings: { trust_visibility: ss } } }).trust_visibility;
  assert.equal(e(true, false), false);
  assert.equal(e(false, true), false);
  assert.equal(e(undefined, true), true);
  assert.equal(e(true, undefined), true);
  assert.equal(e(undefined, undefined), false);
});

test('over odd values the new reads are never more disclosing and never less blocking than the old ?? reads', () => {
  for (const a of odd) for (const b of odd) {
    const oldOpen = !!((a as never) ?? (b as never));
    const newOpen = contactRecordToEdge({ id: 'g', open_visibility: a, metadata: { share_settings: { open_visibility: b } } }).open_visibility;
    assert.ok(!(newOpen && !oldOpen), `open_visibility (${String(a)}, ${String(b)}): new true but old false`);
    // a present falsy value is a "no": it must win over the other source
    if ((present(a) && !a) || (present(b) && !b)) assert.equal(newOpen, false, `open_visibility (${String(a)}, ${String(b)}) has a no`);
    const oldBlocked = !!((a as never) ?? (b as never));
    const newBlocked = contactRecordToEdge({ id: 'g', blocked: a, metadata: { blocked: b } }).blocked;
    assert.ok(!(oldBlocked && !newBlocked), `blocked (${String(a)}, ${String(b)}): old true but new false`);
    assert.equal(newBlocked, !!((a as never) || (b as never)), `blocked (${String(a)}, ${String(b)}) is the || of the two`);
  }
});

// ---------- #1189: per_contact_private and peer_discoverable_as_trusted read every copy ----------

const privateOf = (top: unknown, ss: unknown) =>
  contactRecordToEdge({ id: 'pr', per_contact_private: top, metadata: { share_settings: { per_contact_private: ss } } }).per_contact_private;
const discoverableOf = (top: unknown, meta: unknown) =>
  contactRecordToEdge({ id: 'pd', peer_discoverable_as_trusted: top, metadata: { peer_discoverable_as_trusted: meta } }).peer_discoverable_as_trusted;

test('per_contact_private is a restriction: a yes in either copy makes the contact private, a stale false cannot undo it', () => {
  assert.equal(privateOf(false, true), true, 'record false, share_settings true');
  assert.equal(privateOf(true, false), true, 'record true, share_settings false');
  assert.equal(privateOf(undefined, true), true);
  assert.equal(privateOf(true, undefined), true);
  assert.equal(privateOf(true, true), true);
  assert.equal(privateOf(false, false), false);
  assert.equal(privateOf(undefined, undefined), false);
  assert.equal(privateOf(false, undefined), false);
});

test('per_contact_private over odd values is the || of the two copies, and never less private than the old ?? read', () => {
  for (const a of odd) for (const b of odd) {
    const now = privateOf(a, b);
    assert.equal(now, !!((a as never) || (b as never)), `per_contact_private (${String(a)}, ${String(b)}) is the || of the two`);
    const old = !!((a as never) ?? (b as never));
    assert.ok(!(old && !now), `per_contact_private (${String(a)}, ${String(b)}): old private but now not`);
  }
});

test('peer_discoverable_as_trusted is the peer\'s consent: true only when every present copy is exactly true and at least one is present', () => {
  assert.equal(discoverableOf('yes', undefined), false, 'a non-boolean record value is not consent');
  assert.equal(discoverableOf(true, 'true'), false, 'a non-boolean copy beside a true is not consent');
  assert.equal(discoverableOf(true, false), false, 'a record-level true planted over a false the peer filled in reads false');
  assert.equal(discoverableOf(true, undefined), true);
  assert.equal(discoverableOf(undefined, true), true);
  assert.equal(discoverableOf(true, true), true);
  assert.equal(discoverableOf(false, true), false);
  assert.equal(discoverableOf(undefined, undefined), false);
  assert.equal(discoverableOf(false, undefined), false);
  assert.equal(discoverableOf(1, undefined), false);
  assert.equal(discoverableOf(true, 0), false);
  assert.equal(discoverableOf(null, true), true, 'null is absent, as it is for ??');
  assert.equal(discoverableOf(true, null), true);
});

test('peer_discoverable_as_trusted over odd values: exactly the every-present-is-true rule, and never wider than the old ?? read', () => {
  for (const a of odd) for (const b of odd) {
    const vals = [a, b].filter(present);
    const expected = vals.length > 0 && vals.every((v) => v === true);
    const now = discoverableOf(a, b);
    assert.equal(now, expected, `peer_discoverable_as_trusted (${String(a)}, ${String(b)})`);
    const old = !!((a as never) ?? (b as never));
    assert.ok(!(now && !old), `peer_discoverable_as_trusted (${String(a)}, ${String(b)}): now true but old false`);
  }
});

test('the three owner-side share flags and the peer consent do not bleed into each other', () => {
  const e = contactRecordToEdge({
    id: 'x', per_contact_private: true, open_visibility: true, trust_visibility: true,
    metadata: { peer_discoverable_as_trusted: false, share_settings: { per_contact_private: false, open_visibility: false, trust_visibility: false } },
  });
  assert.equal(e.per_contact_private, true);
  assert.equal(e.open_visibility, false);
  assert.equal(e.trust_visibility, false);
  assert.equal(e.peer_discoverable_as_trusted, false);
});

test('peer_discoverable_as_trusted: a present value that is not a boolean (array, object, a string, a number) is not consent, alone or beside a true; two absent copies are not consent', () => {
  for (const bad of [[], {}, [1], [true], { value: true }, 'true', 'yes', NaN, -1, 2]) {
    const name = JSON.stringify(bad) ?? String(bad);
    assert.equal(discoverableOf(bad, undefined), false, `record ${name}`);
    assert.equal(discoverableOf(undefined, bad), false, `mirror ${name}`);
    assert.equal(discoverableOf(bad, null), false, `record ${name}, mirror null`);
    assert.equal(discoverableOf(true, bad), false, `record true beside mirror ${name}`);
    assert.equal(discoverableOf(bad, true), false, `mirror true beside record ${name}`);
  }
  assert.equal(discoverableOf(null, null), false);
  assert.equal(discoverableOf(undefined, null), false);
  assert.equal(discoverableOf(null, undefined), false);
});
