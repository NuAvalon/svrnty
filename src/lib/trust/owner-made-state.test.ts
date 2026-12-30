// The one list of owner-made state (the stamp, the Trust grant, the mutual fields, distress), what drops it, and how a write is judged to change a stamp.
// The pin at the bottom reads the fields the edge projection (the thing every screen reads) accepts and makes a NEW one fail here until someone has
// decided whether it is owner-made state (add it to the list) or not (name it in the reviewed list with its reason).
//   npx tsx --test src/lib/trust/owner-made-state.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { withoutVerifyAndTrust,
  OWNER_MADE_TOP_LEVEL, OWNER_MADE_IN_METADATA, stripOwnerMadeState, carriesOwnerStamp, ownerStampChanged,
} from './owner-made-state';
import { contactRecordToEdge } from './contact-edge';
import { ownerHasVerified } from './trust-recipe';

const FP_A = 'a1'.repeat(32);
const FP_B = 'b2'.repeat(32);
const stamp = (fp: string, over: Record<string, unknown> = {}) => ({ owner_verified_at: '2026-12-01T00:00:00.000Z', method: 'in_person', fingerprint: fp, ...over });

// ---------- the strip ----------
test('strip: every listed field goes, at the top level and in metadata, and each is counted', () => {
  const rec = {
    name: 'N', trust_level: 'trusted', trusted: true, trusted_since: 't', verified_at: 'v', owner_verify: stamp(FP_A), distress_inbound: true,
    mutual: { they_trust_me: true, last_sync: null, reciprocal: true }, they_trust: true, verification: { method: 'email', verified_at: 'x' },
    metadata: { owner_verify: stamp(FP_A), distress_inbound: true, they_trust: true, notes: 'keep', tags: ['k'] },
  };
  const { clean, stripped } = stripOwnerMadeState(rec) as { clean: Record<string, unknown> & { metadata: Record<string, unknown>; trust_level: string; verification: unknown; name: string }; stripped: number };
  for (const k of OWNER_MADE_TOP_LEVEL) assert.equal(k in clean, false, `top-level ${k}`);
  for (const k of OWNER_MADE_IN_METADATA) assert.equal(k in clean.metadata, false, `metadata ${k}`);
  assert.equal(clean.trust_level, 'known');
  assert.deepEqual(clean.verification, { method: 'none', verified_at: null });
  assert.equal(clean.name, 'N');
  assert.deepEqual(clean.metadata, { notes: 'keep', tags: ['k'] });
  // 7 top-level + the grant + the legacy verification + 3 in metadata
  assert.equal(stripped, 12);
});

test('strip: a record with none of it is returned equal, with a count of 0, and the input is never changed', () => {
  const rec = { name: 'N', trust_level: 'known', verification: { method: 'none', verified_at: null }, metadata: { notes: 'x' } };
  const before = JSON.stringify(rec);
  const { clean, stripped } = stripOwnerMadeState(rec);
  assert.equal(stripped, 0);
  assert.deepEqual(clean, rec);
  assert.equal(JSON.stringify(rec), before);
  const dirty = { owner_verify: stamp(FP_A), metadata: { owner_verify: stamp(FP_A) } };
  const beforeDirty = JSON.stringify(dirty);
  stripOwnerMadeState(dirty);
  assert.equal(JSON.stringify(dirty), beforeDirty, 'a record with state is not mutated either');
});

test('strip: an unverified or known level is left alone; only a claimed grant is lowered', () => {
  for (const level of ['unverified', 'known', 'gray']) assert.equal((stripOwnerMadeState({ trust_level: level }).clean as { trust_level: string }).trust_level, level);
  for (const level of ['trusted', 'verified']) assert.equal((stripOwnerMadeState({ trust_level: level }).clean as { trust_level: string }).trust_level, 'known');
});

// ---------- the stamp comparison (equality on named fields as strings) ----------
test('carriesOwnerStamp: true for a stamp at the top level or in metadata, false otherwise', () => {
  assert.equal(carriesOwnerStamp({ owner_verify: stamp(FP_A) }), true);
  assert.equal(carriesOwnerStamp({ metadata: { owner_verify: stamp(FP_A) } }), true);
  assert.equal(carriesOwnerStamp({ metadata: {} }), false);
  assert.equal(carriesOwnerStamp({}), false);
  assert.equal(carriesOwnerStamp({ owner_verify: null }), false);
});

test('ownerStampChanged: adding, removing or changing any named field is a change, in either place', () => {
  const base = { owner_verify: stamp(FP_A), metadata: { owner_verify: stamp(FP_A) } };
  assert.equal(ownerStampChanged(base, { ...base }), false);
  assert.equal(ownerStampChanged({}, base), true, 'added');
  assert.equal(ownerStampChanged(base, {}), true, 'removed');
  for (const field of ['owner_verified_at', 'method', 'fingerprint']) {
    assert.equal(ownerStampChanged(base, { ...base, owner_verify: stamp(FP_A, { [field]: 'different' }) }), true, `top ${field}`);
    assert.equal(ownerStampChanged(base, { ...base, metadata: { owner_verify: stamp(FP_A, { [field]: 'different' }) } }), true, `meta ${field}`);
  }
  assert.equal(ownerStampChanged({ metadata: { owner_verify: stamp(FP_A) } }, { owner_verify: stamp(FP_A), metadata: { owner_verify: stamp(FP_A) } }), true, 'moved between places');
});

test('ownerStampChanged: equal is plain string equality; an unnamed extra field is not a change; a non-string never equals a string', () => {
  const a = { owner_verify: stamp(FP_A) };
  assert.equal(ownerStampChanged(a, { owner_verify: { ...stamp(FP_A), extra: 'x' } }), false, 'no reader looks at an unnamed field');
  assert.equal(ownerStampChanged(a, { owner_verify: stamp(FP_A.toUpperCase()) }), true, 'case is part of the string');
  assert.equal(ownerStampChanged(a, { owner_verify: stamp(FP_A, { method: 5 }) }), true, 'a number is not the string it prints as');
  assert.equal(ownerStampChanged({ owner_verify: stamp(FP_A, { method: 5 }) }, { owner_verify: stamp(FP_A, { method: '5' }) }), true);
  assert.equal(ownerStampChanged({ owner_verify: 'junk' }, { owner_verify: 'junk' }), false, 'an unchanged junk value is not a change');
  assert.equal(ownerStampChanged({ owner_verify: 'junk' }, {}), true);
});

// ---------- what a screen reads is key-bound, from every shape a row can be in ----------
test('NEG: a keyless row carrying an old mark reads NOT verified, whichever place the mark is in', () => {
  for (const row of [
    { id: 'k1', owner_verify: stamp(FP_A) },
    { id: 'k2', metadata: { owner_verify: stamp(FP_A) } },
    { id: 'k3', owner_verify: stamp(FP_A), metadata: { owner_verify: stamp(FP_A) } },
  ]) assert.equal(ownerHasVerified(contactRecordToEdge(row)), false, row.id);
});

test('a mark counts only for the key it was made for; the old key coming back counts it again (A, B, A)', () => {
  const marked = { owner_verify: stamp(FP_A), metadata: { owner_verify: stamp(FP_A) } };
  assert.equal(ownerHasVerified(contactRecordToEdge({ id: 'r', fingerprint: FP_A, ...marked })), true);
  assert.equal(ownerHasVerified(contactRecordToEdge({ id: 'r', fingerprint: FP_B, ...marked })), false, 'a different key: not verified');
  assert.equal(ownerHasVerified(contactRecordToEdge({ id: 'r', fingerprint: FP_A, ...marked })), true, 'the first key again: counts again, by design');
  assert.equal(ownerHasVerified(contactRecordToEdge({ id: 'r', fingerprint: FP_A, owner_verify: stamp(FP_A, { owner_verified_at: '' }) })), false, 'a stamp with no time is not one');
});

// ---------- the list is pinned to what the readers accept ----------
// Every field the edge projection reads is either owner-made state (must be on the strip list) or reviewed as not being it, with the reason.
const REVIEWED_NOT_OWNER_MADE_TOP: Record<string, string> = {
  added_at: 'when the row was made', blocked: 'a block only tightens; it is not a trust or verify mark', connection_channels: 'contact channels',
  connection_status: 'a display lifecycle', contact_info: 'phones, emails, links', decay_days: 'display', disclosed_circle: 'a computed visibility output, not a mark of trust',
  email: 'the contact\'s address', fingerprint: 'the key identity', id: 'the row id',
  know_unanswered: 'a question to the owner on their own screen, grants nothing; believed only from an edge, a stored row\'s is worked out from the answer', last_interaction: 'display', metadata: 'the container (its own keys are classified below)',
  name: 'the contact\'s name', notes: 'the owner\'s note', open_visibility: 'a share setting', peer_discoverable_as_trusted: 'the peer\'s own consent signal, not a mark here',
  peer_email: 'projection alias', peer_fingerprint: 'projection alias', peer_name: 'projection alias', peer_pq_kem_public_key: 'a key', peer_pq_sig_public_key: 'a key',
  peer_public_key: 'a key', pending_intro: 'a display lifecycle', per_contact_private: 'a share setting', pq_kem_public_key: 'a key', pq_sig_public_key: 'a key',
  public_key: 'a key', tags: 'labels', trust_history: 'display history, grants nothing', trust_visibility: 'a share setting', verification: 'reset by the strip (legacy shape; ownerHasVerified does not read it)',
};
const REVIEWED_NOT_OWNER_MADE_META: Record<string, string> = {
  blocked: 'a block only tightens', connection_status: 'display', disclosed_circle: 'a visibility output', grow_gate: 'Gate provenance, dropped by the import itself',
  grow_invite_nonce: 'Gate provenance', grow_mint_channel: 'Gate provenance', last_moment: 'display', last_moment_at: 'display', method_delivery: 'display', notes: 'the owner\'s note',
  peer_discoverable_as_trusted: 'the peer\'s consent signal', pending_intro: 'display', sample: 'demo marker, nothing reads it for trust',
  sample_lane: 'display', sample_revision: 'display', share_settings: 'share settings', tags: 'labels', trust_outbound: 'display of our own outbound, no grant', trust_probe: 'display',
};

function projectionFields() {
  const src = readFileSync(new URL('./contact-edge.ts', import.meta.url), 'utf8');
  const a = src.indexOf('export function contactRecordToEdge');
  assert.ok(a >= 0, 'contactRecordToEdge not found');
  const b = src.indexOf('\n}\n', a);
  const body = src.slice(a, b);
  const top = new Set([...body.matchAll(/\bc\.(\w+)/g)].map((m) => m[1]));
  const meta = new Set([...body.matchAll(/\bc\.metadata\??\.(\w+)/g)].map((m) => m[1]));
  top.delete('metadata'); // the container itself is reviewed above
  return { top, meta };
}

test('pin: every field the edge projection reads at the top level is on the strip list or reviewed as not owner-made', () => {
  const { top } = projectionFields();
  const unclassified = [...top].filter((f) => !(OWNER_MADE_TOP_LEVEL as readonly string[]).includes(f) && !(f in REVIEWED_NOT_OWNER_MADE_TOP));
  assert.deepEqual(unclassified, [], 'a reader accepts a new field: decide whether it is owner-made state');
});

test('pin: every field the projection reads inside metadata is on the strip list or reviewed', () => {
  const { meta } = projectionFields();
  const unclassified = [...meta].filter((f) => !(OWNER_MADE_IN_METADATA as readonly string[]).includes(f) && !(f in REVIEWED_NOT_OWNER_MADE_META));
  assert.deepEqual(unclassified, []);
});

test('pin: nothing on the strip list is dead (each is still read by the projection) and nothing is both listed and reviewed', () => {
  const { top, meta } = projectionFields();
  // `trusted` reaches the projection through edgeTrusted, not as c.trusted, and is stripped for that reason.
  for (const f of OWNER_MADE_TOP_LEVEL) if (f !== 'trusted') assert.ok(top.has(f), `top-level ${f} is no longer read: remove it or fix the pin`);
  for (const f of OWNER_MADE_IN_METADATA) assert.ok(meta.has(f), `metadata ${f} is no longer read`);
  for (const f of OWNER_MADE_TOP_LEVEL) assert.ok(!(f in REVIEWED_NOT_OWNER_MADE_TOP), `${f} is both stripped and reviewed`);
  for (const f of OWNER_MADE_IN_METADATA) assert.ok(!(f in REVIEWED_NOT_OWNER_MADE_META), `${f} is both stripped and reviewed`);
});

test('pin: the reviewed lists name no field the projection no longer reads (they cannot rot)', () => {
  const { top, meta } = projectionFields();
  assert.deepEqual(Object.keys(REVIEWED_NOT_OWNER_MADE_TOP).filter((f) => f !== 'metadata' && !top.has(f)), []);
  assert.deepEqual(Object.keys(REVIEWED_NOT_OWNER_MADE_META).filter((f) => !meta.has(f)), []);
});

test('a link made anew: what the owner checked and gave goes, what the other side said and everything else stays, and the input is not changed', () => {
  const stamp = { owner_verified_at: 't', method: 'in_person', fingerprint: 'f' };
  const row = { id: 'x', name: 'Ana', owner_verify: stamp, trusted: true, trusted_since: 't', verified_at: 't', trust_level: 'trusted', verification: { method: 'in_person', verified_at: 't' }, mutual: true, they_trust: true, distress_inbound: 'd', metadata: { notes: 'n', owner_verify: stamp, they_trust: true, distress_inbound: 'd' } };
  const before = structuredClone(row);
  assert.deepEqual(JSON.parse(JSON.stringify({ ...row, ...withoutVerifyAndTrust(row) })), { id: 'x', name: 'Ana', trust_level: 'known', verification: { method: 'none', verified_at: null }, mutual: true, they_trust: true, distress_inbound: 'd', metadata: { notes: 'n', they_trust: true, distress_inbound: 'd' } });
  assert.deepEqual(row, before);
  assert.deepEqual(JSON.parse(JSON.stringify(withoutVerifyAndTrust({ id: 'y', trust_level: 'unverified' }))), { id: 'y', trust_level: 'unverified' });
});
