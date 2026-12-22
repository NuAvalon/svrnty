// src/lib/sync/know-reveal-never-asked.test.ts
// "Never asked wins": a person the owner was never asked about is NOT in the know reveal set, even with the
// open-visibility box ticked. One shared answer (inKnowRevealSet over the projected edge) is read by the peers a
// round may name, by the pass that completes or drops a session already in flight, by the relay drain, and by the
// headless report. The derived bit is never written back to a record.
//
// Run: node --import tsx --test src/lib/sync/know-reveal-never-asked.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ContactRecord } from '@/lib/identity/client-store';
import type { OrchestratorDeps, PSISyncOptions } from '@/lib/trust/mutual-trust-sync';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import { inKnowRevealSet } from '@/lib/trust/know-reveal-set';
import { consentFromRecord } from '@/lib/contacts/share-settings-patch';
import { allowedRowShouldExist } from './allowed-sync';
import { buildKnowOverlayDeps, runPsiCompletionPass, type KnowOverlayStore, type CompleteTrustSyncFn } from './know-layer-sync';

const OWNER = 'owner-fp';
const OPTIONS: PSISyncOptions = { satelliteUrl: 'https://satellite.test', myFingerprint: OWNER, signFn: () => new Uint8Array(64) };
const DEPS = {} as OrchestratorDeps;

type Kind = 'shown' | 'private' | 'pending' | 'never' | 'flagged';

// The stored shape of each state. 'never' = no answer at all; 'flagged' = the old per-contact mark true over a shown answer.
// The ticked box is stored where the app stores it (share_settings.open_visibility) AND on the record, so every reader sees it.
function metadataFor(kind: Kind): Record<string, unknown> {
  const box = { open_visibility: true };
  if (kind === 'never') return { share_settings: { ...box } };
  if (kind === 'shown') return { share_settings: { ...box, know_choice: 'shown' } };
  if (kind === 'private') return { share_settings: { ...box, know_choice: 'private', per_contact_private: true } };
  if (kind === 'pending') return { share_settings: { ...box, know_choice: 'pending' } };
  return { share_settings: { ...box, know_choice: 'shown', per_contact_private: true } };
}

function rec(fp: string, kind: Kind, extra: Partial<ContactRecord> = {}): ContactRecord {
  const md = metadataFor(kind);
  return {
    id: `id-${fp}-${kind}`,
    fingerprint: fp,
    name: 'Someone',
    email: '',
    public_key: 'pk',
    trust_level: 'known',
    added_at: '2026-12-01T00:00:00.000Z',
    open_visibility: true, // the box is ticked in every case below
    metadata: md,
    ...extra,
  } as ContactRecord;
}

function fakeStore(contacts: ContactRecord[]) {
  const writes: Array<{ id: string; updates: Partial<ContactRecord> }> = [];
  const store: KnowOverlayStore = { getAllContacts: async () => contacts, updateContact: async (id, updates) => void writes.push({ id, updates }) };
  return { store, writes };
}

const session = { psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', disclosed_circle: ['c1'] } as Partial<ContactRecord>;

// ── the one answer ──────────────────────────────────────────────────────────────────────────────

test('N1: the projected edge holds a never-asked person back; shown stays in; private, pending, flagged stay out', () => {
  assert.equal(contactRecordToEdge(rec('p', 'shown')).per_contact_private, false);
  for (const k of ['never', 'private', 'pending', 'flagged'] as const) assert.equal(contactRecordToEdge(rec('p', k)).per_contact_private, true, k);
});

test('N2: inKnowRevealSet is true only for open + shown + not blocked', () => {
  assert.equal(inKnowRevealSet(contactRecordToEdge(rec('p', 'shown'))), true);
  for (const k of ['never', 'private', 'pending', 'flagged'] as const) assert.equal(inKnowRevealSet(contactRecordToEdge(rec('p', k))), false, k);
  assert.equal(inKnowRevealSet(contactRecordToEdge(rec('p', 'shown', { blocked: true }))), false);
  assert.equal(inKnowRevealSet(contactRecordToEdge(rec('p', 'shown', { open_visibility: false }))), false);
  assert.equal(inKnowRevealSet({ open_visibility: true, per_contact_private: 'yes' as unknown as boolean }), false, 'a malformed flag leaves the person out');
});

test('N3: an edge projected again keeps its bit (the edge carries no share_settings)', () => {
  const once = contactRecordToEdge(rec('p', 'shown'));
  assert.equal(contactRecordToEdge(once).per_contact_private, false);
  const held = contactRecordToEdge(rec('p', 'never'));
  assert.equal(contactRecordToEdge(held).per_contact_private, true);
});

test('N3b: a STORED record that carries a peer_fingerprint string is still a record: its visibility is read', () => {
  // An edge is peer_fingerprint (string) AND no fingerprint. Every stored ContactRecord has fingerprint, so a stray
  // peer_fingerprint on one (an import path, a vcard edge object stored as is) must not skip readVisibility.
  for (const k of ['never', 'private', 'pending'] as const) {
    const planted = rec('p', k, { peer_fingerprint: 'planted-peer-fp' } as Partial<ContactRecord>);
    assert.equal(contactRecordToEdge(planted).per_contact_private, true, k);
    assert.equal(inKnowRevealSet(contactRecordToEdge(planted)), false, k);
  }
  const hidden = rec('p', 'shown', { peer_fingerprint: 'planted-peer-fp', metadata: { visibility: 'hidden', share_settings: { open_visibility: true } } } as Partial<ContactRecord>);
  assert.equal(contactRecordToEdge(hidden).per_contact_private, true, 'metadata visibility hidden + planted peer_fingerprint');
  assert.equal(contactRecordToEdge(rec('p', 'shown', { peer_fingerprint: 'planted-peer-fp' } as Partial<ContactRecord>)).per_contact_private, false, 'control: shown stays in');
});

test('N3c: an edge-shaped object (peer_fingerprint, no fingerprint) is taken as it is, whatever its metadata says', () => {
  const edge = { id: 'e1', peer_fingerprint: 'edge-fp', open_visibility: true, per_contact_private: false, metadata: { share_settings: { open_visibility: true } } };
  assert.equal(contactRecordToEdge(edge).per_contact_private, false);
  assert.equal(contactRecordToEdge({ ...edge, per_contact_private: true }).per_contact_private, true);
});

// ── the peers a round may name ──────────────────────────────────────────────────────────────────

test('N4: getKnownPeers names the shown person only; never asked, private, pending and blocked are absent', async () => {
  const rows = [rec('f-shown', 'shown'), rec('f-never', 'never'), rec('f-private', 'private'), rec('f-pending', 'pending'), rec('f-blocked', 'shown', { blocked: true })];
  const peers = await buildKnowOverlayDeps(OWNER, fakeStore(rows).store).getKnownPeers!();
  assert.deepEqual(peers.map((p) => p.fingerprint), ['f-shown']);
});

// ── the pass over a session already in flight: each state ALONE, box ticked, a session in flight ─

for (const kind of ['never', 'private', 'pending'] as const) {
  test(`N5-${kind}: ${kind} + box ticked + session in flight -> session gone, disclosed_circle empty, completeFn never called`, async () => {
    const { store, writes } = fakeStore([rec('peer', kind, session)]);
    let called = 0;
    const completeFn = (async () => { called += 1; return { ok: true }; }) as unknown as CompleteTrustSyncFn;
    await runPsiCompletionPass(store, OWNER, DEPS, OPTIONS, completeFn);
    assert.equal(called, 0);
    assert.equal(writes.length, 1);
    assert.equal(writes[0].updates.psi_session_id, undefined);
    assert.deepEqual(writes[0].updates.disclosed_circle, []);
  });
}

test('N5-blocked: blocked + box ticked + session in flight -> session gone, disclosed_circle empty, completeFn never called', async () => {
  const { store, writes } = fakeStore([rec('peer', 'shown', { ...session, blocked: true })]);
  let called = 0;
  const completeFn = (async () => { called += 1; return { ok: true }; }) as unknown as CompleteTrustSyncFn;
  await runPsiCompletionPass(store, OWNER, DEPS, OPTIONS, completeFn);
  assert.equal(called, 0);
  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].updates.disclosed_circle, []);
});

test('N5-control: a shown person with a session in flight still completes', async () => {
  const { store } = fakeStore([rec('peer', 'shown', session)]);
  let called = 0;
  const completeFn = (async () => { called += 1; return { ok: true }; }) as unknown as CompleteTrustSyncFn;
  await runPsiCompletionPass(store, OWNER, DEPS, OPTIONS, completeFn);
  assert.equal(called, 1);
});

// ── the derived bit is never written back ───────────────────────────────────────────────────────

test('N6: projecting and running the pass never writes know_choice, metadata or per_contact_private', async () => {
  const row = rec('peer', 'never', session);
  const before = JSON.stringify(row);
  contactRecordToEdge(row);
  consentFromRecord(row);
  const { store, writes } = fakeStore([row]);
  await runPsiCompletionPass(store, OWNER, DEPS, OPTIONS);
  assert.equal(JSON.stringify(row), before, 'the record object is untouched');
  for (const w of writes) {
    for (const k of ['metadata', 'know_choice', 'per_contact_private', 'open_visibility']) assert.equal(k in w.updates, false, `write names ${k}`);
  }
});

// ── the relay drain reads the same bit ──────────────────────────────────────────────────────────

test('N7: never asked + box ticked -> the allowed row should NOT exist (the drain deletes it); shown -> it should', () => {
  assert.equal(allowedRowShouldExist(consentFromRecord(rec('p', 'never'))), false);
  assert.equal(allowedRowShouldExist(consentFromRecord(rec('p', 'private'))), false);
  assert.equal(allowedRowShouldExist(consentFromRecord(rec('p', 'shown'))), true);
});

test('N8: consentFromRecord and the edge agree for every state', () => {
  for (const k of ['shown', 'never', 'private', 'pending', 'flagged'] as const) {
    const r = rec('p', k);
    assert.equal(consentFromRecord(r).perContactPrivate, contactRecordToEdge(r).per_contact_private, k);
  }
});

// ── two rows for one person: measured, not changed (NOT COVERED in the post) ────────────────────

test('N9 (measured): two rows for one person, one shown and one never asked, today name the person once, by the shown row', async () => {
  const rows = [rec('same', 'shown', { id: 'row-a' }), rec('same', 'never', { id: 'row-b' })];
  const peers = await buildKnowOverlayDeps(OWNER, fakeStore(rows).store).getKnownPeers!();
  assert.deepEqual(peers.map((p) => p.fingerprint), ['same']);
});

// ── the headless report names the same people ───────────────────────────────────────────────────

test('N10: the headless report counts a shown person as consented and lists neither never asked nor private', async () => {
  const { HeadlessStore } = await import('@/lib/headless/headless-store');
  const { summarizeKnowState } = await import('@/lib/headless/know-psi');
  const store = new HeadlessStore();
  for (const k of ['shown', 'never', 'private'] as const) {
    const r = rec(`report-${k}-0000`, k);
    store.upsertContact({ id: r.id, fingerprint: r.fingerprint, name: 'x', public_key: 'PUB', trust_level: 'verified', open_visibility: true, metadata: r.metadata } as never);
  }
  const rows = summarizeKnowState(store);
  assert.deepEqual(rows.map((r) => [r.peer, r.consented]), [['report-s', true]]);
});
