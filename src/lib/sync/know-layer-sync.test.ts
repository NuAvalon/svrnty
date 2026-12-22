// src/lib/sync/know-layer-sync.test.ts
// The KNOW-layer PSI overlay deps-impl + trigger (#4). Proves the privacy contract with an injected
// store + an injected syncMutualTrust spy — IndexedDB-free, satellite-free.
//
// Run: PATH=/home/alpha/.nvm/versions/node/v22.22.1/bin:$PATH \
//        node --import tsx --test src/lib/sync/know-layer-sync.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { ContactRecord } from '@/lib/identity/client-store';
import type { OrchestratorDeps, PSISyncOptions } from '@/lib/trust/mutual-trust-sync';
import { getLayerFingerprints } from '@/lib/trust/mutual-trust-sync';
import { edgeTrusted } from '@/lib/trust/contact-edge';
import { newPsiSessionKey, sealPsiToSatellite, openPsiSessionResponse } from '@/lib/crypto/psi-wire-seal';
import { generateMailboxKeypair, toPublicKeys } from '@/lib/crypto/mailbox-keys';
import type { MailboxPublicKeys } from '@/lib/crypto/mailbox-envelope';
import {
  buildKnowOverlayDeps,
  runKnowLayerSyncTick,
  startKnowLayerSync,
  runPsiCompletionPass,
  savePsiInitiated,
  serializePsiSession,
  restorePsiSession,
  type KnowOverlayStore,
  type SyncMutualTrustFn,
  type CompleteTrustSyncFn,
} from './know-layer-sync';

const OWNER = 'owner-fp';

function shownIfOpen(partial: Partial<ContactRecord>): { metadata?: Record<string, unknown> } {
  const md = (partial.metadata ?? {}) as Record<string, unknown>;
  const ss = (md.share_settings ?? {}) as Record<string, unknown>;
  const open = partial.open_visibility === true || ss.open_visibility === true || (partial as { trust_visibility?: boolean }).trust_visibility === true;
  if (!open || ss.know_choice !== undefined) return {};
  return { metadata: { ...md, share_settings: { ...ss, know_choice: 'shown' } } };
}

// A minimal ContactRecord with sane defaults; override per test.
function rec(partial: Partial<ContactRecord>): ContactRecord {
  return {
    id: partial.id ?? `id-${partial.fingerprint ?? Math.random()}`,
    fingerprint: partial.fingerprint ?? 'fp',
    name: partial.name ?? 'Someone',
    email: partial.email ?? '',
    public_key: partial.public_key ?? 'pk',
    trust_level: partial.trust_level ?? 'known',
    added_at: partial.added_at ?? new Date().toISOString(),
    ...partial,
    // The box ticked is not an answer: a person the owner never answered for is held back. These fixtures are
    // people the owner HAS shown, so an open (or trust-visible) record that carries no answer of its own gets 'shown'.
    ...shownIfOpen(partial),
  } as ContactRecord;
}

// An in-memory store seam that records every updateContact write.
function fakeStore(contacts: ContactRecord[]): {
  store: KnowOverlayStore;
  writes: Array<{ id: string; updates: Partial<ContactRecord> }>;
} {
  const writes: Array<{ id: string; updates: Partial<ContactRecord> }> = [];
  return {
    writes,
    store: {
      getAllContacts: async () => contacts,
      updateContact: async (id, updates) => {
        writes.push({ id, updates });
      },
    },
  };
}

const DUMMY_OPTIONS: PSISyncOptions = {
  satelliteUrl: 'https://satellite.test',
  myFingerprint: OWNER,
  signFn: () => new Uint8Array(64),
};

// A syncMutualTrust spy that records the layer arg and returns an empty result.
function spySync(): { fn: SyncMutualTrustFn; calls: Array<'know' | 'trust' | undefined> } {
  const calls: Array<'know' | 'trust' | undefined> = [];
  const fn = (async (_deps: OrchestratorDeps, _opts: PSISyncOptions, layer?: 'know' | 'trust') => {
    calls.push(layer);
    return { responded: [], initiated: [], errors: [] };
  }) as unknown as SyncMutualTrustFn;
  return { fn, calls };
}

// ── C1 — the trigger MUST pass layer === 'know' explicitly (do NOT rely on the 'trust' default) ────

test('C1: runKnowLayerSyncTick calls syncMutualTrust with layer "know" explicitly', async () => {
  const { fn, calls } = spySync();
  const deps = buildKnowOverlayDeps(OWNER, fakeStore([]).store);
  await runKnowLayerSyncTick(deps, DUMMY_OPTIONS, fn);
  assert.deepEqual(calls, ['know']); // literal 'know' — not undefined, not 'trust'
});

test('C1: startKnowLayerSync immediate tick passes layer "know" explicitly', async () => {
  const { fn, calls } = spySync();
  const { store } = fakeStore([]);
  const handle = startKnowLayerSync(
    { identity: { fingerprint: OWNER } },
    DUMMY_OPTIONS,
    { store, syncFn: fn, intervalMs: 10_000 }, // long interval → only the immediate tick fires
  );
  await new Promise((r) => setTimeout(r, 20));
  handle.stop();
  assert.equal(calls.length >= 1, true, 'immediate tick fired');
  assert.equal(calls[0], 'know');
  assert.equal(calls.includes('trust'), false);
  assert.equal(calls.includes(undefined), false);
});

// The tick's own persistence steps, through the REAL loop. psi-resync-fairness.test.ts replays the steps in the order the loop runs them;
// this one proves the loop itself records who it attempted (a call removed from the tick leaves every replayed test green).
test('the real loop records the peers it attempted, in attempt order, as psi_try_seq', async () => {
  const contacts = [
    rec({ id: 'p1', fingerprint: 'peer-1' }),
    rec({ id: 'p2', fingerprint: 'peer-2' }),
    rec({ id: 'p3', fingerprint: 'peer-3' }),
  ];
  const { store, writes } = fakeStore(contacts);
  const fn = (async () => ({ responded: [], initiated: [], errors: [], attempted: ['peer-3', 'peer-1'] })) as unknown as SyncMutualTrustFn;
  const handle = startKnowLayerSync({ identity: { fingerprint: OWNER } }, DUMMY_OPTIONS, { store, syncFn: fn, intervalMs: 10_000 });
  await new Promise((r) => setTimeout(r, 20));
  handle.stop();
  const seq = writes.filter((w) => 'psi_try_seq' in w.updates).map((w) => [w.id, w.updates.psi_try_seq]);
  assert.deepEqual(seq, [['p3', 1], ['p1', 2]]);
  assert.equal(writes.some((w) => 'mutual' in w.updates), false, 'an attempt alone never writes mutual (no last_sync)');
});

test('trigger is inert (no sync) when the identity is locked / absent — fail-soft', async () => {
  const { fn, calls } = spySync();
  const { store } = fakeStore([]);
  const handle = startKnowLayerSync(null, DUMMY_OPTIONS, { store, syncFn: fn, intervalMs: 10_000 });
  await new Promise((r) => setTimeout(r, 20));
  handle.stop();
  assert.deepEqual(calls, []); // no owner fingerprint ⇒ no sync
});

// ── applyMutualResult — write disclosed ∩ book, never more ─────────────────────────────────────────

test('applyMutualResult writes disclosed_circle = disclosed ∩ book (drops non-book, dedups, never more)', async () => {
  const contacts = [
    rec({ id: 'p1', fingerprint: 'peer-1' }),
    rec({ id: 'a', fingerprint: 'contact-a' }),
    rec({ id: 'b', fingerprint: 'contact-b' }),
    rec({ id: 'c', fingerprint: 'contact-c' }),
  ];
  const { store, writes } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  // Apollo's result includes an in-book pair, a duplicate, and a fp NOT in the book.
  await deps.applyMutualResult('peer-1', 'know', [
    'contact-a',
    'contact-b',
    'contact-a', // dup
    'contact-ZZZ', // not in book — MUST be dropped
  ]);

  assert.equal(writes.length, 1);
  assert.equal(writes[0].id, 'p1'); // written onto the peer contact
  const dc = writes[0].updates.disclosed_circle as string[];
  assert.deepEqual([...dc].sort(), ['contact-a', 'contact-b']); // ∩ book, de-duplicated, nothing extra
  // Only disclosed_circle was written — no they_trust, no wider field set.
  assert.deepEqual(Object.keys(writes[0].updates), ['disclosed_circle']);
});

test('applyMutualResult writes they_trust (∩ book) for the trust layer', async () => {
  const contacts = [rec({ id: 'p1', fingerprint: 'peer-1' }), rec({ id: 'a', fingerprint: 'contact-a' })];
  const { store, writes } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  await deps.applyMutualResult('peer-1', 'trust', ['contact-a', 'nope']);

  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].updates.they_trust, ['contact-a']);
  assert.deepEqual(Object.keys(writes[0].updates), ['they_trust']);
});

test('applyMutualResult with an empty result clears to [] (hard-revoke shrink)', async () => {
  const contacts = [rec({ id: 'p1', fingerprint: 'peer-1' })];
  const { store, writes } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  await deps.applyMutualResult('peer-1', 'know', []);

  assert.equal(writes.length, 1);
  assert.deepEqual(writes[0].updates.disclosed_circle, []);
});

test('applyMutualResult fail-closes (no write) on malformed input / unknown peer / bad layer', async () => {
  const contacts = [rec({ id: 'p1', fingerprint: 'peer-1' }), rec({ id: 'a', fingerprint: 'contact-a' })];
  const { store, writes } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  // non-array disclosed
  await assert.rejects(() =>
    deps.applyMutualResult('peer-1', 'know', 'contact-a' as unknown as string[]),
  );
  // unknown peer (not in the book)
  await assert.rejects(() => deps.applyMutualResult('ghost', 'know', ['contact-a']));
  // bad layer
  await assert.rejects(() =>
    deps.applyMutualResult('peer-1', 'gossip' as unknown as 'know', ['contact-a']),
  );
  // empty / missing peer fingerprint
  await assert.rejects(() => deps.applyMutualResult('', 'know', ['contact-a']));

  assert.deepEqual(writes, []); // nothing persisted on any fail-closed path
});

// ── getKnownPeers — the open_visibility SUBSET; empty ⇒ fail-closed ─────────────────────────────────

test('getKnownPeers returns only the trusted ∩ open_visibility subset (with real fingerprints)', async () => {
  const contacts = [
    rec({ id: 'p1', fingerprint: 'peer-open-1', trusted: true, open_visibility: true }),
    rec({ id: 'p2', fingerprint: 'peer-open-2', trusted: true, metadata: { share_settings: { open_visibility: true } } }),
    rec({ id: 'p3', fingerprint: 'peer-closed', trusted: true, open_visibility: false }), // trusted but NOT open-vis ⇒ out
    rec({ id: 'p4', fingerprint: 'peer-default' }), // no consent field ⇒ closed
    // keyless / gray contact that somehow carries a consent flag — must NOT leak (no real fingerprint)
    rec({ id: 'p5', fingerprint: '', trusted: true, open_visibility: true }),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  const known = await deps.getKnownPeers();
  const fps = known.map((p) => p.fingerprint).sort();
  assert.deepEqual(fps, ['peer-open-1', 'peer-open-2']); // both consent shapes; trusted-but-closed, default, keyless all out
});

test('getKnownPeers excludes grow_gate rows even if open_visibility leaked on', async () => {
  const contacts = [
    rec({ id: 'p1', fingerprint: 'peer-open', trusted: true, open_visibility: true }),
    rec({
      id: 'g1',
      fingerprint: 'peer-gate',
      trusted: true,
      open_visibility: true,
      metadata: { grow_gate: true },
    }),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);
  const fps = (await deps.getKnownPeers()).map((p) => p.fingerprint);
  assert.deepEqual(fps, ['peer-open']);
});

test('getKnownPeers is empty when no contact is open-visible (fail-closed)', async () => {
  const contacts = [
    rec({ id: 'p1', fingerprint: 'peer-1' }),
    rec({ id: 'p2', fingerprint: 'peer-2', open_visibility: false }),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  assert.deepEqual(await deps.getKnownPeers(), []); // no consent ⇒ no participation
});

// ── getTrustedPeers — trusted, non-decayed (the required TRUST-layer / staleness-scheduler source) ──

test('getTrustedPeers returns the trusted, non-decayed subset', async () => {
  const now = new Date().toISOString();
  const old = new Date(Date.now() - 1000 * 24 * 60 * 60 * 1000).toISOString(); // 1000 days ago
  const contacts = [
    rec({ id: 't1', fingerprint: 'trusted-fresh', trust_level: 'trusted', last_interaction: now }),
    rec({ id: 'k1', fingerprint: 'known-only', trust_level: 'known' }),
    // trusted but past its 730-day decay window ⇒ excluded
    rec({
      id: 'd1',
      fingerprint: 'trusted-decayed',
      trusted: true,
      trusted_since: old,
      last_interaction: old,
      decay_days: 730,
    } as Partial<ContactRecord>),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  const trusted = (await deps.getTrustedPeers()).map((p) => p.fingerprint);
  assert.deepEqual(trusted, ['trusted-fresh']);
});

test('NEGATIVE: PSI peer list is fingerprint+lastSync only — no tags/group labels', async () => {
  const contacts = [
    rec({
      id: 'p1',
      fingerprint: 'peer-open-1',
      trusted: true,
      open_visibility: true,
      tags: ['family', 'secret-group'],
      metadata: { tags: ['family'], notes: 'stay off the wire' },
    } as Partial<ContactRecord>),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);
  const known = await deps.getKnownPeers();
  assert.equal(known.length, 1);
  assert.deepEqual(Object.keys(known[0]).sort(), ['fingerprint', 'lastSync']);
  assert.equal('tags' in known[0], false);
  assert.equal(JSON.stringify(known).includes('family'), false);
  assert.equal(JSON.stringify(known).includes('secret-group'), false);
});

// ── Chaos #111 (Flint survivor-safety ruling): a BLOCKED peer must NEVER enter the PSI reveal set ────
// Regression lock on the exact survivor-catastrophe: a survivor blocks an adversary who had
// open_visibility=true; the adversary must drop OUT of getKnownPeers immediately, by construction —
// NOT linger until some handler happens to clear open_visibility. Covers both blocked shapes
// (top-level `blocked` and `metadata.blocked`) since isContactBlocked() honors both.
// piece-1 (Flint seal #158892): the trusted term DROPPED from the reveal (→ trust layer, piece-2), so an
// untrusted-open edge NOW reveals in the known layer. The Chaos #111 survivor-guard is UNCHANGED and
// PRESERVED: a BLOCKED peer (either shape) still NEVER reveals (dropped at ownerEdges). In live data the
// SET-path clamp (H1) + legacy sweep (G) prevent an untrusted-open RECORD from existing; this fixture
// exercises the reveal LOGIC directly.
test('getKnownPeers reveal set: blocked (both shapes) NEVER reveals (Chaos #111 guard preserved); untrusted-open NOW reveals (trusted dropped — piece-1)', async () => {
  const contacts = [
    // the honest path — trusted + open-visible + not blocked ⇒ revealed (Flint co-verify case 4)
    rec({ id: 'ok', fingerprint: 'peer-open', trusted: true, open_visibility: true }),
    // blocked via top-level, else fully revealable (trusted + open_vis) ⇒ blocked is the SOLE reason it drops (case 2)
    rec({ id: 'b1', fingerprint: 'peer-blocked-top', trusted: true, open_visibility: true, blocked: true } as Partial<ContactRecord>),
    // blocked via metadata.blocked — the other shape isContactBlocked() honors (|| not ??)
    rec({ id: 'b2', fingerprint: 'peer-blocked-meta', trusted: true, open_visibility: true, metadata: { blocked: true } }),
    // untrusted but open-visible ⇒ NOW REVEALED (two-layer: trusted moved to the trust layer, piece-1 §B1)
    rec({ id: 'u1', fingerprint: 'peer-untrusted-open', trusted: false, open_visibility: true }),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);

  const fps = (await deps.getKnownPeers()).map((p) => p.fingerprint).sort();
  // ★ blocked (both shapes) STILL excluded = Chaos #111 survivor-guard PRESERVED; untrusted-open NOW revealed (trusted dropped)
  assert.deepEqual(fps, ['peer-open', 'peer-untrusted-open']);
  // Belt-and-suspenders: a blocked peer must not reach the TRUST reveal path either (ownerEdges single point).
  const trustedFps = (await deps.getTrustedPeers()).map((p) => p.fingerprint);
  assert.equal(trustedFps.includes('peer-blocked-top'), false);
  assert.equal(trustedFps.includes('peer-blocked-meta'), false);
});

// ── piece-1: KNOWN reveal = open_visibility ∩ !blocked ∩ !per_contact_private (the &&trusted term DROPPED
// to the TRUSTED layer, piece-2). §F case 1 — an open-visible UNtrusted edge is now REVEALED;
// per_contact_private is the new fail-closed AND-term; blocked + go-private still drop as before. ──────
test('piece-1 getKnownPeers: open-visible UNtrusted REVEALS; pcp / blocked / go-private all drop', async () => {
  const contacts = [
    // open-visible but UNTRUSTED → now REVEALED (was dropped by the old &&trusted term)
    rec({ id: 'u', fingerprint: 'peer-untrusted-open', trusted: false, open_visibility: true }),
    // open-visible + trusted, but per_contact_private → EXCLUDED (new AND-term, truthy-exclusion)
    rec({ id: 'pcp', fingerprint: 'peer-pcp', trusted: true, open_visibility: true, per_contact_private: true }),
    // open-visible + trusted, but blocked → EXCLUDED (ownerEdges !blocked, unchanged by piece-1)
    rec({ id: 'b', fingerprint: 'peer-blocked', trusted: true, open_visibility: true, blocked: true }),
    // go-private: open_visibility=false → EXCLUDED (unchanged)
    rec({ id: 'gp', fingerprint: 'peer-goprivate', trusted: true, open_visibility: false }),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);
  const fps = (await deps.getKnownPeers()).map((p) => p.fingerprint).sort();
  // ONLY the open-visible untrusted edge reveals; pcp + blocked + go-private all excluded
  assert.deepEqual(fps, ['peer-untrusted-open']);
});

test('piece-1 getKnownPeers: per_contact_private is the SOLE reason an open-visible edge drops (fail-closed)', async () => {
  // Same edge, pcp the only differentiator: set → excluded (truthy-exclusion, fail-closed); clear → revealed.
  const withPcp = fakeStore([
    rec({ id: 'x', fingerprint: 'peer-x', trusted: true, open_visibility: true, per_contact_private: true }),
  ]);
  const withoutPcp = fakeStore([
    rec({ id: 'x', fingerprint: 'peer-x', trusted: true, open_visibility: true, per_contact_private: false }),
  ]);
  const depsWith = buildKnowOverlayDeps(OWNER, withPcp.store);
  const depsWithout = buildKnowOverlayDeps(OWNER, withoutPcp.store);
  assert.deepEqual((await depsWith.getKnownPeers()).map((p) => p.fingerprint), []); // pcp EXCLUDES
  assert.deepEqual((await depsWithout.getKnownPeers()).map((p) => p.fingerprint), ['peer-x']); // not-private reveals
});

// ── piece-2 getTrustVisiblePeers: the trust-PSI reveal source — BLIND-UNTIL-MUTUAL ─────────────────────
// Peter #172746 / Archie confirmed-model-delta #172822. The reveal gates on the MUTUAL bond (reciprocal),
// NEVER one-way `trusted` — a one-way/PENDING trust is invisible to everyone (anti-coercion). A peer enters
// the trust-visible set ONLY when: the bond is MUTUAL (reciprocal) ∧ non-decayed ∧ owner opted trust_visibility
// ∧ the peer's own peer_discoverable_as_trusted ∧ !per_contact_private. Truthy-exclusion = fail-closed.
const MUTUAL = { reciprocal: true, they_trust_me: true, last_sync: null };
const ONE_WAY = { reciprocal: false, they_trust_me: false, last_sync: null };

test('piece-2 getTrustVisiblePeers: reveals ONLY a MUTUAL bond with both viz-opt-ins; one-way/pending or any missing consent ⇒ fail-closed drop', async () => {
  const contacts = [
    // honest path — MUTUAL + my trust_visibility + peer's own discoverable + not private ⇒ REVEALED
    rec({ id: 'ok', fingerprint: 'carol-allyes', trusted: true, mutual: MUTUAL, trust_visibility: true, peer_discoverable_as_trusted: true } as Partial<ContactRecord>),
    // ★ ONE-WAY / PENDING trust (I trust them, NOT reciprocated) + all opt-ins ⇒ EXCLUDED — the blind-until-mutual floor (anti-coercion, Peter #172746)
    rec({ id: 'ow', fingerprint: 'one-way', trusted: true, mutual: ONE_WAY, trust_visibility: true, peer_discoverable_as_trusted: true } as Partial<ContactRecord>),
    // my viz off: mutual + peer-discoverable but I did NOT opt in ⇒ excluded
    rec({ id: 'c1', fingerprint: 'no-my-optin', trusted: true, mutual: MUTUAL, trust_visibility: false, peer_discoverable_as_trusted: true } as Partial<ContactRecord>),
    // peer viz off: mutual + I opted in but the PEER did not ⇒ excluded
    rec({ id: 'c3', fingerprint: 'no-peer-consent', trusted: true, mutual: MUTUAL, trust_visibility: true, peer_discoverable_as_trusted: false } as Partial<ContactRecord>),
    // go-private overrides all: mutual + both opt-ins but per_contact_private ⇒ excluded
    rec({ id: 'pp', fingerprint: 'private', trusted: true, mutual: MUTUAL, trust_visibility: true, peer_discoverable_as_trusted: true, per_contact_private: true } as Partial<ContactRecord>),
  ];
  const { store } = fakeStore(contacts);
  const deps = buildKnowOverlayDeps(OWNER, store);
  const fps = (await deps.getTrustVisiblePeers()).map((p) => p.fingerprint).sort();
  assert.deepEqual(fps, ['carol-allyes']); // ONLY the mutual, both-opted, not-private bond reveals
});

test('piece-2 getTrustVisiblePeers: a ONE-WAY trusted contact is NOT trust-visible (blind-until-mutual) but IS in the whole-trusted scheduler source', async () => {
  // Trusting someone (one-way) ≠ a visible bond. getTrustVisiblePeers gates on MUTUAL (reciprocal) + opt-ins;
  // getTrustedPeers (scheduler) stays the whole one-way-trusted set. Proves the floor + the subset separation.
  const { store } = fakeStore([rec({ id: 't', fingerprint: 'just-trusted', trusted: true })]); // one-way, no mutual, no opt-ins
  const deps = buildKnowOverlayDeps(OWNER, store);
  assert.deepEqual((await deps.getTrustVisiblePeers()).map((p) => p.fingerprint), []); // blind-until-mutual + fail-closed
  assert.deepEqual((await deps.getTrustedPeers()).map((p) => p.fingerprint), ['just-trusted']); // scheduler whole-set
});

test('piece-2 getTrustVisiblePeers: reversible — breaking mutuality OR flipping OFF any viz drops the peer next tick', async () => {
  const allYes = { id: 'r', fingerprint: 'rev', trusted: true, mutual: MUTUAL, trust_visibility: true, peer_discoverable_as_trusted: true };
  const reveals = async (patch: Partial<ContactRecord>) => {
    const { store } = fakeStore([rec({ ...allYes, ...patch } as Partial<ContactRecord>)]);
    return (await buildKnowOverlayDeps(OWNER, store).getTrustVisiblePeers()).map((p) => p.fingerprint);
  };
  assert.deepEqual(await reveals({}), ['rev']);                                                        // mutual + all-yes reveals
  assert.deepEqual(await reveals({ mutual: ONE_WAY } as Partial<ContactRecord>), []);                  // ★ mutuality broken (un-reciprocated) → blind
  assert.deepEqual(await reveals({ trust_visibility: false } as Partial<ContactRecord>), []);          // I revoke my viz
  assert.deepEqual(await reveals({ peer_discoverable_as_trusted: false } as Partial<ContactRecord>), []); // peer revokes theirs
  assert.deepEqual(await reveals({ per_contact_private: true } as Partial<ContactRecord>), []);         // go-private
});

// ── piece-2 fail-closed-by-DEFAULT: an unknown/future layer reveals NOTHING (Flint regression-lock #172551) ──
// The whole point of the gate inversion: a layer wired without its reveal-source CANNOT silently skip the
// gate. getLayerFingerprints returns ∅ for any layer that isn't know/trust → empty blinded set → nothing is
// ever synced/revealed for it. Regression-proofs the "a future layer can't skip consent" property.
test('piece-2 getLayerFingerprints: known layers resolve to their opt-in subsets; an unknown/future layer fails CLOSED (∅)', async () => {
  const { store } = fakeStore([
    rec({ id: 'a', fingerprint: 'all-yes', trusted: true, mutual: MUTUAL, open_visibility: true, trust_visibility: true, peer_discoverable_as_trusted: true } as Partial<ContactRecord>),
  ]);
  const deps = buildKnowOverlayDeps(OWNER, store);
  assert.deepEqual(await getLayerFingerprints(deps, 'know'), ['all-yes']);   // know → open_visibility subset
  assert.deepEqual(await getLayerFingerprints(deps, 'trust'), ['all-yes']);  // trust → trust_visibility opt-in subset
  // ANY other layer string ⇒ ∅ (no reveal-source) — fail-closed, never a default/whole-set fallthrough.
  assert.deepEqual(await getLayerFingerprints(deps, 'future-layer' as unknown as 'know' | 'trust'), []);
  assert.deepEqual(await getLayerFingerprints(deps, '' as unknown as 'know' | 'trust'), []);
});

// ── piece-1 §G: #111-LEGACY SWEEP (migratePerContactPrivacyOnUnlock, client-store.ts) ─────────────────
// The sweep fn itself is IndexedDB + session-key gated (txGetAll / updateContact / decryptContactIfNeeded,
// not exported) → not directly runnable under node:test. We test (a) its exact per-record decision
// predicate — the ★★ shared edgeTrusted derivation (explicit c.trusted===false WINS over trust_level) + the
// open_visibility clear, and (b) the integration: a swept (cleared) record drops OUT of getKnownPeers, a
// trusted-open record is UNTOUCHED, and a 2nd pass writes nothing (idempotent). NOTE: the predicate is the
// SHARED edgeTrusted (imported from contact-edge.ts — pure, not browser-coupled, so no drift vs the source);
// only the sweep FN itself is browser-coupled (IndexedDB/session-key), so sweepClear mirrors just its
// open_visibility-clear logic around that shared predicate.

// Mirror of migratePerContactPrivacyOnUnlock's per-record core (clear logic only; the trusted predicate is
// the shared edgeTrusted). Returns the clearing patch when a NON-trusted edge carries open_visibility=true,
// else null (no write).
function sweepClear(c: { trust_level?: string; trusted?: boolean; metadata?: any }): { metadata: any } | null {
  const trusted = edgeTrusted(c);
  const md = (c.metadata as Record<string, unknown>) ?? {};
  const ss = (md.share_settings as { open_visibility?: boolean }) ?? {};
  if (!trusted && ss.open_visibility === true) {
    return { metadata: { ...md, share_settings: { ...ss, open_visibility: false } } };
  }
  return null;
}

// Run the sweep loop over an in-memory book; returns the post-sweep book + the write count.
function runSweep(book: ContactRecord[]): { book: ContactRecord[]; writes: number } {
  let writes = 0;
  const out = book.map((c) => {
    const patch = sweepClear(c);
    if (patch) { writes++; return { ...c, ...patch } as ContactRecord; }
    return c;
  });
  return { book: out, writes };
}

test('piece-1 §G sweep: untrusted-open → open_visibility cleared + dropped from getKnownPeers; verified-open UNTOUCHED; idempotent', async () => {
  const seed = [
    rec({ id: 'u', fingerprint: 'peer-untrusted-open', trust_level: 'unverified', metadata: { share_settings: { open_visibility: true } } }),
    rec({ id: 'v', fingerprint: 'peer-verified-open', trust_level: 'verified', metadata: { share_settings: { open_visibility: true } } }),
  ];

  // first pass clears exactly the one untrusted-open record
  const pass1 = runSweep(seed);
  assert.equal(pass1.writes, 1);

  const swept = pass1.book;
  const u = swept.find((c) => c.id === 'u')!;
  const v = swept.find((c) => c.id === 'v')!;
  assert.equal((u.metadata as any).share_settings.open_visibility, false); // untrusted-open → cleared
  assert.equal((v.metadata as any).share_settings.open_visibility, true);  // verified-open → UNTOUCHED

  // integration: the swept book's known set no longer contains the untrusted edge; verified-open still reveals
  const { store } = fakeStore(swept);
  const deps = buildKnowOverlayDeps(OWNER, store);
  const fps = (await deps.getKnownPeers()).map((p) => p.fingerprint).sort();
  assert.deepEqual(fps, ['peer-verified-open']);

  // idempotent: a 2nd pass over the already-swept book writes nothing
  const pass2 = runSweep(swept);
  assert.equal(pass2.writes, 0);
});

test('piece-1 §G sweep predicate: explicit c.trusted===false WINS over trust_level (★★ reveal derivation)', () => {
  // {trusted:false, trust_level:'trusted'} is NON-trusted per the reveal (?? short-circuits on the explicit
  // false) → its open_visibility IS swept. A trust_level-only test (isTrusted@112) would WRONGLY skip it.
  assert.notEqual(
    sweepClear({ trusted: false, trust_level: 'trusted', metadata: { share_settings: { open_visibility: true } } }),
    null,
  );
  // trusted (explicit true, or trust_level verified/trusted) → NOT swept
  assert.equal(sweepClear({ trusted: true, trust_level: 'unverified', metadata: { share_settings: { open_visibility: true } } }), null);
  assert.equal(sweepClear({ trust_level: 'verified', metadata: { share_settings: { open_visibility: true } } }), null);
});

// §F case 4 (block≡offline integration: a pcp'd peer's /initiate → sinkhole ≡ offline) is SATELLITE-side
// (satellite.py allowed_senders gate) — OUT OF SCOPE for these TS client unit tests; not faked here.

// ── PSI initiator completion (Option A wire-in): the initiator half that was never wired ──────────
// (syncMutualTrust returned `initiated` but the tick discarded it → completeTrustSync had zero callers
//  → no intersection → no trust map). These lock the persist/complete/expire/retract state machine.

const STUB_DEPS: OrchestratorDeps = {
  getTrustedPeers: async () => [],
  getKnownPeers: async () => [],
  getTrustVisiblePeers: async () => [],
  applyMutualResult: async () => {},
};
const readyFn: CompleteTrustSyncFn = async () => ({ mutualFingerprints: [], totalChecked: 0, sessionId: 's', role: 'initiator' });
const notReadyFn: CompleteTrustSyncFn = async () => ({ error: 'Session not ready or not found' });

test('savePsiInitiated persists the blinder onto the peer contact record', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true })]);
  await savePsiInitiated(store, OWNER, [
    { peerFingerprint: 'peer-fp', sessionId: 'sess-1', keypair: { privateKey: 'sk', publicKey: 'pub' }, fpOrder: ['a', 'b'] },
  ]);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].id, 'c1');
  assert.equal(writes[0].updates.psi_session_id, 'sess-1');
  assert.equal(writes[0].updates.psi_sk_A, 'sk');
  assert.deepEqual(writes[0].updates.psi_fp_order, ['a', 'b']);
  assert.equal(writes[0].updates.psi_attempts, 0);
});

test('savePsiInitiated never stores a session against a non-book fingerprint', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'other', open_visibility: true })]);
  await savePsiInitiated(store, OWNER, [
    { peerFingerprint: 'ghost-fp', sessionId: 's', keypair: { privateKey: 'sk', publicKey: 'pub' }, fpOrder: [] },
  ]);
  assert.equal(writes.length, 0);
});

test('completion READY: completeFn returns a result → session cleared (ephemeral delete)', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 0 })]);
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, readyFn);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_session_id, undefined); // cleared after apply
});

test('completion NOT-READY: bumps the attempt counter (logical clock, no wall-clock)', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 2 })]);
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, notReadyFn);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_attempts, 3);
  assert.equal('psi_session_id' in writes[0].updates, false); // NOT cleared — only the counter bumped
});

test('completion EXPIRE: attempts past MAX → cleared (logical-clock expiry, no wall-clock)', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 12 })]);
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, notReadyFn);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_session_id, undefined); // cleared — responder never answered within TTL
});

// What a user sees of a contact's circle is `disclosed_circle`. A session that is never answered (the peer is offline, or has gone silent
// on purpose) must run out its attempts and clear the SESSION fields, and must leave the stored result exactly as the last good run left it.
// This store APPLIES updates (the recording fakeStore above does not), so the assertions are about the record, not just the writes.
function applyingStore(contacts: ContactRecord[]): { store: KnowOverlayStore; writes: Array<Partial<ContactRecord>> } {
  const writes: Array<Partial<ContactRecord>> = [];
  return {
    writes,
    store: {
      getAllContacts: async () => contacts,
      updateContact: async (id, updates) => {
        writes.push(updates);
        const i = contacts.findIndex((c) => c.id === id);
        contacts[i] = { ...contacts[i], ...updates } as ContactRecord;
      },
    } as KnowOverlayStore,
  };
}

test('completion EXPIRE keeps the stored result: 14 unanswered passes clear the session and never touch disclosed_circle', async () => {
  const circle = ['fp-x', 'fp-y'];
  const contacts = [rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, disclosed_circle: [...circle], psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 0 })];
  const { store, writes } = applyingStore(contacts);
  for (let i = 0; i < 14; i++) {
    await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, notReadyFn);
    assert.deepEqual(contacts[0].disclosed_circle, circle, `pass ${i}: the shown result is unchanged`);
  }
  assert.equal(contacts[0].psi_session_id, undefined, 'the session did expire (so this test reaches the expiry branch)');
  assert.ok(writes.length >= 13, 'every pass up to and including the expiry wrote');
  assert.ok(writes.every((u) => !('disclosed_circle' in u)), 'no write on the unanswered path mentions disclosed_circle');
});

test('completion EXPIRE by THROWN completions keeps the stored result too (the catch path has its own clear)', async () => {
  const circle = ['fp-x', 'fp-y'];
  const thrower: CompleteTrustSyncFn = async () => { throw new TypeError('boom'); };
  const contacts = [rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, disclosed_circle: [...circle], psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 0 })];
  const { store, writes } = applyingStore(contacts);
  for (let i = 0; i < 14; i++) await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, thrower);
  assert.equal(contacts[0].psi_session_id, undefined, 'the session did expire');
  assert.deepEqual(contacts[0].disclosed_circle, circle, 'the shown result is unchanged');
  assert.ok(writes.every((u) => !('disclosed_circle' in u)), 'no write on the thrown path mentions disclosed_circle');
});

test('completion FORWARD-RETRACT: de-consented peer → session + disclosed_circle cleared, never completed', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: false, psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_fp_order: ['a'], disclosed_circle: ['x', 'y'] })]);
  let completeCalled = false;
  const spyComplete: CompleteTrustSyncFn = async () => { completeCalled = true; return { error: 'x' }; };
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, spyComplete);
  assert.equal(completeCalled, false); // a de-consented peer is never completed
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_session_id, undefined); // session dropped (forward-revocation)
  assert.deepEqual(writes[0].updates.disclosed_circle, []); // disclosure retracted
});

test('completion FAIL-CLOSED: session missing its scalar → dropped, never completed with a guessed key', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true, psi_session_id: 'sess-1', psi_fp_order: ['a'] })]); // no psi_sk_A
  let completeCalled = false;
  const spyComplete: CompleteTrustSyncFn = async () => { completeCalled = true; return { error: 'x' }; };
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, spyComplete);
  assert.equal(completeCalled, false); // never proceeds without the persisted scalar
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_session_id, undefined); // dropped
});

// ── Chaos #183: the initiator's PQ response key must survive between ticks ──────────────────────────
// Under pqWrap the satellite seals the result to the response key minted at initiate and delivers it ONCE. Before this fix
// savePsiInitiated dropped that key and the completion pass never passed one, so the result could never be opened.

const PQ_OPTIONS = (): PSISyncOptions => ({ ...DUMMY_OPTIONS, pqWrap: { satelliteKeys: toPublicKeys(generateMailboxKeypair()) as MailboxPublicKeys } });
const SESSION_FIELDS = { psi_session_id: 'sess-1', psi_sk_A: 'sk', psi_pub: 'pub', psi_fp_order: ['a'], psi_layer: 'know', psi_attempts: 0, open_visibility: true, fingerprint: 'peer-fp', id: 'c1' } as const;

test('#183 savePsiInitiated persists the PQ response key, and the restored key can OPEN what is sealed to the original responsePub', async () => {
  const pq = newPsiSessionKey();
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true })]);
  await savePsiInitiated(store, OWNER, [{ peerFingerprint: 'peer-fp', sessionId: 'sess-1', keypair: { privateKey: 'sk', publicKey: 'pub' }, fpOrder: ['a'], pqSession: pq }]);
  const stored = writes[0].updates.psi_pq_session;
  assert.equal(typeof stored, 'string', 'the response key is persisted next to psi_sk_A');
  const restored = restorePsiSession(stored);
  assert.ok(restored, 'and restores');
  assert.equal(restored!.responsePub.mailbox_fp, pq.responsePub.mailbox_fp, 'same mailbox fp');
  // the decisive property: something the satellite sealed to the ORIGINAL responsePub opens with the RESTORED key
  const sealed = await sealPsiToSatellite({ hello: 'result' }, { x25519Pub: pq.keypair.x25519Pub, mlkem1024Pub: pq.keypair.mlkem1024Pub });
  assert.deepEqual(await openPsiSessionResponse(sealed, restored!), { hello: 'result' });
});

test('#183 a classical session (no pqSession) persists NO response key', async () => {
  const { store, writes } = fakeStore([rec({ id: 'c1', fingerprint: 'peer-fp', open_visibility: true })]);
  await savePsiInitiated(store, OWNER, [{ peerFingerprint: 'peer-fp', sessionId: 's', keypair: { privateKey: 'sk', publicKey: 'pub' }, fpOrder: [] }]);
  assert.equal(writes[0].updates.psi_pq_session, undefined);
});

test('#183 restorePsiSession fails CLOSED on every malformation', () => {
  const good = JSON.parse(serializePsiSession(newPsiSessionKey()));
  const bad: unknown[] = [undefined, null, '', 'not json', JSON.stringify({ ...good, v: 2 }), JSON.stringify({ ...good, x25519_sec: 'AAAA' }),
    JSON.stringify({ ...good, mlkem1024_sec: good.mlkem1024_pub }), JSON.stringify({ ...good, x25519_pub: 5 }), JSON.stringify({ v: 1 }), 42, {}];
  for (const b of bad) assert.equal(restorePsiSession(b), null, `must reject ${String(b).slice(0, 30)}`);
  assert.ok(restorePsiSession(JSON.stringify(good)), 'control: the well-formed one restores');
});

test('#183 completion PASSES the restored pqSession to completeTrustSync (it used to pass none)', async () => {
  const pq = newPsiSessionKey();
  const { store } = fakeStore([rec({ ...SESSION_FIELDS, psi_pq_session: serializePsiSession(pq) })]);
  let seen: unknown = 'unset';
  const spy: CompleteTrustSyncFn = async (...args) => { seen = args[7]; return { mutualFingerprints: [], totalChecked: 0, sessionId: 's', role: 'initiator' }; };
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, PQ_OPTIONS(), spy);
  assert.equal((seen as { responsePub: { mailbox_fp: string } }).responsePub.mailbox_fp, pq.responsePub.mailbox_fp);
});

test('#183 pqWrap on + NO stored response key => do NOT read (the one-shot result would be destroyed); drop the session', async () => {
  const { store, writes } = fakeStore([rec({ ...SESSION_FIELDS })]); // a session saved before the fix
  let called = false;
  const spy: CompleteTrustSyncFn = async () => { called = true; return { error: 'x' }; };
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, PQ_OPTIONS(), spy);
  assert.equal(called, false, 'never reads the sealed result without the key');
  assert.equal(writes.length, 1);
  assert.equal(writes[0].updates.psi_session_id, undefined);
  assert.equal(writes[0].updates.psi_pq_session, undefined);
});

test('#183 CONTROL: no pqWrap + no stored key still completes (classical sessions unchanged)', async () => {
  const { store, writes } = fakeStore([rec({ ...SESSION_FIELDS })]);
  let seen: unknown = 'unset';
  const spy: CompleteTrustSyncFn = async (...args) => { seen = args[7]; return { mutualFingerprints: [], totalChecked: 0, sessionId: 's', role: 'initiator' }; };
  await runPsiCompletionPass(store, OWNER, STUB_DEPS, DUMMY_OPTIONS, spy);
  assert.equal(seen, undefined, 'classical: no pqSession');
  assert.equal(writes[0].updates.psi_session_id, undefined, 'applied -> cleared');
});

test('#183 a THROWN completion counts as an attempt, and expires at MAX (it used to retry forever with psi_attempts untouched)', async () => {
  const thrower: CompleteTrustSyncFn = async () => { throw new TypeError('boom'); };
  const a = fakeStore([rec({ ...SESSION_FIELDS, psi_attempts: 2 })]);
  await runPsiCompletionPass(a.store, OWNER, STUB_DEPS, DUMMY_OPTIONS, thrower);
  assert.equal(a.writes.length, 1);
  assert.equal(a.writes[0].updates.psi_attempts, 3);
  assert.equal('psi_session_id' in a.writes[0].updates, false, 'not cleared yet');
  const b = fakeStore([rec({ ...SESSION_FIELDS, psi_attempts: 12 })]);
  await runPsiCompletionPass(b.store, OWNER, STUB_DEPS, DUMMY_OPTIONS, thrower);
  assert.equal(b.writes[0].updates.psi_session_id, undefined, 'expired at MAX');
});

// Flint S54 cond.1: the response key has EXACTLY psi_sk_A's lifetime — cleared on completion, expiry AND de-consent.
// A key left behind is a standing decrypt oracle for any future envelope sealed to that response_pub. `in` (not just
// === undefined) so an update that simply OMITS the field — leaving the stored secret untouched — cannot pass.
test('#183 / S54 cond.1: psi_pq_session is cleared with psi_sk_A on completion, expiry (not-ready AND thrown) and de-consent', async () => {
  const stored = serializePsiSession(newPsiSessionKey());
  const withKey = (extra: Record<string, unknown> = {}) => rec({ ...SESSION_FIELDS, psi_pq_session: stored, ...extra });
  const cleared = (w: { updates: Partial<ContactRecord> }[], why: string) => {
    assert.equal(w.length, 1, why);
    assert.ok('psi_pq_session' in w[0].updates, `${why}: the update must NAME psi_pq_session`);
    assert.equal(w[0].updates.psi_pq_session, undefined, why);
    assert.ok('psi_sk_A' in w[0].updates && w[0].updates.psi_sk_A === undefined, `${why}: cleared together with psi_sk_A`);
  };
  const ok: CompleteTrustSyncFn = async () => ({ mutualFingerprints: [], totalChecked: 0, sessionId: 's', role: 'initiator' });
  const notReady: CompleteTrustSyncFn = async () => ({ error: 'not ready' });
  const thrower: CompleteTrustSyncFn = async () => { throw new TypeError('boom'); };

  const a = fakeStore([withKey()]); await runPsiCompletionPass(a.store, OWNER, STUB_DEPS, PQ_OPTIONS(), ok);
  cleared(a.writes, 'completion');
  const b = fakeStore([withKey({ psi_attempts: 12 })]); await runPsiCompletionPass(b.store, OWNER, STUB_DEPS, PQ_OPTIONS(), notReady);
  cleared(b.writes, 'expiry (not-ready past MAX)');
  const c = fakeStore([withKey({ psi_attempts: 12 })]); await runPsiCompletionPass(c.store, OWNER, STUB_DEPS, PQ_OPTIONS(), thrower);
  cleared(c.writes, 'expiry (thrown past MAX)');
  const d = fakeStore([withKey({ open_visibility: false })]); await runPsiCompletionPass(d.store, OWNER, STUB_DEPS, PQ_OPTIONS(), ok);
  cleared(d.writes, 'de-consent');
  // control: an in-flight not-ready tick must KEEP the key (the next tick needs it)
  const e = fakeStore([withKey({ psi_attempts: 2 })]); await runPsiCompletionPass(e.store, OWNER, STUB_DEPS, PQ_OPTIONS(), notReady);
  assert.equal('psi_pq_session' in e.writes[0].updates, false, 'control: a still-in-flight session keeps its key');
});


// ── #959: step 0 of the tick is the owner's allowed-set seed + revoke drain ────────────────────────────────
test('the real loop runs the allowed-revoke step with the owner BEFORE the PSI work, on every tick, and a failure in it never stops the sync', async () => {
  const { fn, calls } = spySync();
  const { store } = fakeStore([]);
  const order: string[] = [];
  const handle = startKnowLayerSync(
    { identity: { fingerprint: OWNER } },
    DUMMY_OPTIONS,
    { store, syncFn: (async (...a: Parameters<typeof fn>) => { order.push('sync'); return fn(...a); }) as typeof fn, intervalMs: 10_000, allowedRevoke: async (owner) => { order.push(`revoke:${owner}`); throw new Error('boom'); } },
  );
  await new Promise((r) => setTimeout(r, 30));
  handle.stop();
  assert.equal(order[0], `revoke:${OWNER}`, 'the revoke step ran first, with the owner');
  assert.ok(order.includes('sync') && calls.length >= 1, 'and the PSI sync still ran although the revoke step threw');
});
