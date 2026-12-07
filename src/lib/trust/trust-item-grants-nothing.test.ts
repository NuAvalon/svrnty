// src/lib/trust/trust-item-grants-nothing.test.ts
// The Trust item reads the row's own `trusted` flag for ONE branch: a contact the row already calls trusted keeps its item, and that item is "Remove trust". The mutual branch asks the mirror (trustOffered),
// never the row. So the row's flag can only keep a REMOVAL reachable; it never leads to a grant. The grant is the store's chokepoint (applyTrustTransition) and it refuses before anything is written.
// A contact the row calls trusted but the mirror does not (an import, an older build) must always be removable: an owner can always remove.
// Run: npx tsx --test src/lib/trust/trust-item-grants-nothing.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { applyTrustTransition, TrustRefusedError } from '@/lib/trust/apply-trust-transition';
import { clearTrustMirror, loadTrustMirror } from '@/lib/trust/effective-trust';
import { trustItemShown } from '@/lib/trust/trust-item';

const OWNER = 'f'.repeat(64);
const PEER = 'a1'.repeat(32);
const NOW = '2026-12-07T07:00:00.000Z';
const read = (p: string): string => readFileSync(join(process.cwd(), p), 'utf8');
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

type Rec = Record<string, unknown>;
const rowTrusted = (blocked: boolean): Rec => ({ id: 'c1', fingerprint: PEER, trust_level: 'trusted', trusted: true, trusted_since: '2026-01-01T00:00:00.000Z', trust_history: [], metadata: blocked ? { blocked: true } : {} });

function fakes(record: Rec) {
  const log = { grant: [] as string[][], revoke: [] as string[][], patches: [] as Rec[], reconcile: 0 };
  const deps = {
    updateContact: async (_id: string, patch: Rec | ((existing: Rec) => Rec)) => { log.patches.push(typeof patch === 'function' ? patch(record) : patch); return undefined; },
    getContact: async () => record as never,
    reconcile: () => { log.reconcile += 1; },
    now: () => NOW,
    grantTrust: async (o: string, p: string) => { log.grant.push([o, p]); return { ok: false as const, reason: 'not-mutual' }; },
    revokeTrust: async (o: string, p: string) => { log.revoke.push([o, p]); return 'revoked' as const; },
  };
  return { log, deps };
}

beforeEach(() => clearTrustMirror());

test('G1 a contact the ROW calls trusted but the mirror does not still has its item, blocked or not (an owner can always remove)', async () => {
  assert.equal(await loadTrustMirror(OWNER, { grants: async () => [], outbound: async () => [], issued: async () => [], latched: async () => [] }), true, 'precondition: the mirror loaded and names nobody');
  assert.equal(trustItemShown(OWNER, PEER, { trusted: true, blocked: false }), true);
  assert.equal(trustItemShown(OWNER, PEER, { trusted: true, blocked: true }), true);
  assert.equal(trustItemShown(OWNER, PEER, { trusted: false, blocked: false }), false, 'the same person with a row that says NOT trusted is not offered anything: the mirror does not name them');
});

test('G2 a tap on that item is a REMOVAL, never a grant: no grant is asked for, the grant is taken away, and the record is written as not trusted (blocked row too)', async () => {
  for (const blocked of [false, true]) {
    const { log, deps } = fakes(rowTrusted(blocked));
    await applyTrustTransition({ fingerprint: OWNER }, { contactId: 'c1', fingerprint: PEER }, false, deps);
    assert.deepEqual(log.grant, [], `blocked=${blocked}: no grant is asked for`);
    assert.deepEqual(log.revoke, [[OWNER, PEER]], `blocked=${blocked}: the owner's grant is taken away`);
    assert.equal(log.patches.length, 1);
    const p = log.patches[0] as { trusted: boolean; trust_level: string; trusted_since: unknown; verified_at?: unknown; trust_history: Array<{ action: string }> };
    assert.equal(p.trusted, false);
    assert.equal(p.trust_level, 'unverified');
    assert.equal(p.trusted_since, null);
    assert.equal('verified_at' in p, false, 'a removal stamps nothing as verified');
    assert.equal(p.trust_history[p.trust_history.length - 1].action, 'break');
  }
});

test('G3 a GRANT for that same contact is refused by the store\'s chokepoint before anything is written: not mutual', async () => {
  const { log, deps } = fakes(rowTrusted(false));
  await assert.rejects(() => applyTrustTransition({ fingerprint: OWNER }, { contactId: 'c1', fingerprint: PEER }, true, deps), (e: unknown) => e instanceof TrustRefusedError && e.reason === 'not-mutual');
  assert.deepEqual(log.grant, [[OWNER, PEER]], 'the grant was asked for once and answered not-mutual');
  assert.deepEqual(log.patches, [], 'nothing was written');
  assert.equal(log.reconcile, 0, 'nothing was reconciled');
});

test('G4 a GRANT for a contact the record calls blocked is refused before the grant is even asked for', async () => {
  const { log, deps } = fakes(rowTrusted(true));
  await assert.rejects(() => applyTrustTransition({ fingerprint: OWNER }, { contactId: 'c1', fingerprint: PEER }, true, deps), (e: unknown) => e instanceof TrustRefusedError && e.reason === 'blocked');
  assert.deepEqual(log.grant, [], 'no grant was asked for');
  assert.deepEqual(log.patches, []);
});

test('G5 WIRING (both screens): the item of a row that says trusted opens the REMOVE confirmation and no other path; the trust confirmation is reached only from the not-trusted branch', () => {
  const cm = strip(read('src/components/ContactManagement.tsx'));
  assert.match(cm, /onClick=\{\(\) => \{\s*if \(trusted\) setConfirmKind\('break'\);\s*else if \(!verified\) \{/, 'ContactManagement: trusted -> break first');
  const tm = strip(read('src/components/TrustMap.tsx'));
  assert.match(tm, /onClick=\{\(\) => \{\s*if \(focusEdge\.trusted\) \{\s*setConfirmKind\('break'\);\s*\} else if \(!ownerHasVerified\(focusEdge\)\) \{/, 'TrustMap: trusted -> break first');
  for (const [name, src] of [['ContactManagement', cm], ['TrustMap', tm]] as const) {
    const at = src.indexOf("setConfirmKind('break')");
    assert.ok(at > 0, name);
    assert.doesNotMatch(src.slice(at - 80, at + 40), /setConfirmKind\('trust'\)/, `${name}: no trust confirmation beside the break branch`);
  }
});
