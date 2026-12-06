// src/lib/trust/apply-trust-transition-mutual.test.ts
// Trust only for mutual contacts, the tap: the ONE chokepoint every Trust / Untrust surface goes through (the contact list and the trust map) asks for the owner's own
// sealed GRANT before it writes anything, so a contact who has not added the owner back can never be marked trusted. Untrusting takes the grant away FIRST, so a failure
// there never leaves a person who reads trusted while the record says not.
// The grant and the revoke are injected (strict stubs) so the ORDER of the writes and what runs after a refusal are pinned; one test runs the real store (fake-indexeddb, a
// test double: the real-browser behaviour is not covered here) to show the default wiring reaches grantTrust.
// Run: npx tsx --test src/lib/trust/apply-trust-transition-mutual.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { applyTrustTransition, TrustRefusedError, type TrustTransitionDeps } from './apply-trust-transition';
import { contactRefusalMessage } from '@/lib/contacts/contact-refusal';
import {
  initSessionKey,
  setActiveFingerprint,
  setOutboundGatePass,
  issueGatePass,
  listTrustGrants,
  type OutboundGatePass,
} from '@/lib/identity/client-store';

const REPO = join(__dirname, '..', '..', '..');
const OWNER = 'aa'.repeat(32);
const PEER = 'bb'.repeat(32);
const NOW = '2026-12-06T18:00:00.000Z';
const owner = { fingerprint: OWNER };
const peer = { contactId: 'c_bb', fingerprint: PEER };

type Grant = NonNullable<TrustTransitionDeps['grantTrust']>;
type Revoke = NonNullable<TrustTransitionDeps['revokeTrust']>;

/** Every side effect, in the order it ran, plus the deps that record them. */
function rig(over: { grant?: Grant; revoke?: Revoke; update?: (patch: unknown) => void } = {}) {
  const log: string[] = [];
  const patches: Array<Record<string, unknown>> = [];
  const deps: TrustTransitionDeps = {
    grantTrust: over.grant ?? (async () => { log.push('grant'); return { ok: true, changed: true }; }),
    revokeTrust: over.revoke ?? (async () => { log.push('revoke'); return 'revoked'; }),
    updateContact: async (_id, patch) => {
      log.push('update');
      over.update?.(patch);
      patches.push(typeof patch === 'function' ? patch({}) : patch);
    },
    getContact: async () => { log.push('read'); return {} as never; },
    reconcile: async () => { log.push('reconcile'); },
    now: () => NOW,
  };
  return { log, patches, deps };
}
async function withFetchSpy<T>(fn: () => Promise<T>): Promise<{ out: { value?: T; error?: unknown }; calls: number }> {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => { calls += 1; return new Response('{}', { status: 200 }); }) as typeof fetch;
  try { return { out: { value: await fn() }, calls }; } catch (error) { return { out: { error }, calls }; } finally { globalThis.fetch = real; }
}
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');

test('M1 a contact who is not mutual cannot be trusted: the tap is refused, and NOTHING runs (no write, no revoke, no reconcile, no request)', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); return { ok: false, reason: 'not-mutual' }; } });
  const { out, calls } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError, 'refused');
  assert.equal((out.error as TrustRefusedError).code, 'trust-refused');
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(r.log, ['grant'], 'only the question was asked');
  assert.equal(calls, 0, 'no request');
});

test('M2 a mutual contact: the grant is asked for BEFORE the record is written, with the owner and the peer; then the write, the read-back and the reconcile', async () => {
  const seen: Array<[string, string]> = [];
  const r = rig({ grant: async (o, p) => { seen.push([o, p]); r.log.push('grant'); return { ok: true, changed: true }; } });
  await applyTrustTransition(owner, peer, true, r.deps);
  assert.deepEqual(seen, [[OWNER, PEER]]);
  assert.deepEqual(r.log, ['grant', 'update', 'read', 'reconcile']);
  assert.equal(r.patches[0].trusted, true);
});

test('M3 a grant that cannot be made (locked, or the sealed record will not open) surfaces its error and writes nothing', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); throw new Error('the book is locked'); } });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.match(String((out.error as Error).message), /locked/);
  assert.deepEqual(r.log, ['grant'], 'nothing after the failed grant');
});

test('M4 a contact with no fingerprint (a phone-book row) cannot be mutual: refused without asking, nothing written', async () => {
  const r = rig();
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, { contactId: 'c_x' }, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(r.log, [], 'the grant was not even asked');
});

test('M5 a grant made by THIS tap is taken back when the record write then refuses (the contact is blocked at write time): one revoke, the same pair, the original error', async () => {
  const revoked: Array<[string, string]> = [];
  const r = rig({
    update: () => { throw new TrustRefusedError('blocked'); },
    revoke: async (o, p) => { revoked.push([o, p]); r.log.push('revoke'); return 'revoked'; },
  });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.equal((out.error as TrustRefusedError).reason, 'blocked', 'the original refusal, not a new one');
  assert.deepEqual(revoked, [[OWNER, PEER]]);
  assert.deepEqual(r.log, ['grant', 'update', 'revoke'], 'no read-back, no reconcile');
});

test('M6 a grant that was ALREADY there (changed: false) is not taken back when the write refuses: it is not this tap\'s to undo', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); return { ok: true, changed: false }; }, update: () => { throw new TrustRefusedError('blocked'); } });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.deepEqual(r.log, ['grant', 'update'], 'no revoke');
});

test('M7 untrust takes the grant away FIRST, then writes the record, reads it back and reconciles', async () => {
  const seen: Array<[string, string]> = [];
  const r = rig({ revoke: async (o, p) => { seen.push([o, p]); r.log.push('revoke'); return 'revoked'; } });
  await applyTrustTransition(owner, peer, false, r.deps);
  assert.deepEqual(seen, [[OWNER, PEER]]);
  assert.deepEqual(r.log, ['revoke', 'update', 'read', 'reconcile']);
  assert.equal(r.patches[0].trusted, false);
});

test('M8 an untrust whose revoke fails surfaces the failure and writes nothing: the person is never left reading trusted behind a record that says not', async () => {
  const r = rig({ revoke: async () => { r.log.push('revoke'); throw new Error('the sealed record will not open'); } });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, false, r.deps));
  assert.match(String((out.error as Error).message), /will not open/);
  assert.deepEqual(r.log, ['revoke']);
});

test('M9 an untrust of someone who was never granted (revoke says absent) still writes the record: breaking trust always works', async () => {
  const r = rig({ revoke: async () => { r.log.push('revoke'); return 'absent'; } });
  await applyTrustTransition(owner, peer, false, r.deps);
  assert.deepEqual(r.log, ['revoke', 'update', 'read', 'reconcile']);
});

test('M10 the refusal is a code + reason (never matched by message) and the sentence for it comes from the copy owner\'s constants only', () => {
  const e = new TrustRefusedError('not-mutual');
  assert.equal(e.code, 'trust-refused');
  assert.equal(e.reason, 'not-mutual');
  assert.equal(contactRefusalMessage(e), contactRefusalMessage({ code: 'trust-refused', reason: 'not-mutual' }), 'by code and reason, not by instance or message');
  assert.notEqual(contactRefusalMessage(e), null, 'a refusal with no sentence would fall through to "didn\'t finish", which says something false');
  assert.equal(new TrustRefusedError().reason, 'blocked', 'the old no-argument form is still the blocked refusal');
});

test('M11 the DEFAULT wiring reaches the real store: with no injected grant, a one-sided contact is refused and no grant row exists; a mutual one is granted', async () => {
  const PASS = 'apply-trust-mutual-test-passphrase';
  await initSessionKey(PASS);
  const o = 'cc'.repeat(32);
  const oneSided = 'dd'.repeat(32);
  const mutual = 'ee'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(o, outbound(oneSided), async () => false); // only THEIR pass: they admitted me, I did not admit them
  await setOutboundGatePass(o, outbound(mutual), async () => false);
  await issueGatePass(o, mutual);
  const stubs: TrustTransitionDeps = { updateContact: async () => undefined, getContact: async () => ({} as never), reconcile: async () => undefined, now: () => NOW };
  const refused = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c1', fingerprint: oneSided }, true, stubs));
  assert.ok(refused.out.error instanceof TrustRefusedError, 'one-sided: refused');
  assert.equal((refused.out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(await listTrustGrants(o), [], 'and no grant row was written');
  await applyTrustTransition({ fingerprint: o }, { contactId: 'c2', fingerprint: mutual }, true, stubs);
  assert.deepEqual(await listTrustGrants(o), [mutual], 'mutual: granted');
  await applyTrustTransition({ fingerprint: o }, { contactId: 'c2', fingerprint: mutual }, false, stubs);
  assert.deepEqual(await listTrustGrants(o), [], 'untrust: the grant is gone');
});

test('M12 source pins: the grant is asked for before any write on a grant, the revoke before any write on an untrust, and the defaults are the real store calls', () => {
  const src = strip(readFileSync(join(REPO, 'src/lib/trust/apply-trust-transition.ts'), 'utf8'));
  const body = src.slice(src.indexOf('export async function applyTrustTransition'));
  const g = body.indexOf('grantTrust(');
  const v = body.indexOf('revokeTrust(');
  const w = body.indexOf('withSafetyWrite(');
  assert.ok(g > 0 && v > 0 && w > 0, 'all three are present');
  assert.ok(g < w && v < w, 'both come before the record write');
  assert.match(src, /import \{[^}]*\bgrantTrust as realGrantTrust\b[^}]*\} from '@\/lib\/identity\/client-store'/);
  assert.match(src, /import \{[^}]*\brevokeTrust as realRevokeTrust\b[^}]*\} from '@\/lib\/identity\/client-store'/);
  assert.match(body, /deps\.grantTrust \?\? realGrantTrust/);
  assert.match(body, /deps\.revokeTrust \?\? realRevokeTrust/);
});
