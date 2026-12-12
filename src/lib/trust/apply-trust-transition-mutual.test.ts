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
import { blockWithLatch, removeWithLatch } from '@/lib/trust/block-latch';
import { emptySuppression } from '@/lib/trust/suppression';
import { decideBlock } from '@/lib/trust/block-suppression';
import {
  initSessionKey,
  lockSession,
  setActiveFingerprint,
  setOutboundGatePass,
  issueGatePass,
  listTrustGrants,
  grantTrust,
  revokeGrantsTheRecordContradicts,
  blockLatchPortsFor,
  isPeerLatched,
  addContact,
  getContact,
  type OutboundGatePass,
} from '@/lib/identity/client-store';

const REPO = join(__dirname, '..', '..', '..');
const OWNER = 'aa'.repeat(32);
const PEER = 'bb'.repeat(32);
const NOW = '2026-12-06T18:00:00.000Z';
const owner = { fingerprint: OWNER };
const peer = { contactId: 'c_bb', fingerprint: PEER };
/** The record the store holds for `peer`: it names the same person, as a real contact row does. */
const HELD = { fingerprint: PEER };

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
      patches.push(typeof patch === 'function' ? patch(HELD) : patch);
    },
    getContact: async () => { log.push('read'); return HELD as never; },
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
  assert.deepEqual(r.log, ['read', 'grant'], 'the held record was read, then only the question was asked');
  assert.equal(calls, 0, 'no request');
});

test('M2 a mutual contact: the grant is asked for BEFORE the record is written, with the owner and the peer; then the write, the read-back and the reconcile', async () => {
  const seen: Array<[string, string]> = [];
  const r = rig({ grant: async (o, p) => { seen.push([o, p]); r.log.push('grant'); return { ok: true, changed: true }; } });
  await applyTrustTransition(owner, peer, true, r.deps);
  assert.deepEqual(seen, [[OWNER, PEER]]);
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'read', 'reconcile']);
  assert.equal(r.patches[0].trusted, true);
});

test('M3 a grant that cannot be made (locked, or the sealed record will not open) surfaces its error and writes nothing', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); throw new Error('the book is locked'); } });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.match(String((out.error as Error).message), /locked/);
  assert.deepEqual(r.log, ['read', 'grant'], 'nothing after the failed grant');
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
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'revoke'], 'no read-back, no reconcile');
});

test('M6 a grant that was ALREADY there (changed: false) is not taken back when the write refuses: it is not this tap\'s to undo', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); return { ok: true, changed: false }; }, update: () => { throw new TrustRefusedError('blocked'); } });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.deepEqual(r.log, ['read', 'grant', 'update'], 'no revoke');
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
  const stubs: TrustTransitionDeps = { updateContact: async () => undefined, getContact: async (id) => ({ fingerprint: id === 'c1' ? oneSided : mutual } as never), reconcile: async () => undefined, now: () => NOW };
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

test('M13 a BLOCKED contact is refused BEFORE any grant is made: the held record is read first, and no grant, write, revoke or reconcile follows (the in-write check stays as the race backstop, M5)', async () => {
  for (const held of [{ blocked: true }, { metadata: { blocked: true } }]) {
    const r = rig();
    r.deps.getContact = async () => { r.log.push('read'); return held as never; };
    const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, JSON.stringify(held));
    assert.equal((out.error as TrustRefusedError).reason, 'blocked');
    assert.deepEqual(r.log, ['read'], 'only the read: the grant was never asked for, so there is nothing to take back');
  }
});

test('M19 the RACE: the first look sees an unblocked contact, but the contact is blocked by the time the write runs: the check inside the write refuses, the grant THIS tap made is taken back, nothing is read back or reconciled', async () => {
  const r = rig();
  r.deps.updateContact = async (_id, patch) => {
    r.log.push('update');
    if (typeof patch !== 'function') throw new Error('the test expects the write to be a function of the held record');
    patch({ blocked: true }); // the record the store holds as the write runs: blocked since the first look. The check inside throws.
  };
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.equal((out.error as TrustRefusedError).reason, 'blocked');
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'revoke'], 'first look clean, grant made, write refused, grant taken back, no read-back, no reconcile');
});

test('M13b a record that cannot be read before the grant does not stop the tap: the in-write check still decides, and a grant this tap made is still taken back if it refuses', async () => {
  const r = rig({ update: () => { throw new TrustRefusedError('blocked'); } });
  r.deps.getContact = async () => { r.log.push('read'); throw new Error('store unavailable'); };
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'revoke']);
});

test('M14 a grant refused for ANY reason (bad-peer, or one this code has never seen) is a refusal: TrustRefusedError, no write, no revoke, no reconcile', async () => {
  for (const reason of ['bad-peer', 'a-reason-nobody-has-met']) {
    const r = rig({ grant: async () => { r.log.push('grant'); return { ok: false, reason }; } });
    const { out, calls } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, reason);
    assert.equal((out.error as TrustRefusedError).code, 'trust-refused');
    assert.deepEqual(r.log, ['read', 'grant'], `${reason}: nothing was written`);
    assert.equal(calls, 0, 'no request');
  }
});

test('M15 the peer reaches the store in ONE canonical form on all three calls (grant, revoke, roll-back): a fingerprint stored with capitals, padding or colons is the same person', async () => {
  const ugly = `  ${PEER.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1)}\t`;
  assert.notEqual(ugly, PEER);
  const grants: Array<[string, string]> = [];
  const revokes: Array<[string, string]> = [];
  const mk = (over: { update?: () => void } = {}) => rig({
    grant: async (o, p) => { grants.push([o, p]); return { ok: true, changed: true }; },
    revoke: async (o, p) => { revokes.push([o, p]); return 'revoked'; },
    ...over,
  });
  await applyTrustTransition(owner, { contactId: 'c_bb', fingerprint: ugly }, true, mk().deps);
  await applyTrustTransition(owner, { contactId: 'c_bb', fingerprint: ugly }, false, mk().deps);
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, { contactId: 'c_bb', fingerprint: ugly }, true, mk({ update: () => { throw new TrustRefusedError('blocked'); } }).deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.deepEqual(grants, [[OWNER, PEER], [OWNER, PEER]], 'both grants canonical');
  assert.deepEqual(revokes, [[OWNER, PEER], [OWNER, PEER]], 'the untrust and the roll-back, both canonical');
});

test('M16 a fingerprint that is not a person id by the ONE rule (separators and case removed, then exactly 64 hex) is refused as not mutual WITHOUT asking: junk, a legacy 40-hex value, a short or long hex string, a 0x prefix, a stray letter inside', async () => {
  for (const fp of ['::', 'zz-zz', ' ', 'bb'.repeat(20), 'bb'.repeat(31), 'bb'.repeat(33), `0x${PEER}`, `${PEER.slice(0, 30)}g${PEER.slice(31)}`, `${PEER}z`]) {
    const r = rig();
    const { out } = await withFetchSpy(() => applyTrustTransition(owner, { contactId: 'c_x', fingerprint: fp }, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, JSON.stringify(fp));
    assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
    assert.deepEqual(r.log, [], 'the grant was not even asked');
  }
});

test('M17 REAL STORE: a mutual contact whose fingerprint is stored with capitals or with colons IS granted and untrusted under the canonical id; a 40-hex legacy value is refused as not mutual with no grant row', async () => {
  const PASS = 'apply-trust-mutual-test-passphrase';
  await initSessionKey(PASS);
  const o = 'c1'.repeat(32);
  const mutual = 'e1'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(o, outbound(mutual), async () => false);
  await issueGatePass(o, mutual);
  let heldAs = '';
  const stubs: TrustTransitionDeps = { updateContact: async () => undefined, getContact: async () => ({ fingerprint: heldAs } as never), reconcile: async () => undefined, now: () => NOW };
  for (const stored of [mutual.toUpperCase(), mutual.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1)]) {
    heldAs = stored;
    await applyTrustTransition({ fingerprint: o }, { contactId: 'c9', fingerprint: stored }, true, stubs);
    assert.deepEqual(await listTrustGrants(o), [mutual], `${stored.slice(0, 8)}: granted, in the canonical form`);
    await applyTrustTransition({ fingerprint: o }, { contactId: 'c9', fingerprint: stored }, false, stubs);
    assert.deepEqual(await listTrustGrants(o), [], 'and the same stored form untrusts');
  }
  const refused = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c8', fingerprint: 'e1'.repeat(20) }, true, stubs));
  assert.ok(refused.out.error instanceof TrustRefusedError);
  assert.equal((refused.out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(await listTrustGrants(o), [], 'no grant row for a value that is not a person id');
});

test('M18 source pins: the held record is read and checked for a block BEFORE the grant is asked for, and the tap cleans the id with the ONE shared rule, never with a rule of its own', () => {
  const src = strip(readFileSync(join(REPO, 'src/lib/trust/apply-trust-transition.ts'), 'utf8'));
  const body = src.slice(src.indexOf('export async function applyTrustTransition'));
  const pre = body.indexOf('getContact(peer.contactId)');
  const adm = body.indexOf('admitContact(');
  const g = body.indexOf('grantTrust(');
  assert.ok(pre > 0 && adm > pre && g > adm, 'read, then the block check, then the grant');
  assert.match(src, /import \{ canonicalPersonId \} from '\.\/person-id'/);
  assert.match(body, /canonicalPersonId\(peer\.fingerprint\)/);
  assert.doesNotMatch(body, /toLowerCase|normalizeFingerprintHex|\.replace\(/, 'no cleaning of its own in the tap');
  assert.doesNotMatch(body, /grantTrust\(owner\.fingerprint, peer\.fingerprint\)/);
  assert.doesNotMatch(body, /revokeTrust\(owner\.fingerprint, peer\.fingerprint\)/);
});

test('M20 REAL STORE: a lock that lands between the grant and the record write leaves a grant behind a tap that reported failure (the hole), and the unlock sweep takes it away because the record says not trusted', async () => {
  const PASS = 'apply-trust-mutual-test-passphrase';
  await initSessionKey(PASS);
  const o = 'c2'.repeat(32);
  const mutual = 'e2'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(o, outbound(mutual), async () => false);
  await issueGatePass(o, mutual);
  // The grant is made for real; then the session locks as the record write starts, and the write throws, as a locked store does.
  const locking: TrustTransitionDeps = {
    updateContact: async () => { lockSession(); throw new Error('Session locked'); },
    getContact: async () => ({ fingerprint: mutual } as never), reconcile: async () => undefined, now: () => NOW,
  };
  const { out } = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c20', fingerprint: mutual }, true, locking));
  assert.ok(out.error, 'the tap reported a failure');
  await initSessionKey(PASS); // the next unlock
  assert.deepEqual(await listTrustGrants(o), [mutual], 'the hole: the roll-back could not revoke while locked, so the grant is still there');
  const stored = [{ fingerprint: mutual, trust_level: 'unverified' }]; // the record the failed tap never wrote
  assert.deepEqual(await revokeGrantsTheRecordContradicts(o, async () => stored), { outcome: 'dropped', dropped: 1 });
  assert.deepEqual(await listTrustGrants(o), [], 'the failed tap left no grant behind');
});

test('M21 the sweep acts on POSITIVE evidence only: a record that says trusted keeps its grant; no record, or a book that cannot be read, revokes nothing; an unreadable grants record is not written over', async () => {
  await initSessionKey('apply-trust-mutual-test-passphrase');
  const o = 'c3'.repeat(32);
  const [p1, p2, p3, p4] = ['e3', 'e4', 'e5', 'e6'].map((x) => x.repeat(32));
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  for (const p of [p1, p2, p3, p4]) { await setOutboundGatePass(o, outbound(p), async () => false); await issueGatePass(o, p); await grantTrust(o, p); }
  assert.deepEqual(await listTrustGrants(o), [p1, p2, p3, p4], 'control');
  const rows = [{ fingerprint: p1, trust_level: 'trusted' }, { fingerprint: p2, trusted: true, trust_level: 'unverified' }, { fingerprint: p4, trust_level: 'verified' }, { fingerprint: 'not-a-fingerprint', trust_level: 'unverified' }, null];
  assert.deepEqual(await revokeGrantsTheRecordContradicts(o, async () => rows), { outcome: 'nothing-to-drop', dropped: 0 }, 'trusted by level, by the flag or by being verified keeps the grant; p3 has NO record: kept; junk rows are ignored');
  assert.deepEqual(await revokeGrantsTheRecordContradicts(o, async () => { throw new Error('a row would not decrypt'); }), { outcome: 'unknown', dropped: 0 });
  assert.deepEqual(await listTrustGrants(o), [p1, p2, p3, p4], 'an unreadable book revokes nothing');
  assert.deepEqual(await revokeGrantsTheRecordContradicts(o, async () => [{ fingerprint: p1.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1), trust_level: 'unverified' }]), { outcome: 'dropped', dropped: 1 }, 'a record stored with capitals and colons is the same person');
  assert.deepEqual(await listTrustGrants(o), [p2, p3, p4]);
});

test('M22 source pins: the unlock repair runs the record sweep after the grants sweep, and the sweep revokes only for a record that is readable and says not trusted', () => {
  const src = strip(readFileSync(join(REPO, 'src/lib/identity/client-store.ts'), 'utf8'));
  const rep = src.slice(src.indexOf('async function repairBlocksOnUnlock'), src.indexOf('async function repairBlocksOnUnlock') + 2200);
  assert.ok(rep.indexOf('revokeLatchedTrustForOwner(owner)') > 0 && rep.indexOf('revokeGrantsTheRecordContradicts(owner)') > rep.indexOf('revokeLatchedTrustForOwner(owner)'), 'after the latched-people sweep');
  const fn = src.slice(src.indexOf('export async function revokeGrantsTheRecordContradicts'), src.indexOf('export async function revokeGrantsTheRecordContradicts') + 1800);
  assert.match(fn, /try \{ rows = await readContacts\(\); \} catch \{ return report\('unknown'\); \}/, 'an unreadable book is unknown, never nobody');
  assert.match(fn, /if \(!saysTrusted\) contradicted\.add\(fp\);/, 'only a record that says not trusted counts');
  assert.match(fn, /CANONICAL_PEER_ID\.test\(fp\)/, 'only a canonical person id is ever matched');
});

test('M23 THE TAP AND BLOCK AND REMOVE AGREE ON WHO A PERSON IS: for every stored form the tap accepts, a real Block AND a real Remove through the real ports take the grant away', async () => {
  const PASS = 'apply-trust-mutual-test-passphrase';
  await initSessionKey(PASS);
  const o = 'c4'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  const heldAs = new Map<string, string>();
  const stubs: TrustTransitionDeps = { updateContact: async () => undefined, getContact: async (id) => ({ fingerprint: heldAs.get(id) } as never), reconcile: async () => undefined, now: () => NOW };
  const forms: Array<[string, (c: string) => string]> = [
    ['canonical', (c) => c], ['capitals', (c) => c.toUpperCase()], ['padded', (c) => `  ${c}\t`], ['colons', (c) => c.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1)],
    ['spaced groups', (c) => c.replace(/(.{4})/g, '$1 ').trim()], ['dashes', (c) => c.replace(/(.{8})/g, '$1-').slice(0, -1)], ['dots and underscores', (c) => c.replace(/(.{16})/g, '$1._').slice(0, -2)],
  ];
  const accepted: string[] = [];
  let n = 0;
  for (const op of ['block', 'remove'] as const) {
    for (const [label, make] of forms) {
      n += 1;
      const canon = (0x60 + n).toString(16).repeat(32);
      await setOutboundGatePass(o, outbound(canon), async () => false);
      await issueGatePass(o, canon);
      const stored = make(canon);
      heldAs.set(`c_${n}`, stored);
      await applyTrustTransition({ fingerprint: o }, { contactId: `c_${n}`, fingerprint: stored }, true, stubs);
      assert.ok((await listTrustGrants(o)).includes(canon), `${op} ${label}: control, the tap granted`);
      if (op === 'block') accepted.push(label);
      const ports = blockLatchPortsFor(o);
      const r = op === 'block'
        ? await blockWithLatch({ peerDurableId: stored, ...ports, writeBlockFlag: async () => undefined, applySuppression: async () => ({ wrote: true, outcome: 'added' as const }) })
        : await removeWithLatch({ durableId: stored, ...ports, recordRemoved: async () => undefined, removeContactRecord: async () => undefined });
      assert.equal(r.finished, true, `${op} ${label}: finished`);
      assert.equal((await listTrustGrants(o)).includes(canon), false, `${op} ${label}: a form the tap accepts must be a form ${op} takes the grant away for`);
      assert.equal(await isPeerLatched(o, canon), true, `${op} ${label}: and the person is latched`);
    }
  }
  assert.deepEqual(accepted, forms.map(([l]) => l), 'every form the shared rule accepts was exercised');
});

test('M24 source pin: NO trust or latch path cleans a person id with a rule of its own: Block\'s norm, the tap and the record sweep all call canonicalPersonId (the suppression record is the KNOWN gap of M26)', () => {
  const read = (rel: string): string => strip(readFileSync(join(REPO, rel), 'utf8'));
  const bl = read('src/lib/trust/block-latch.ts');
  assert.match(bl, /import \{ canonicalPersonId \} from '@\/lib\/trust\/person-id'/);
  assert.match(bl, /const norm = \(id: string \| null \| undefined\): string => canonicalPersonId\(id\) \?\? '';/);
  assert.doesNotMatch(bl, /toLowerCase\(\)/, 'block-latch.ts lower-cases nothing itself');
  const cs = read('src/lib/identity/client-store.ts');
  const sweep = cs.slice(cs.indexOf('export async function revokeGrantsTheRecordContradicts'), cs.indexOf('export async function revokeGrantsTheRecordContradicts') + 1500);
  assert.match(sweep, /canonicalPersonId\(c\.fingerprint\)/);
  assert.doesNotMatch(sweep, /normalizeFingerprintHex/);
  assert.doesNotMatch(cs, /normalizeFingerprintHex/, 'the looser normaliser is not used anywhere in the store');
});

test('M25 a PREFIX claim (16 to 63 hex, which addContact accepts) is not a person id: the tap refuses it without asking, and a real Block still FLAGS the row (the screen\'s own flag write runs); NO LATCH IS POSSIBLE for it, and nothing throws', async () => {
  const PASS = 'apply-trust-mutual-test-passphrase';
  await initSessionKey(PASS);
  const o = 'c5'.repeat(32);
  await setActiveFingerprint(o);
  for (const prefix of [PEER.slice(0, 16), PEER.slice(0, 40), PEER.slice(0, 63)]) {
    const r = rig();
    const { out } = await withFetchSpy(() => applyTrustTransition(owner, { contactId: 'c_p', fingerprint: prefix }, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, prefix.length + ' hex');
    assert.deepEqual(r.log, [], 'the grant was not even asked');
    let flagged = 0;
    const b = await blockWithLatch({ peerDurableId: prefix, ...blockLatchPortsFor(o), writeBlockFlag: async () => { flagged += 1; }, applySuppression: async () => ({ wrote: false, outcome: 'no-durable-id' as const }) });
    assert.equal(flagged, 1, 'the row is still flagged blocked');
    assert.equal(b.finished, true);
  }
});

test('M26 the suppression record names a separator-form row by its CANONICAL id (Block writes the id person-id.ts gives; the gap this pin once held open is closed)', () => {
  const colons = PEER.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);
  const d = decideBlock({ state: 'ok', value: emptySuppression() } as never, colons, true);
  assert.equal(d.result, 'added');
  const persons = (d as { write: { persons: string[] } }).write.persons;
  assert.deepEqual(persons, [PEER], 'the canonical id, not the row as typed');
});

// ---- a grant is made only for the person whose RECORD is being trusted ----
// The tap is handed a record id and a person id by its caller. The grant is keyed by the person id, the write goes to the record: nothing tied the two together. A record that
// does not name the person (it stores no fingerprint, or another person's) is refused as not mutual, before any grant is asked for. Retracting trust is never refused.
const OTHER = 'cc'.repeat(32);

/** The record the store holds as the write runs. The function the tap hands over is run on it, as the real store does. */
function writeSees(r: ReturnType<typeof rig>, existing: Record<string, unknown>): void {
  r.deps.updateContact = async (_id, patch) => {
    r.log.push('update');
    if (typeof patch !== 'function') throw new Error('the test expects the write to be a function of the held record');
    patch(existing);
  };
}

test('N1 a held record that stores NO fingerprint is not the person the tap was handed: refused as not mutual, and the grant is never asked for (nothing to take back)', async () => {
  for (const held of [{}, { name: 'a phone-book row' }, { fingerprint: '' }, { fingerprint: undefined }, { fingerprint: null }]) {
    const r = rig();
    r.deps.getContact = async () => { r.log.push('read'); return held as never; };
    const { out, calls } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, JSON.stringify(held));
    assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
    assert.deepEqual(r.log, ['read'], `${JSON.stringify(held)}: only the read; no grant, write, revoke or reconcile`);
    assert.equal(calls, 0, 'no request');
  }
});

test('N2 a held record that names ANOTHER person is refused as not mutual before any grant: the tap cannot grant one person\'s id against another person\'s row', async () => {
  const r = rig();
  r.deps.getContact = async () => { r.log.push('read'); return { fingerprint: OTHER } as never; };
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(r.log, ['read']);
});

test('N3 a held fingerprint that is not a person id by the ONE rule (junk, a 40-hex legacy value, a short or long string, a number, an object) names nobody: refused as not mutual', async () => {
  for (const stored of ['::', 'bb'.repeat(20), 'bb'.repeat(31), 'bb'.repeat(33), `0x${PEER}`, 42, { x: PEER }, [PEER]]) {
    const r = rig();
    r.deps.getContact = async () => { r.log.push('read'); return { fingerprint: stored } as never; };
    const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, JSON.stringify(stored));
    assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
    assert.deepEqual(r.log, ['read'], `${JSON.stringify(stored)}: the grant was not asked for`);
  }
});

test('N4 CONTROL: a held record that names the same person in ANY form the shared rule accepts is the person: the tap goes through (grant, write, read-back, reconcile)', async () => {
  const forms = [PEER, PEER.toUpperCase(), `  ${PEER}\t`, PEER.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1), PEER.replace(/(.{4})/g, '$1 ').trim()];
  for (const stored of forms) {
    const r = rig();
    r.deps.getContact = async () => { r.log.push('read'); return { fingerprint: stored } as never; };
    writeSees(r, { fingerprint: stored });
    await applyTrustTransition(owner, peer, true, r.deps);
    assert.deepEqual(r.log, ['read', 'grant', 'update', 'read', 'reconcile'], JSON.stringify(stored));
  }
  // and the peer id the caller hands over may be in a form of its own: both sides are cleaned by the one rule before they are compared
  const r = rig();
  r.deps.getContact = async () => { r.log.push('read'); return { fingerprint: PEER.toUpperCase() } as never; };
  writeSees(r, { fingerprint: PEER.toUpperCase() });
  await applyTrustTransition(owner, { contactId: 'c_bb', fingerprint: PEER.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1) }, true, r.deps);
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'read', 'reconcile']);
});

test('N5 the first look cannot be had: the grant is asked for, the check INSIDE the write still decides, and the grant THIS tap made is taken back (same pair, canonical)', async () => {
  const revoked: Array<[string, string]> = [];
  const r = rig({ revoke: async (o, p) => { revoked.push([o, p]); r.log.push('revoke'); return 'revoked'; } });
  r.deps.getContact = async () => { r.log.push('read'); throw new Error('store unavailable'); };
  writeSees(r, { name: 'a row with no fingerprint' });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(revoked, [[OWNER, PEER]]);
  assert.deepEqual(r.log, ['read', 'grant', 'update', 'revoke'], 'no read-back, no reconcile');
});

test('N6 the RACE: the first look sees the right person, but the record held as the write runs is another person\'s (or none): the check inside refuses, the grant this tap made is taken back', async () => {
  for (const existing of [{ fingerprint: OTHER }, {}, { fingerprint: 'bb'.repeat(20) }]) {
    const r = rig();
    writeSees(r, existing);
    const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
    assert.ok(out.error instanceof TrustRefusedError, JSON.stringify(existing));
    assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
    assert.deepEqual(r.log, ['read', 'grant', 'update', 'revoke'], JSON.stringify(existing));
  }
});

test('N7 a grant that was ALREADY there (changed: false) is not taken back when the write refuses for a record that is not the person: it is not this tap\'s to undo', async () => {
  const r = rig({ grant: async () => { r.log.push('grant'); return { ok: true, changed: false }; } });
  writeSees(r, { fingerprint: OTHER });
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, r.deps));
  assert.ok(out.error instanceof TrustRefusedError);
  assert.deepEqual(r.log, ['read', 'grant', 'update'], 'no revoke');
});

test('N8 retracting trust is NEVER refused for this reason: an untrust of a record that names nobody, or another person, still takes the grant away, writes the record, and reconciles', async () => {
  for (const held of [{}, { fingerprint: OTHER }]) {
    const r = rig();
    r.deps.getContact = async () => { r.log.push('read'); return held as never; };
    writeSees(r, held);
    await applyTrustTransition(owner, peer, false, r.deps);
    assert.deepEqual(r.log, ['revoke', 'update', 'read', 'reconcile'], JSON.stringify(held));
  }
});

test('N9 a BLOCKED record is still refused as blocked (the more specific reason wins), at the first look and inside the write, even when it also names nobody', async () => {
  const first = rig();
  first.deps.getContact = async () => { first.log.push('read'); return { blocked: true, fingerprint: OTHER } as never; };
  const a = await withFetchSpy(() => applyTrustTransition(owner, peer, true, first.deps));
  assert.equal((a.out.error as TrustRefusedError).reason, 'blocked');
  assert.deepEqual(first.log, ['read']);
  const inWrite = rig();
  writeSees(inWrite, { blocked: true });
  const b = await withFetchSpy(() => applyTrustTransition(owner, peer, true, inWrite.deps));
  assert.equal((b.out.error as TrustRefusedError).reason, 'blocked');
  assert.deepEqual(inWrite.log, ['read', 'grant', 'update', 'revoke']);
});

test('N10 REAL STORE: a KEYLESS row (no stored fingerprint) and a mutual person\'s id handed with it: refused as not mutual, and NO grant row is left for that person', async () => {
  await initSessionKey('apply-trust-mutual-test-passphrase');
  const o = 'c6'.repeat(32);
  const mutual = 'e7'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(o, outbound(mutual), async () => false);
  await issueGatePass(o, mutual);
  const row = await addContact(o, { name: 'A phone-book row', public_key: '', fingerprint: '' } as never);
  assert.equal((await getContact(row.id))?.fingerprint ?? '', '', 'control: the row stores no fingerprint');
  // the record write is a stub that succeeds (the end state of the old hole); the held record is read from the REAL store
  const deps: TrustTransitionDeps = { updateContact: async () => undefined, reconcile: async () => undefined, now: () => NOW };
  const { out } = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: row.id, fingerprint: mutual }, true, deps));
  assert.ok(out.error instanceof TrustRefusedError, 'refused');
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(await listTrustGrants(o), [], 'no grant row: the person does not read trusted behind a row that names nobody');
});

test('N11 THE STORE AFTER A REFUSED TAP (real grants, a record store the test reads): a refusal inside the write leaves NO grant and NO trusted record; a grant that was already there is left alone', async () => {
  await initSessionKey('apply-trust-mutual-test-passphrase');
  const o = 'c7'.repeat(32);
  const mutual = 'e8'.repeat(32);
  await setActiveFingerprint(o);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(o, outbound(mutual), async () => false);
  await issueGatePass(o, mutual);
  // The record store the test can read: a write applies the patch to it, as the real store does. The row names nobody (it stores no fingerprint), but the FIRST look is shown a
  // record that names the person, so the check inside the write is the only one that can stop the tap (the row was replaced after the first look).
  const store = new Map<string, Record<string, unknown>>([['c11', { name: 'a row', trust_level: 'unverified' }]]);
  let looks = 0;
  const deps: TrustTransitionDeps = {
    getContact: async (id) => { looks += 1; return (looks === 1 ? { fingerprint: mutual } : (store.get(id) ?? null)) as never; },
    updateContact: async (id, patch) => { const cur = store.get(id) ?? {}; store.set(id, { ...cur, ...(typeof patch === 'function' ? patch(cur) : patch) }); },
    reconcile: async () => undefined, now: () => NOW,
  };
  const unchanged = (): void => {
    const rec = store.get('c11') as Record<string, unknown>;
    assert.equal(rec.trust_level, 'unverified', 'the record was not marked trusted');
    assert.notEqual(rec.trusted, true);
    assert.equal(rec.trusted_since, undefined);
    assert.equal(rec.trust_history, undefined, 'and no history was appended');
  };
  const first = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c11', fingerprint: mutual }, true, deps));
  assert.ok(first.out.error instanceof TrustRefusedError, 'refused');
  assert.equal((first.out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(await listTrustGrants(o), [], 'the grant this tap made is gone from the STORE, not only asked to be revoked');
  unchanged();
  // the same tap when the grant was ALREADY there: it is not this tap's to undo
  await grantTrust(o, mutual);
  looks = 0;
  const second = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c11', fingerprint: mutual }, true, deps));
  assert.ok(second.out.error instanceof TrustRefusedError, 'refused again');
  assert.deepEqual(await listTrustGrants(o), [mutual], 'a grant that was already there is still there');
  unchanged();
});

/** A real-grants rig for a record that is GONE when the write runs: the first look is shown a record that names the person, the store then holds no such row. */
async function goneRig(ownerHex: string, mutual: string, write: (store: Map<string, Record<string, unknown>>, id: string, patch: Parameters<NonNullable<TrustTransitionDeps['updateContact']>>[1]) => void) {
  await initSessionKey('apply-trust-mutual-test-passphrase');
  await setActiveFingerprint(ownerHex);
  const outbound = (peerFp: string): OutboundGatePass => ({ peer: peerFp, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32), seq: 1 });
  await setOutboundGatePass(ownerHex, outbound(mutual), async () => false);
  await issueGatePass(ownerHex, mutual);
  const store = new Map<string, Record<string, unknown>>();
  let looks = 0;
  const deps: TrustTransitionDeps = {
    getContact: async (id) => { looks += 1; return (looks === 1 ? { fingerprint: mutual } : (store.get(id) ?? null)) as never; },
    updateContact: async (id, patch) => { write(store, id, patch); },
    reconcile: async () => undefined, now: () => NOW,
  };
  return { store, deps };
}

test('N12 THE STORE AFTER A TAP WHOSE ROW IS GONE (the real store refuses an update of a missing record before the updater runs): the grant this tap made is taken back, the refusal reported is the store\'s own, and nothing is written', async () => {
  const o = 'c8'.repeat(32);
  const mutual = 'e9'.repeat(32);
  const { store, deps } = await goneRig(o, mutual, (st, id, patch) => {
    if (!st.has(id)) throw new Error('Contact not found');
    st.set(id, { ...st.get(id), ...(typeof patch === 'function' ? patch(st.get(id) as never) : patch) });
  });
  const { out } = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c12', fingerprint: mutual }, true, deps));
  assert.match(String((out.error as Error)?.message), /Contact not found/, 'the store\'s own error is the one reported');
  assert.deepEqual(await listTrustGrants(o), [], 'no grant row is left for a person with no record: they would read trusted the moment they are added again');
  assert.equal(store.size, 0, 'nothing was written');
});

test('N13 THE STORE AFTER A WRITE THAT RUNS THE UPDATER WITH NO RECORD (a store that does not refuse first): refused as not mutual BY THE TAP, the grant is taken back, nothing is written', async () => {
  const o = 'c9'.repeat(32);
  const mutual = 'ea'.repeat(32);
  const { store, deps } = await goneRig(o, mutual, (st, id, patch) => {
    const next = typeof patch === 'function' ? patch(undefined as never) : patch; // the updater is called with nothing
    st.set(id, next as Record<string, unknown>);
  });
  const { out } = await withFetchSpy(() => applyTrustTransition({ fingerprint: o }, { contactId: 'c13', fingerprint: mutual }, true, deps));
  assert.ok(out.error instanceof TrustRefusedError, 'refused by the tap itself, not by a later line failing');
  assert.equal((out.error as TrustRefusedError).reason, 'not-mutual');
  assert.deepEqual(await listTrustGrants(o), [], 'the grant this tap made is gone from the store');
  assert.equal(store.size, 0, 'nothing was written');
});

// #1177: a GRANT is refused when ANY row of the person is blocked: a colon-form twin row next to the unflagged row the tap names. Nothing is asked or written.
test('M-1177 a person blocked on a TWIN row cannot be trusted through the unflagged row; another person blocked does not stop it; an unreadable book refuses', async () => {
  const colonOf = (fp: string) => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);
  const r1 = rig();
  const { out } = await withFetchSpy(() => applyTrustTransition(owner, peer, true, { ...r1.deps, getBook: async () => [HELD, { fingerprint: colonOf(PEER), blocked: true }] }));
  assert.ok(out.error instanceof TrustRefusedError, 'refused');
  assert.deepEqual(r1.log, ['read'], 'no grant asked, nothing written');
  const r2 = rig();
  await applyTrustTransition(owner, peer, true, { ...r2.deps, getBook: async () => [HELD, { fingerprint: 'cc'.repeat(32), blocked: true }] });
  assert.deepEqual(r2.log, ['read', 'grant', 'update', 'read', 'reconcile'], 'control: another person blocked changes nothing');
  const r3 = rig();
  const o3 = await withFetchSpy(() => applyTrustTransition(owner, peer, true, { ...r3.deps, getBook: async () => { throw new Error('locked'); } }));
  assert.ok(o3.out.error instanceof TrustRefusedError, 'a book that cannot be read refuses the grant');
  assert.deepEqual(r3.log, ['read']);
});

// #1177 (Apollo read point 2): the person check is skipped only for a TEST that injects getContact without getBook. Pin that no production caller passes
// deps at all: every non-test call of applyTrustTransition has exactly 3 top-level arguments (owner, peer, nextTrusted).
test('M-1177 PIN: production callers of applyTrustTransition pass no deps, so the book check always runs', () => {
  const { execFileSync } = require('node:child_process') as typeof import('node:child_process');
  const files = execFileSync('git', ['grep', '-l', 'applyTrustTransition(', '--', 'src', 'app', ':!*.test.ts', ':!*.test.tsx'], { cwd: REPO, encoding: 'utf8' }).trim().split('\n').filter(Boolean);
  let calls = 0;
  for (const f of files) {
    const s = readFileSync(join(REPO, f), 'utf8');
    for (let i = s.indexOf('applyTrustTransition('); i !== -1; i = s.indexOf('applyTrustTransition(', i + 1)) {
      if (/function\s+$/.test(s.slice(Math.max(0, i - 20), i))) continue; // the definition
      let depth = 0, args = 1, j = i + 'applyTrustTransition('.length - 1;
      for (; j < s.length; j++) {
        const ch = s[j];
        if ('([{'.includes(ch)) depth++;
        else if (')]}'.includes(ch)) { depth--; if (depth === 0) break; }
        else if (ch === ',' && depth === 1) args++;
      }
      const trailingComma = /,\s*$/.test(s.slice(i, j));
      calls++;
      assert.equal(args - (trailingComma ? 1 : 0), 3, `${f}: applyTrustTransition call with deps`);
    }
  }
  assert.ok(calls >= 2, `found ${calls} production call(s)`);
});
