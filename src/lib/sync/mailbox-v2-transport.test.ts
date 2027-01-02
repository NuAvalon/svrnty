// src/lib/sync/mailbox-v2-transport.test.ts
// The v2 CLIENT TRANSPORT, DARK: the owner's v2 mailbox id and auth keypair from the stored root, a poll and an ack signed for it, and the GATE the client
// applies to what it opens (the client is the authority, the relay only a filter). Nothing here is wired to the consume loop or any builder yet, and the flag is off.
//
// What is pinned: the flag is off; the id and keypair come from the stored root (deterministic, absent = null, locked or unreadable THROWS, never "none"); a poll and an ack signed
// here are ACCEPTED by the REAL relay routes and verifier, and a wrong op, wrong id, flipped byte, replay or a dark relay is refused; a dropped mailbox cannot sign and its secrets are
// zeroed; the gate accepts a frame and returns its BODY, refuses every drop reason, decides ONCE per envelope however many seams open it, reads the book fresh for each new envelope (a
// block takes effect at once), counts refusals by reason (numbers only), and treats anything that is not a hybrid package as refused; the replay store never lets a live record repeat
// and fails closed when full; the config has no defaults; no shipped file imports this module yet.
// Run: npx tsx --test src/lib/sync/mailbox-v2-transport.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import 'fake-indexeddb/auto';
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { initSessionKey, lockSession, storeMailboxAuthRoot } from '@/lib/identity/client-store';
import { mailboxRootFromMasterSecret, deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { deriveMailboxIdV2, isMailboxIdV2, generateMailboxAuthKeypair, OWNER_AUTH_V2_HEADER } from '@/lib/relay/mailbox-auth-v2';
import { resetOwnerReplayCache } from '@/lib/relay/owner-replay-cache';
import { resetMailboxStore } from '@/lib/relay/mailbox-store';
import { buildGatedPlaintext, decideGated, type GateDedupeStore } from '@/lib/crypto/gate-frame';
import type { EnvelopeOpener } from './hybrid-dual-read';
import { ClaimSaltStale, type ClaimAnswer, type ClaimArgs, type SettleArgs } from './gate-claim-store';
import { getGateClaimStore } from '@/lib/identity/client-store';
import {
  isMailboxV2Live,
  deriveOwnMailboxV2,
  withOwnMailboxV2,
  epochOf,
  createGateReplayStore,
  createGateSession,
  _createGateSessionWithClockForTests,
  _deriveOwnMailboxV2WithForTests,
  _secretBuffersForTests,
  MAX_ENVELOPE_TTL_MS,
  MIN_EPOCH_MS,
  MAX_EPOCH_MS,
  type V2GateConfig,
} from './mailbox-v2-transport';

const REPO = join(__dirname, '..', '..', '..');
const SRC = 'src/lib/sync/mailbox-v2-transport.ts';
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const PASS = 'v2-transport-test-passphrase';
let n = 0;
const owner = (): string => `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
beforeEach(() => {
  resetMailboxStore();
  resetOwnerReplayCache();
  process.env.RELAY_OWNER_V2_ENABLED = '1';
});

async function rawDb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function seedRoot(fp: string, generation: number, counter: number): Promise<Uint8Array> {
  await initSessionKey(PASS);
  const root = mailboxRootFromMasterSecret(randomBytes(32), generation);
  assert.equal(await storeMailboxAuthRoot(fp, { generation, counter, root }), 'added');
  return root;
}
async function poll(mailboxId: string, headers: Record<string, string>) {
  const { GET } = await import('../../../app/api/relay/queue/route');
  const res = await GET(new Request(`http://r.test/api/relay/queue?mailbox_id=${encodeURIComponent(mailboxId)}`, { headers }));
  return { status: res.status, body: await res.json() };
}
async function ack(mailboxId: string, envelopeIds: string[], headers: Record<string, string>) {
  const { POST } = await import('../../../app/api/relay/ack/route');
  const res = await POST(new Request('http://r.test/api/relay/ack', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ mailbox_id: mailboxId, envelope_ids: envelopeIds }) }));
  return { status: res.status, body: await res.json() };
}

test('V0 the flag is OFF: isMailboxV2Live() is false, and nothing but a test can turn it on', () => {
  assert.equal(isMailboxV2Live(), false);
  const code = noComments(readFileSync(join(REPO, SRC), 'utf8'));
  assert.match(code, /export function isMailboxV2Live\(\): boolean \{\s*return isKnowLive\(\);\s*\}/, 'Know\'s one switch and nothing else (know-live.test.ts holds what turns it on)');
});

test('V1 the id and keypair come from the STORED root: deterministic; absent is null; locked or an unreadable record THROWS (never "none")', async () => {
  const fp = owner();
  await initSessionKey(PASS);
  assert.equal(await deriveOwnMailboxV2(fp), null, 'no root stored: null');
  const root = await seedRoot(fp, 2, 5);
  const a = await deriveOwnMailboxV2(fp);
  const b = await deriveOwnMailboxV2(fp);
  assert.ok(a && b);
  const expected = deriveMailboxIdV2(deriveMailboxAuthKeypairV2(root, 5));
  assert.equal(a.mailboxId, expected, 'the id of (root, the STORED counter 5), not counter 0');
  assert.notEqual(a.mailboxId, deriveMailboxIdV2(deriveMailboxAuthKeypairV2(root, 0)), 'control: another counter is another id');
  assert.ok(isMailboxIdV2(a.mailboxId));
  assert.equal(b.mailboxId, a.mailboxId, 'deterministic');
  assert.deepEqual([a.generation, a.counter], [2, 5]);
  a.drop(); b.drop();
  // an unreadable record: a row that exists without enc_version
  const bad = owner();
  const db = await rawDb();
  await new Promise<void>((res, rej) => { const t = db.transaction('mailbox_auth', 'readwrite'); t.objectStore('mailbox_auth').put({ fingerprint: bad, junk: 1 }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  await assert.rejects(deriveOwnMailboxV2(bad), /malformed|refusing/i, 'an unreadable record is an error, never "no mailbox"');
  lockSession();
  await assert.rejects(deriveOwnMailboxV2(fp), /locked|refusing/i, 'locked: no read');
});

test('V2 INTEROP: a poll and an ack signed here are ACCEPTED by the REAL relay routes and verifier; a wrong op, a wrong id, a flipped byte, a replay and a dark relay are refused', async () => {
  const fp = owner();
  await seedRoot(fp, 0, 0);
  const own = (await deriveOwnMailboxV2(fp))!;
  const NOW = Date.now();
  const p = await own.signPoll(NOW);
  assert.deepEqual(Object.keys(p), [OWNER_AUTH_V2_HEADER], 'one header, nothing else');
  assert.deepEqual(await poll(own.mailboxId, p), { status: 200, body: [] }, 'an empty mailbox polls as []');
  assert.equal((await ack(own.mailboxId, ['e1'], await own.signAck(['e1'], NOW))).status, 200, 'the ack is accepted');
  // refusals (each on a fresh signature, so the replay claim does not hide the reason)
  assert.equal((await ack(own.mailboxId, ['e1'], await own.signPoll(NOW))).status, 401, 'a POLL signature does not authorise an ACK');
  assert.equal((await poll(own.mailboxId, await own.signAck(['e1'], NOW))).status, 401, 'an ACK signature does not authorise a POLL');
  assert.equal((await ack(own.mailboxId, ['e2'], await own.signAck(['e1'], NOW))).status, 401, 'an ack signed for ids [e1] does not authorise [e2]');
  const stranger = generateMailboxAuthKeypair();
  assert.equal((await poll(deriveMailboxIdV2(stranger), await own.signPoll(NOW))).status, 401, 'a signature for ANOTHER id is refused');
  const good = await own.signPoll(NOW);
  const raw = Buffer.from(good[OWNER_AUTH_V2_HEADER], 'base64url');
  raw[raw.length - 5] ^= 0x01;
  assert.equal((await poll(own.mailboxId, { [OWNER_AUTH_V2_HEADER]: raw.toString('base64url') })).status, 401, 'one flipped byte of the post-quantum signature');
  const once = await own.signPoll(NOW);
  assert.equal((await poll(own.mailboxId, once)).status, 200);
  assert.equal((await poll(own.mailboxId, once)).status, 401, 'the same header twice: the relay claimed the nonce');
  assert.equal((await poll(own.mailboxId, await own.signPoll(NOW - 10 * 60 * 1000))).status, 401, 'a stale timestamp');
  process.env.RELAY_OWNER_V2_ENABLED = '0';
  assert.equal((await poll(own.mailboxId, await own.signPoll(Date.now()))).status, 401, 'a relay with the v2 flag off refuses even a valid signature (it stays dark)');
  own.drop();
});

test('V3 a dropped mailbox cannot sign, and its secret key bytes are ZEROED (read through the test hook, not a source pin)', async () => {
  const fp = owner();
  await seedRoot(fp, 0, 1);
  const own = (await deriveOwnMailboxV2(fp))!;
  await own.signPoll(Date.now());
  const [ed, dsa] = _secretBuffersForTests(own);
  assert.equal(ed.some((x) => x !== 0) && dsa.some((x) => x !== 0), true, 'control: the buffers hold a secret before the drop');
  own.drop();
  assert.equal(ed.every((x) => x === 0), true, 'ed25519 secret zeroed');
  assert.equal(dsa.every((x) => x === 0), true, 'ML-DSA secret zeroed');
  await assert.rejects(own.signPoll(Date.now()), /dropped/i);
  await assert.rejects(own.signAck(['e1'], Date.now()), /dropped/i);
  own.drop(); // idempotent
});

test('V3b withOwnMailboxV2 ZEROES in a finally: after a normal cycle AND after one that throws; it returns the cycle\'s value; no root means the cycle never runs (null)', async () => {
  const fp = owner();
  await seedRoot(fp, 0, 2);
  let held: Uint8Array[] = [];
  const out = await withOwnMailboxV2(fp, async (own) => { held = _secretBuffersForTests(own); await own.signPoll(Date.now()); return 'value'; });
  assert.equal(out, 'value');
  assert.equal(held.every((b) => b.every((x) => x === 0)), true, 'zeroed after a normal cycle');
  held = [];
  await assert.rejects(withOwnMailboxV2(fp, async (own) => { held = _secretBuffersForTests(own); throw new Error('cycle failed'); }), /cycle failed/);
  assert.equal(held.length, 2);
  assert.equal(held.every((b) => b.every((x) => x === 0)), true, 'zeroed after a cycle that THROWS');
  let ran = false;
  assert.equal(await withOwnMailboxV2(owner(), async () => { ran = true; return 1; }), null, 'no stored root: null');
  assert.equal(ran, false, 'and the cycle did not run');
});

test('V3c (C-4) the secrets are zeroed when the derivation THROWS: a throwing keypair derive leaves the loaded root zeroed; a throwing id derive leaves the root AND both keypair buffers zeroed; control: success hands back live keys', async () => {
  const fp = owner();
  await seedRoot(fp, 0, 3);
  let rootSeen: Uint8Array | null = null;
  await assert.rejects(_deriveOwnMailboxV2WithForTests(fp, { deriveKeypair: (root) => { rootSeen = root; throw new Error('keypair boom'); }, deriveId: deriveMailboxIdV2 }), /keypair boom/);
  assert.ok(rootSeen !== null && (rootSeen as Uint8Array).length === 32, 'the derive saw the loaded root');
  assert.equal((rootSeen as unknown as Uint8Array).every((x) => x === 0), true, 'the loaded root is zeroed although the derive threw');
  let kp: ReturnType<typeof deriveMailboxAuthKeypairV2> | null = null;
  let root2: Uint8Array | null = null;
  await assert.rejects(_deriveOwnMailboxV2WithForTests(fp, {
    deriveKeypair: (root, counter) => { root2 = root; kp = deriveMailboxAuthKeypairV2(root, counter); return kp; },
    deriveId: () => { throw new Error('id boom'); },
  }), /id boom/);
  assert.ok(kp !== null && root2 !== null);
  const k = kp as unknown as ReturnType<typeof deriveMailboxAuthKeypairV2>;
  assert.equal(k.edSecretKey.length > 0 && k.dsaSecretKey.length > 0, true);
  assert.equal(k.edSecretKey.every((x) => x === 0), true, 'ed25519 secret zeroed although the id derive threw');
  assert.equal(k.dsaSecretKey.every((x) => x === 0), true, 'ML-DSA secret zeroed although the id derive threw');
  assert.equal((root2 as unknown as Uint8Array).every((x) => x === 0), true, 'and the root');
  const own = (await _deriveOwnMailboxV2WithForTests(fp, { deriveKeypair: deriveMailboxAuthKeypairV2, deriveId: deriveMailboxIdV2 }))!;
  assert.equal(_secretBuffersForTests(own).every((b) => b.some((x) => x !== 0)), true, 'control: a successful derive returns a mailbox whose keys are LIVE (the zeroing is only on failure)');
  own.drop();
});

// ---- the gate ----
const MB = deriveMailboxIdV2(generateMailboxAuthKeypair());
const CFG: V2GateConfig = { epochMs: 1000, envelopeTtlMs: 3000 };
const NOW_MS = 100_500; // epochOf(NOW_MS, 1000) === 100
const PASS_BYTES = randomBytes(32);
const PASS_ID = randomBytes(16);
const book = (entries: Array<{ passId: string; pass: Uint8Array }> = [{ passId: bytesToHex(PASS_ID), pass: PASS_BYTES }]) => async () => entries;
const frame = (body: string, epoch = 100, nonce = randomBytes(16), pass = PASS_BYTES, passId = PASS_ID): Uint8Array => buildGatedPlaintext(pass, passId, MB, epoch, nonce, new TextEncoder().encode(body));
let seq = 0;
const pkg = () => ({ v: 1 as const, alg: 'x', mailbox_fp: 'a'.repeat(64), epk: `epk${++seq}`, kem_ct: 'AA', nonce: `n${seq}`, ct: 'AA' });
const blobOf = (p: ReturnType<typeof pkg>): string => JSON.stringify(p);
const opens = (bytes: Uint8Array | null): EnvelopeOpener => async () => bytes;
const session = (b = book(), dedupe = createGateReplayStore()) => _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: b, dedupe }, () => NOW_MS);
const decode = (u: Uint8Array | null): string | null => (u === null ? null : new TextDecoder().decode(u));

test('G1 a frame that passes the gate returns its BODY (not the frame); every refusal is a null with its own reason, counted by reason (numbers only)', async () => {
  const s = session();
  const p1 = pkg();
  assert.equal(decode(await s.wrap(opens(frame('hello')))(p1)), 'hello', 'the body, frame stripped');
  assert.deepEqual(s.verdictOf(blobOf(p1)), { kind: 'accepted' }, 'an accepted envelope is ACCEPTED: null would mean the gate never saw it');
  const cases: Array<[string, Uint8Array | null, string]> = [
    ['no frame', new Uint8Array(0), 'no-frame'],
    ['short frame', new Uint8Array(10).fill(1), 'short-frame'],
    ['unknown pass', frame('x', 100, randomBytes(16), PASS_BYTES, randomBytes(16)), 'unknown-pass'],
    ['wrong mac', (() => { const f = frame('x'); f[f.length - 1] ^= 1; return f; })(), 'no-match'],
    ['epoch too old', frame('x', 50), 'epoch-window'],
    ['epoch too far ahead', frame('x', 102), 'epoch-window'],
    ['not opened (the opener says null: not for us)', null, 'not-opened'],
  ];
  const seen: Record<string, number> = {};
  for (const [name, bytes, reason] of cases) {
    const p = pkg();
    assert.equal(await s.wrap(opens(bytes))(p), null, name);
    assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'policy', reason, ...(reason === 'epoch-window' ? { passId: bytesToHex(PASS_ID) } : {}) }, `${name}: only a date outside the window says whose letter it is`);
    seen[reason] = (seen[reason] ?? 0) + 1;
  }
  assert.deepEqual(s.takeCounts(), seen, 'counts by reason, numbers only');
  assert.deepEqual(s.takeCounts(), {}, 'taking the counts clears them');
});

test('G2 DECIDED ONCE per envelope: several seams opening the same package get the same answer, and the replay claim is made once (the 2nd seam is not "duplicate")', async () => {
  const s = session();
  const p = pkg();
  const f = frame('same');
  const seamA = s.wrap(opens(f));
  const seamB = s.wrap(opens(f));
  assert.equal(decode(await seamA(p)), 'same');
  assert.equal(decode(await seamB(p)), 'same', 'a second seam over the SAME envelope still gets the body');
  assert.equal(decode(await seamA(p)), 'same');
  // a DIFFERENT envelope carrying the same frame is the replay
  const p2 = pkg();
  assert.equal(await s.wrap(opens(f))(p2), null);
  assert.deepEqual(s.verdictOf(blobOf(p2)), { kind: 'policy', reason: 'duplicate' });
  assert.deepEqual(s.takeCounts(), { duplicate: 1 }, 'one refusal counted, not three');
});

test('G3 a BLOCKED sender is dropped even when the relay delivers it, at once: the book is read fresh for each new envelope; the relay\'s own filter is not trusted', async () => {
  let entries = [{ passId: bytesToHex(PASS_ID), pass: PASS_BYTES }];
  const s = session(async () => entries);
  assert.equal(decode(await s.wrap(opens(frame('before')))(pkg())), 'before');
  entries = []; // the owner blocks them: their pass leaves the book
  const p = pkg();
  assert.equal(await s.wrap(opens(frame('after')))(p), null, 'the next envelope under that pass is refused');
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'policy', reason: 'unknown-pass' });
});

test('G4 verdictOf: anything that is not a hybrid package is refused as not-hybrid (a classical or garbage blob on a v2 mailbox), and counted once per ask', () => {
  const s = session();
  const policy = (reason: string) => ({ kind: 'policy', reason });
  assert.deepEqual(s.verdictOf('-----BEGIN PGP MESSAGE-----\nabc'), policy('not-hybrid'), 'a classical blob on a v2 mailbox: refused, there is NO classical fallback');
  assert.deepEqual(s.verdictOf('not json'), policy('not-hybrid'));
  assert.deepEqual(s.verdictOf(JSON.stringify({ v: 2 })), policy('not-hybrid'));
  assert.deepEqual(s.takeCounts(), { 'not-hybrid': 3 });
  assert.equal(s.verdictOf(blobOf(pkg())), null, 'a package nobody opened yet: nothing decided, nothing refused');
});

test('G5 the replay store: a key is new once; a live record refuses a repeat; an expired record is free again; expired records are pruned; a FULL store refuses (fails closed) instead of forgetting', () => {
  const st = createGateReplayStore();
  assert.equal(st.claim('k1', 100, 104), true);
  assert.equal(st.claim('k1', 100, 104), false, 'live: refused');
  assert.equal(st.claim('k1', 103, 107), false, 'still live at 103 (kept until 104)');
  assert.equal(st.claim('k1', 104, 108), true, 'expired at 104: new again');
  const small = createGateReplayStore(3);
  assert.equal(small.claim('a', 10, 20), true);
  assert.equal(small.claim('b', 10, 20), true);
  assert.equal(small.claim('c', 10, 20), true);
  assert.throws(() => small.claim('d', 10, 20), /full/i, 'full of LIVE records: THROW (a fault: the envelope is not acked and is retried), never false (false reads as "duplicate" = acked = a legitimate message lost)');
  assert.equal(small.claim('a', 10, 20), false, 'nothing was evicted: a live key still refuses its repeat (false is only ever a REAL duplicate)');
  assert.equal(small.claim('b', 10, 20), false);
  assert.equal(small.claim('c', 10, 20), false);
  assert.equal(small.claim('d', 20, 30), true, 'once they expire the room is back');
});

test('G6 the config has NO defaults and is STRICT: whole positive numbers inside stated bounds; the epoch comes from ONE function of the real clock (epochOf); nothing else computes it', () => {
  const ok = { mailboxId: MB, config: CFG, book: book(), dedupe: createGateReplayStore() };
  assert.doesNotThrow(() => createGateSession(ok));
  assert.equal(epochOf(100_500, 1000), 100);
  assert.equal(epochOf(99_999, 1000), 99);
  assert.equal(MAX_ENVELOPE_TTL_MS, 30 * 24 * 60 * 60 * 1000, 'the stated bound: 30 days (the relay default is 7)');
  assert.ok(MIN_EPOCH_MS >= 1000 && MAX_EPOCH_MS <= 31 * 24 * 60 * 60 * 1000);
  const withCfg = (c: unknown) => ({ ...ok, config: c });
  for (const bad of [
    undefined, null, {}, { epochMs: 1000 }, { envelopeTtlMs: 3000 },
    { ...CFG, epochMs: 0 }, { ...CFG, epochMs: -1 }, { ...CFG, epochMs: NaN }, { ...CFG, epochMs: 1000.5 }, { ...CFG, epochMs: MIN_EPOCH_MS - 1 }, { ...CFG, epochMs: MAX_EPOCH_MS + 1 },
    { ...CFG, envelopeTtlMs: 0 }, { ...CFG, envelopeTtlMs: 3000.5 }, { ...CFG, envelopeTtlMs: MAX_ENVELOPE_TTL_MS + 1 }, { ...CFG, envelopeTtlMs: '3000' },
  ]) assert.throws(() => createGateSession(withCfg(bad) as never), /./, JSON.stringify(bad));
  for (const bad of [{ ...ok, mailboxId: 'mbx_' + 'a'.repeat(64) }, { ...ok, book: undefined }, { ...ok, dedupe: undefined }]) assert.throws(() => createGateSession(bad as never), /./);
  const code = noComments(readFileSync(join(REPO, SRC), 'utf8'));
  assert.equal((code.match(/Date\.now\(\)/g) ?? []).length, 1, 'the real clock is read in exactly ONE place');
  assert.doesNotMatch(code, /nowEpoch\s*:\s*\(\)/, 'no clock function in the config');
});

test('G7 a LOCAL FAULT is never a policy drop: an unreadable book, a replay store that throws, an opener that throws => verdict FAULT (not acked, retried next cycle), nothing claimed, not counted as a refusal; the next cycle with a good book ACCEPTS the same envelope; a null from the opener is "not for us"', async () => {
  const f = frame('keep me');
  const p = pkg();
  const boom = () => { throw new Error('book unreadable'); };
  const s1 = session(async () => boom());
  assert.equal(await s1.wrap(opens(f))(p), null, 'the seam sees "not opened" (makeHybridOpener swallows a throw)');
  assert.deepEqual(s1.verdictOf(blobOf(p)), { kind: 'fault', cause: 'book' }, 'but the verdict says FAULT');
  const claims: string[] = [];
  const s2 = session(book(), { claim: (k: string) => { claims.push(k); throw new Error('store down'); } });
  const p2 = pkg();
  assert.equal(await s2.wrap(opens(f))(p2), null);
  assert.deepEqual(s2.verdictOf(blobOf(p2)), { kind: 'fault', cause: 'dedupe' });
  const s3 = session();
  const p3 = pkg();
  assert.equal(await s3.wrap(async () => { throw new Error('secrets not derivable'); })(p3), null);
  assert.deepEqual(s3.verdictOf(blobOf(p3)), { kind: 'fault', cause: 'opener' });
  for (const s of [s1, s2, s3]) assert.deepEqual(s.takeCounts(), {}, 'a fault is not counted as a policy drop');
  // the next cycle (a fresh session, a good book): the SAME envelope is accepted, because a fault claimed nothing and decided nothing
  const dedupe = createGateReplayStore();
  const s4 = session(book(), dedupe);
  assert.equal(decode(await s4.wrap(opens(f))(p)), 'keep me');
  assert.deepEqual(s4.verdictOf(blobOf(p)), { kind: 'accepted' });
  // a null from the opener is "not for us": a policy drop
  const p5 = pkg();
  assert.equal(await session().wrap(opens(null))(p5), null);
});

test('G8 (C-2) a throw from the gate that is neither the book nor the claim is cause \'gate\', not \'book\' (reached with a book entry whose passId getter throws: decideGated fails after the book was read fine); a book that RESOLVES a non-array stays \'book\'; a throwing book stays \'book\'; a claim throw stays \'dedupe\'; none is counted as a policy drop', async () => {
  const f = frame('x');
  const pg = pkg();
  const hostile = session(async () => [{ get passId(): string { throw new Error('entry unreadable'); }, pass: PASS_BYTES }] as never);
  assert.equal(await hostile.wrap(opens(f))(pg), null);
  assert.deepEqual(hostile.verdictOf(blobOf(pg)), { kind: 'fault', cause: 'gate' }, 'decideGated threw, the book read fine and the claim was never reached: the gate failed');
  const pn = pkg();
  const notArray = session((async () => ({})) as never);
  assert.equal(await notArray.wrap(opens(f))(pn), null);
  assert.deepEqual(notArray.verdictOf(blobOf(pn)), { kind: 'fault', cause: 'book' }, 'a book that is not an array is a BOOK fault (uncapped), not a capped gate fault');
  const pb = pkg();
  const throwing = session(async () => { throw new Error('book unreadable'); });
  assert.equal(await throwing.wrap(opens(f))(pb), null);
  assert.deepEqual(throwing.verdictOf(blobOf(pb)), { kind: 'fault', cause: 'book' });
  const pd = pkg();
  const claimThrows = session(book(), { claim: () => { throw new Error('store down'); } });
  assert.equal(await claimThrows.wrap(opens(f))(pd), null);
  assert.deepEqual(claimThrows.verdictOf(blobOf(pd)), { kind: 'fault', cause: 'dedupe' });
  for (const s of [hostile, notArray, throwing, claimThrows]) assert.deepEqual(s.takeCounts(), {}, 'a fault is not a counted refusal');
});

test('G10 (C-2, the clock) a device clock that gives no whole epoch (negative, NaN, Infinity) is a LOCAL fault, cause \'clock\': read ONCE per decision BEFORE anything is opened, nothing opened or claimed, not counted, not memoized; the SAME session accepts the same envelope once the clock is right', async () => {
  let t = -1;
  let reads = 0;
  const store = createGateReplayStore();
  const s = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), dedupe: store }, () => { reads++; return t; });
  const f = frame('after the clock is fixed');
  const p = pkg();
  let opened = 0;
  const open: EnvelopeOpener = async () => { opened++; return f; };
  for (const bad of [-1, Number.NaN, Number.POSITIVE_INFINITY, -5_000]) {
    t = bad;
    reads = 0;
    assert.equal(await s.wrap(open)(p), null, `now()=${bad}: nothing accepted`);
    assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'fault', cause: 'clock' }, `now()=${bad}: a clock fault, never an attributable one`);
    assert.equal(reads, 1, 'the clock is read once for this decision');
    assert.equal(opened, 0, 'read BEFORE opening: the opener never ran');
  }
  assert.deepEqual(s.takeCounts(), {}, 'a clock fault is not a counted refusal');
  t = NOW_MS;
  assert.equal(decode(await s.wrap(open)(p)), 'after the clock is fixed', 'the clock is right: the SAME envelope on the SAME session is accepted (a clock fault decided nothing)');
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'accepted' });
  assert.equal(opened, 1);
});

test('G12 a ClaimSaltStale (the persisted replay store\'s salt changed under a claim) is a FAULT: verdict {fault, dedupe}, never a policy drop or a duplicate, not counted as a refusal', async () => {
  const f = frame('keep me');
  const p = pkg();
  const stale = session(book(), { claim: () => { throw new ClaimSaltStale(); } });
  assert.equal(await stale.wrap(opens(f))(p), null, 'the seam sees "not opened": the envelope is not delivered');
  const verdict = stale.verdictOf(blobOf(p));
  assert.deepEqual(verdict, { kind: 'fault', cause: 'dedupe' }, 'a FAULT: held and retried, never acked');
  assert.notEqual(verdict?.kind, 'policy', 'never mapped to a policy reason such as duplicate');
  assert.deepEqual(stale.takeCounts(), {}, 'and not a counted refusal');
});

test('G9 (C-3 through a session) a FULL replay store loses NOTHING: the envelope that finds no room is a FAULT (dedupe: not acked, not counted as a duplicate), a real repeat is still a duplicate, and once a record expires the SAME envelope is accepted', async () => {
  let t = 100_500; // epoch 100
  const store = createGateReplayStore(1);
  const s = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), dedupe: store }, () => t);
  const a = frame('a', 98); // kept until epoch 98 + 3 + 1 = 102
  const b = frame('b', 100); // admissible until epoch 103
  const pa = pkg();
  assert.equal(decode(await s.wrap(opens(a))(pa)), 'a', 'A takes the only slot');
  const pb = pkg();
  assert.equal(await s.wrap(opens(b))(pb), null);
  assert.deepEqual(s.verdictOf(blobOf(pb)), { kind: 'fault', cause: 'dedupe' }, 'no room is a FAULT: the envelope stays in the mailbox');
  const pa2 = pkg();
  assert.equal(await s.wrap(opens(a))(pa2), null);
  assert.deepEqual(s.verdictOf(blobOf(pa2)), { kind: 'policy', reason: 'duplicate' }, 'control: a REAL repeat of A is still a duplicate');
  assert.deepEqual(s.takeCounts(), { duplicate: 1 }, 'only the real repeat is counted');
  t = 102_500; // epoch 102: A has expired, B is still inside its window
  const next = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), dedupe: store }, () => t);
  assert.equal(decode(await next.wrap(opens(b))(pb)), 'b', 'the next cycle accepts the SAME envelope: nothing was lost');
});

test('G11 the verdict says WHICH: an accepted blob is {kind:\'accepted\'}, a refused one its policy reason, a local fault its cause, and null ONLY for a blob the session never decided; accepted and unseen are never counted as refusals', async () => {
  const s = session();
  const acc = pkg();
  assert.equal(decode(await s.wrap(opens(frame('fine')))(acc)), 'fine');
  const ref = pkg();
  assert.equal(await s.wrap(opens(frame('x', 50)))(ref), null);
  const unseen = pkg();
  const bad = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: async () => { throw new Error('book down'); }, dedupe: createGateReplayStore() }, () => NOW_MS);
  const flt = pkg();
  assert.equal(await bad.wrap(opens(frame('x')))(flt), null);
  assert.deepEqual(s.verdictOf(blobOf(acc)), { kind: 'accepted' });
  assert.deepEqual(s.verdictOf(blobOf(ref)), { kind: 'policy', reason: 'epoch-window', passId: bytesToHex(PASS_ID) });
  assert.deepEqual(bad.verdictOf(blobOf(flt)), { kind: 'fault', cause: 'book' });
  assert.equal(s.verdictOf(blobOf(unseen)), null, 'never decided: unseen');
  assert.deepEqual(s.takeCounts(), { 'epoch-window': 1 }, 'only the refusal was counted');
});

test('G10b a THROWING clock is a local fault \'clock\' like a negative one (never attributable, never memoized): the same session accepts the same envelope once the clock works', async () => {
  let broken = true;
  const s = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), dedupe: createGateReplayStore() }, () => {
    if (broken) throw new Error('the clock exploded');
    return NOW_MS;
  });
  const f = frame('after the clock works');
  const p = pkg();
  let opened = 0;
  const open: EnvelopeOpener = async () => (opened++, f);
  assert.equal(await s.wrap(open)(p), null);
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'fault', cause: 'clock' });
  assert.equal(opened, 0, 'read before opening: the opener never ran');
  broken = false;
  assert.equal(decode(await s.wrap(open)(p)), 'after the clock works');
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'accepted' });
});

/** The repo root's OWN code files (not its folders): middleware.ts ships, next.config.ts and the other configs build the app. */
function rootCodeFiles(): string[] {
  return readdirSync(REPO).map((n) => join(REPO, n)).filter((f) => statSync(f).isFile() && /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f));
}
function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}
test('V4 the v2 transport has SEVEN shipped importers (the one source of the gate\'s times, live-gate.ts, for the switch and the check of those times; the main screen, only to ask whether the switch is on; the joiner\'s Accept since M1j and the giver\'s set since M3, both for the mailbox id only), the poll builder (live-book-poll.ts), since 4d-1 the v2 send planner (v2-send-plan.ts: it takes the receive side\'s own epochOf and checkConfig so a sender and a receiver cannot disagree) and, since 4d-2, the route helper (v2-send-route.ts), and the live flag is still a constant false: nothing else reaches it, and it is dark twice over (flag + an explicit gate config)', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  const importers = files
    .filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.(test|fixtures)\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith(SRC)) // *.fixtures.* = test code, V4b holds that
    .filter((f) => /mailbox-v2-transport/.test(readFileSync(f, 'utf8')))
    .map((f) => f.slice(REPO.length + 1));
  // FLIPPED by 4d-1 (was ONE importer, the builder): the planner is the second, and it is pure and called by nothing yet. FLIPPED AGAIN by 4d-2: the site-facing route helper is the third (it asks isMailboxV2Live and names V2GateConfig)
  // CHANGED by M1j: the joiner's Accept (joiner-accept-real.ts) is a fourth importer; it takes ONLY withOwnMailboxV2, for the mailbox id, behind the constant-false isPassExchangeLive.
  // CHANGED by M3: the giver's set events (giver-set-again.ts) are the fifth; they take ONLY deriveOwnMailboxV2, for the mailbox id, behind the same constant false.
  // CHANGED with the Gate in the backup: the main screen is the sixth. After a restore it asks isMailboxV2Live, so the owner is told when the mailbox key did not come back. It may take that one question and nothing else: no id, no key.
  // CHANGED with the one source of the gate's times (live-gate.ts), the seventh: it asks the switch and checks the times it gives. No id, no key.
  assert.match(readFileSync(join(REPO, 'src/lib/sync/live-gate.ts'), 'utf8'), /^import \{ checkConfig, isMailboxV2Live, type V2GateConfig \} from '\.\/mailbox-v2-transport';$/m);
  const screen = readFileSync(join(REPO, 'src/components/SoverentityFrontend.tsx'), 'utf8');
  assert.deepEqual(screen.split('\n').filter((l) => /mailbox-v2-transport/.test(l)).map((l) => l.trim()), Array(2).fill("const { isMailboxV2Live } = await import('@/lib/sync/mailbox-v2-transport');"), 'the main screen takes only the switch: for a backup with its password, and for the words with a file');
  const at = ['await restoreIdentityFromVaultReport(', 'await restoreIdentityFromSeedVault('].map((x) => screen.indexOf(x)).sort((a, b) => a - b);
  const loads = [screen.indexOf("await import('@/lib/sync/mailbox-v2-transport')"), screen.lastIndexOf("await import('@/lib/sync/mailbox-v2-transport')")];
  assert.ok(loads[0] > 0 && at[0] > loads[0] && loads[1] > at[0] && at[1] > loads[1], 'each is loaded before its restore writes, so a failed load cannot make a stored restore look failed');
  assert.match(readFileSync(join(REPO, 'src/lib/trust/giver-set-again.ts'), 'utf8'), /^import \{ deriveOwnMailboxV2 \} from '@\/lib\/sync\/mailbox-v2-transport';$/m);
  assert.deepEqual(importers, ['src/components/SoverentityFrontend.tsx', 'src/lib/sync/live-book-poll.ts', 'src/lib/sync/live-gate.ts', 'src/lib/sync/v2-send-plan.ts', 'src/lib/sync/v2-send-route.ts', 'src/lib/trust/giver-set-again.ts', 'src/lib/trust/joiner-accept-real.ts'], 'SEVEN importers (live-gate.ts for the gate\'s times, the main screen for the switch, the joiner\'s Accept since M1j, the giver\'s set since M3): the builder, behind the flag, the pure send planner (4d-1) and the route helper the send sites use (4d-2)');
});

test('V4b a *.fixtures file is TEST code: no shipped file names one, so the import lists above and in v2-send-route.test.ts may leave it out (a planted import is found: control)', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  files.push(...rootCodeFiles());
  const code = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f));
  const isTestCode = (f: string): boolean => /\.(test|fixtures)\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f);
  const names = (t: string): boolean => /['"`][^'"`\n]*\.fixtures(?:\.[cm]?[jt]sx?)?['"`]/.test(noComments(t)); // any string that names one: static, side-effect, lazy import or require
  assert.ok(code.some((f) => f.endsWith('/roll-frame.fixtures.ts')), 'the scan sees the fixtures file');
  assert.deepEqual(code.filter((f) => !isTestCode(f) && names(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1)), [], 'a shipped file names a fixtures file');
  for (const planted of ["import { x } from './a.fixtures';", "import './a.fixtures.ts';", "await import('@/lib/a.fixtures')", 'require("./a.fixtures.js")']) assert.equal(names(planted), true, `control: ${planted}`);
  assert.equal(names("// from './a.fixtures'"), false, 'control: a comment is not an import');
});

test('V5 the test hooks of this module (_secretBuffersForTests, _createGateSessionWithClockForTests, _deriveOwnMailboxV2WithForTests) are referenced by TEST files only, and the builder\'s own hook (_buildConsumeDepsV2WithForTests) only inside live-book-poll.ts; the scan can see a hit (planted control)', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  files.push(...rootCodeFiles()); // the repo root's own code (middleware.ts ships; next.config.ts and the configs build the app): a walk of src and app alone never reaches them
  assert.ok(files.some((f) => f.endsWith('/middleware.ts')) && files.some((f) => f.endsWith('/next.config.ts')), 'the scan reaches the repo root\'s own code files');
  const re = /_secretBuffersForTests|_createGateSessionWithClockForTests|_deriveOwnMailboxV2WithForTests/;
  const reBuilder = /_buildConsumeDepsV2WithForTests/;
  const isTest = (f: string) => /\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f);
  const hits = (list: Array<[string, string]>, rx: RegExp, allow: (f: string) => boolean) => list.filter(([f, t]) => !isTest(f) && !allow(f) && rx.test(noComments(t))).map(([f]) => f);
  const read = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f)).map((f): [string, string] => [f, readFileSync(f, 'utf8')]);
  assert.ok(read.length > 500, 'the scan saw the tree');
  assert.deepEqual(hits(read, re, (f) => f.endsWith(SRC)), [], 'no shipped file references a transport test hook');
  assert.deepEqual(hits(read, reBuilder, (f) => f.endsWith('src/lib/sync/live-book-poll.ts')), [], 'no shipped file but the builder itself references the builder hook');
  assert.deepEqual(hits([['planted/shipped.ts', 'import { _deriveOwnMailboxV2WithForTests } from "x";']], re, () => false), ['planted/shipped.ts'], 'control: a shipped file that names a hook IS found');
  assert.deepEqual(hits([['planted/b.ts', 'x(_buildConsumeDepsV2WithForTests)']], reBuilder, () => false), ['planted/b.ts'], 'control: the builder hook is found too');
  assert.deepEqual(hits([['middleware.ts', 'import { _createGateSessionWithClockForTests } from "@/lib/sync/mailbox-v2-transport";']], re, (f) => f.endsWith(SRC)), ['middleware.ts'], 'control: a middleware.ts at the root that names the gate hook IS found (that hook can replace the whole gate decision)');
  assert.deepEqual(hits([['planted/commented.ts', '// _secretBuffersForTests is for tests']], re, () => false), [], 'control: a comment is not a reference');
});

test('V6 the SHIPPED session path never passes a gate function: createGateSession calls makeSession with the clock ONLY, and the one other call (the test hook) is the only one with a third argument; a planted shipped call that passes a gate, or a third caller, is found', () => {
  // The hook can REPLACE decideGated, the whole blocked-sender decision, so the shipped path must be provably unable to pass one.
  const shippedOk = (t: string): boolean => {
    const code = noComments(t);
    const exact = /export function createGateSession\(a: SessionArgs\): GateSession \{\s*return makeSession\(a, \(\) => Date\.now\(\)\);\s*\}/.test(code);
    const calls = (code.match(/\bmakeSession\(/g) ?? []).length - 1; // minus the definition
    const hookOnly = /export function _createGateSessionWithClockForTests\(a: SessionArgs, now: \(\) => number, gate\?: typeof decideGated\): GateSession \{\s*return makeSession\(a, now, gate\);\s*\}/.test(code);
    return exact && hookOnly && calls === 2;
  };
  const real = readFileSync(join(REPO, SRC), 'utf8');
  assert.equal(shippedOk(real), true, 'the shipped path passes the clock only; the hook is the only call with a gate');
  assert.equal(shippedOk(real.replace('return makeSession(a, () => Date.now());', 'return makeSession(a, () => Date.now(), decideGated);')), false, 'control: the shipped path passing a gate is found');
  assert.equal(shippedOk(real.replace('return makeSession(a, () => Date.now());', 'return makeSession(a, () => Date.now(), undefined);')), false, 'control: even an explicit undefined is found (the text must be exactly the clock only)');
  assert.equal(shippedOk(real + '\nexport function other(a: SessionArgs) { return makeSession(a, () => 0, decideGated); }\n'), false, 'control: a third caller is found');
});

test('V7 a session from the SHIPPED createGateSession refuses exactly what decideGated refuses (unknown pass, wrong mailbox, outside the epoch window, a replay) and accepts what it accepts: the shipped path decides with the real gate, not a stand-in', async () => {
  const nowEpoch = epochOf(Date.now(), CFG.epochMs);
  const other = deriveMailboxIdV2(generateMailboxAuthKeypair());
  const direct = (plaintext: Uint8Array, entries = [{ passId: bytesToHex(PASS_ID), pass: PASS_BYTES }], dedupe = createGateReplayStore()) =>
    decideGated({ plaintext, mailboxId: MB, nowEpoch, epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: entries, dedupe });
  const cases: Array<[string, Uint8Array, Array<{ passId: string; pass: Uint8Array }>]> = [
    ['an unknown pass', frame('x', nowEpoch), []],
    ['a frame made for ANOTHER mailbox', buildGatedPlaintext(PASS_BYTES, PASS_ID, other, nowEpoch, randomBytes(16), new TextEncoder().encode('x')), [{ passId: bytesToHex(PASS_ID), pass: PASS_BYTES }]],
    ['an epoch far outside the window', frame('x', nowEpoch - 100), [{ passId: bytesToHex(PASS_ID), pass: PASS_BYTES }]],
  ];
  for (const [why, plaintext, entries] of cases) {
    const d = direct(plaintext, entries);
    assert.equal(d.accept, false, `${why}: control, the real gate refuses it`);
    const s = createGateSession({ mailboxId: MB, config: CFG, book: book(entries), dedupe: createGateReplayStore() });
    const p = pkg();
    assert.equal(await s.wrap(opens(plaintext))(p), null, why);
    assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'policy', reason: (d as { reason: string }).reason, ...('passId' in d ? { passId: d.passId } : {}) }, `${why}: the same reason the gate gives, and the same pass where it names one`);
  }
  // a replay: the same frame twice through ONE session's store is a duplicate, exactly as the gate says on a shared store
  const f = frame('once', nowEpoch);
  const shared = createGateReplayStore();
  assert.equal(direct(f, undefined, shared).accept, true, 'control: the gate accepts a fresh frame');
  const dup = direct(f, undefined, shared) as { accept: false; reason: string };
  assert.deepEqual([dup.accept, dup.reason], [false, 'duplicate']);
  const s = createGateSession({ mailboxId: MB, config: CFG, book: book(), dedupe: createGateReplayStore() });
  const p1 = pkg();
  const p2 = pkg();
  assert.equal(decode(await s.wrap(opens(f))(p1)), 'once', 'the shipped session accepts what the gate accepts');
  assert.equal(await s.wrap(opens(f))(p2), null);
  assert.deepEqual(s.verdictOf(blobOf(p2)), { kind: 'policy', reason: 'duplicate' }, 'and the replay is the gate\'s duplicate');
});

// ---- the PERSISTED replay store behind the gate: decideGated is untouched; its last check is the replay claim, so the session hands it a RECORDING dedupe (one per envelope, a tentative yes) and,
// only when the gate then ACCEPTS, awaits the persisted claim and maps it. The env of a claim is the applied-envelope id, bound by the consume side per blob: with none bound the session fails CLOSED.

type PClaim = Parameters<NonNullable<Parameters<typeof _createGateSessionWithClockForTests>[0]['persisted']>['claim']>[0];
function fakePersisted(answer: ClaimAnswer | Error = 'won') {
  const claims: ClaimArgs[] = [];
  const settles: SettleArgs[] = [];
  let settleFails = false;
  return {
    claims,
    settles,
    failSettle: (on: boolean) => { settleFails = on; },
    claim: async (a: PClaim): Promise<ClaimAnswer> => { claims.push(a as ClaimArgs); if (answer instanceof Error) throw answer; return answer; },
    settle: async (a: SettleArgs): Promise<void> => { if (settleFails) throw new Error('idb is down'); settles.push(a); },
  };
}
const psession = (p: ReturnType<typeof fakePersisted>, b = book()) => _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: b, persisted: p } as never, () => NOW_MS);
const envFor = (i: number): string => `${'e'.repeat(63)}${i.toString(16)}.${'0'.repeat(63)}${i.toString(16)}`;
const bound = (s: ReturnType<typeof psession>, p: ReturnType<typeof pkg>, i = 1): void => (s as unknown as { bind(blob: string, env: string): void }).bind(blobOf(p), envFor(i));

test('E1 persisted: a claim WON is accepted and returns the BODY; the persisted claim gets the pass id, the message nonce, the bound env and the SAME epochs the in-memory store is asked for', async () => {
  const seen: Array<[string, number, number]> = [];
  const spy = { claim: (k: string, n: number, u: number): boolean => { seen.push([k, n, u]); return true; } };
  const nonce = randomBytes(16);
  const f = frame('hello', 100, nonce);
  assert.equal(decode(await session(book(), spy).wrap(opens(f))(pkg())), 'hello'); // what the gate asks of the in-memory store
  const pf = fakePersisted('won');
  const s = psession(pf);
  const p = pkg();
  bound(s, p);
  assert.equal(decode(await s.wrap(opens(f))(p)), 'hello');
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'accepted' });
  assert.equal(pf.claims.length, 1);
  const c = pf.claims[0];
  assert.deepEqual([bytesToHex(c.passId), bytesToHex(c.nonce)], [bytesToHex(PASS_ID), bytesToHex(nonce)]);
  assert.equal(c.env, envFor(1));
  assert.deepEqual([`${bytesToHex(c.passId)}.${bytesToHex(c.nonce)}`, c.nowEpoch, c.keepUntilEpoch], seen[0], 'the key and the epochs are exactly what the gate asks of the in-memory store');
});

test('E2 persisted: a DUPLICATE is a policy drop (acked, counted), exactly as the in-memory store; PASS-FULL says whose letter it is, so it can wait under the bound; BUSY and a THROWN claim (a stale salt, a locked store) are FAULTS: held, not acked, never a refusal', async () => {
  for (const [answer, expected] of [['duplicate', { kind: 'policy', reason: 'duplicate' }], ['pass-full', { kind: 'policy', reason: 'pass-full', passId: bytesToHex(PASS_ID) }], ['busy', { kind: 'fault', cause: 'dedupe' }], [new ClaimSaltStale(), { kind: 'fault', cause: 'dedupe' }], [new Error('the replay store is locked'), { kind: 'fault', cause: 'dedupe' }]] as const) {
    const s = psession(fakePersisted(answer as ClaimAnswer | Error));
    const p = pkg();
    bound(s, p);
    assert.equal(await s.wrap(opens(frame('x')))(p), null, String(answer));
    assert.deepEqual(s.verdictOf(blobOf(p)), expected, String(answer));
  }
});

test('E3 persisted: with NO env bound the session fails CLOSED (a fault, the persisted claim is never asked): it never invents an env', async () => {
  const pf = fakePersisted('won');
  const s = psession(pf);
  const p = pkg();
  assert.equal(await s.wrap(opens(frame('x')))(p), null);
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'fault', cause: 'gate' });
  assert.equal(pf.claims.length, 0);
});

test('E4 persisted: ONE recording dedupe PER ENVELOPE: two different envelopes in one cycle reach the persisted claim with two different keys, and an envelope the gate refuses never reaches it', async () => {
  const pf = fakePersisted('won');
  const s = psession(pf);
  const [p1, p2, p3] = [pkg(), pkg(), pkg()];
  bound(s, p1, 1); bound(s, p2, 2); bound(s, p3, 3);
  const n1 = randomBytes(16);
  const n2 = randomBytes(16);
  assert.equal(decode(await s.wrap(opens(frame('a', 100, n1)))(p1)), 'a');
  assert.equal(decode(await s.wrap(opens(frame('b', 100, n2)))(p2)), 'b');
  assert.equal(await s.wrap(opens(frame('old', 50)))(p3), null, 'an envelope outside the epoch window is refused by the gate');
  assert.equal(pf.claims.length, 2, 'the refused envelope never reached the persisted claim');
  assert.notEqual(bytesToHex(pf.claims[0].nonce), bytesToHex(pf.claims[1].nonce));
  assert.deepEqual([pf.claims[0].env, pf.claims[1].env], [envFor(1), envFor(2)], 'each envelope carried its OWN env');
});

test('E5 persisted: settle(blob) settles ONLY what this session claimed, once, with the claim\'s own pass id, nonce, env and epoch; a settle that FAILS rejects (the caller must not ack)', async () => {
  const pf = fakePersisted('won');
  const s = psession(pf);
  const g = s as unknown as { settle(blob: string): Promise<void> };
  const p = pkg();
  const other = pkg();
  bound(s, p);
  await s.wrap(opens(frame('x')))(p);
  await g.settle(blobOf(other)); // never claimed here
  assert.equal(pf.settles.length, 0, 'a blob this session did not claim is not settled');
  await g.settle(blobOf(p));
  assert.equal(pf.settles.length, 1);
  assert.deepEqual([bytesToHex(pf.settles[0].passId), bytesToHex(pf.settles[0].nonce), pf.settles[0].env, pf.settles[0].nowEpoch], [bytesToHex(pf.claims[0].passId), bytesToHex(pf.claims[0].nonce), pf.claims[0].env, pf.claims[0].nowEpoch]);
  await g.settle(blobOf(p));
  assert.equal(pf.settles.length, 1, 'a second settle of the same blob is a no-op');
  const q = pkg();
  bound(s, q, 2);
  await s.wrap(opens(frame('y')))(q);
  pf.failSettle(true);
  await assert.rejects(g.settle(blobOf(q)), /idb is down/, 'a failing settle is not swallowed');
});

test('E6 persisted: the in-memory path is what it was: no persisted store means the sync dedupe decides, bind and settle are no-ops, and a session needs exactly ONE of the two', async () => {
  const s = session();
  const p = pkg();
  (s as unknown as { bind(b: string, e: string): void }).bind(blobOf(p), envFor(1));
  assert.equal(decode(await s.wrap(opens(frame('x')))(p)), 'x');
  await (s as unknown as { settle(b: string): Promise<void> }).settle(blobOf(p));
  const base = { mailboxId: MB, config: CFG, book: book() };
  assert.throws(() => _createGateSessionWithClockForTests(base as never, () => NOW_MS), /replay store/, 'neither');
  assert.throws(() => _createGateSessionWithClockForTests({ ...base, dedupe: createGateReplayStore(), persisted: fakePersisted() } as never, () => NOW_MS), /one|both|ambig/i, 'both');
  assert.throws(() => _createGateSessionWithClockForTests({ ...base, persisted: { claim: 1 } } as never, () => NOW_MS), /replay store/, 'a persisted store without claim and settle');
});

test('E7 persisted, the REAL store: the same sealed frame under TWO relay ids claims ONE key: the second env is BUSY while the first row is pending and DUPLICATE once it is settled, never won', async () => {
  await initSessionKey(PASS);
  const fp = owner();
  const real = getGateClaimStore(fp);
  const nonce = randomBytes(16);
  const f = frame('once', 100, nonce);
  const mk = () => _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), persisted: real } as never, () => NOW_MS);
  const [p1, p2, p3] = [pkg(), pkg(), pkg()]; // the same frame, three deposits with three relay ids
  const s1 = mk();
  (s1 as unknown as { bind(b: string, e: string): void }).bind(blobOf(p1), envFor(1));
  assert.equal(decode(await s1.wrap(opens(f))(p1)), 'once', 'the first deposit wins');
  const s2 = mk();
  (s2 as unknown as { bind(b: string, e: string): void }).bind(blobOf(p2), envFor(2));
  assert.equal(await s2.wrap(opens(f))(p2), null);
  assert.deepEqual(s2.verdictOf(blobOf(p2)), { kind: 'fault', cause: 'dedupe' }, 'a re-deposit while the first row is pending is BUSY: held, not acked');
  await (s1 as unknown as { settle(b: string): Promise<void> }).settle(blobOf(p1));
  const s3 = mk();
  (s3 as unknown as { bind(b: string, e: string): void }).bind(blobOf(p3), envFor(3));
  assert.equal(await s3.wrap(opens(f))(p3), null);
  assert.deepEqual(s3.verdictOf(blobOf(p3)), { kind: 'policy', reason: 'duplicate' }, 'once the first is settled a re-deposit is DUPLICATE: acked, never applied');
  lockSession();
});

test('E8 persisted: two copies of the SAME blob in one session are ONE decision (the session memoises per package): ONE persisted claim, both copies get the body, ONE settle; the second copy is not BUSY against the first', async () => {
  const pf = fakePersisted('won');
  const s = psession(pf);
  const p = pkg();
  bound(s, p);
  const open = opens(frame('twice'));
  assert.equal(decode(await s.wrap(open)(p)), 'twice');
  assert.equal(decode(await s.wrap(open)(p)), 'twice', 'the second copy gets the same answer');
  assert.equal(pf.claims.length, 1, 'one persisted claim for the one package');
  const g = s as unknown as { settle(blob: string): Promise<void> };
  await g.settle(blobOf(p));
  await g.settle(blobOf(p));
  assert.equal(pf.settles.length, 1, 'and one settle');
});

test('E9 persisted: the recorded key is PARSED strictly, exactly two lower-case hex parts of 16 bytes each, else the session fails CLOSED (a gate fault: held, the persisted claim never asked); a key that does not parse is never claimed under garbage bytes', async () => {
  const hex32 = (h: string): string => h.repeat(16);
  // A stand-in gate that accepts and records the key it is told, so the FORMAT of the recorded key is under the test's control (the real gate's format is pinned by E1).
  const gateWith = (key: string) => ((g: { dedupe: GateDedupeStore }) => {
    g.dedupe.claim(key, 5, 9);
    return { accept: true as const, passId: '', body: new Uint8Array([7]) };
  }) as unknown as Parameters<typeof _createGateSessionWithClockForTests>[2];
  const run = async (key: string) => {
    const pf = fakePersisted('won');
    const s = _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), persisted: pf } as never, () => NOW_MS, gateWith(key));
    const p = pkg();
    bound(s, p);
    const out = await s.wrap(opens(frame('x')))(p);
    return { out, pf, verdict: s.verdictOf(blobOf(p)) };
  };
  const ok = await run(`${hex32('ab')}.${hex32('cd')}`);
  assert.deepEqual(ok.out && Array.from(ok.out), [7], 'control: a well-formed key is claimed');
  assert.deepEqual([bytesToHex(ok.pf.claims[0].passId), bytesToHex(ok.pf.claims[0].nonce)], [hex32('ab'), hex32('cd')]);
  const bad: Array<[string, string]> = [
    ['a third part', `${hex32('ab')}.${hex32('cd')}.${hex32('ef')}`],
    ['one part only', hex32('ab')],
    ['an odd length', `${hex32('ab')}a.${hex32('cd')}`],
    ['non-hex bytes', `${hex32('zz').slice(0, 32)}.${hex32('cd')}`],
    ['upper-case hex', `${hex32('AB')}.${hex32('cd')}`],
    ['15 bytes, not 16', `${hex32('ab').slice(0, 30)}.${hex32('cd')}`],
    ['an empty part', `.${hex32('cd')}`],
  ];
  for (const [why, key] of bad) {
    const r = await run(key);
    assert.equal(r.out, null, why);
    assert.deepEqual(r.verdict, { kind: 'fault', cause: 'gate' }, why);
    assert.equal(r.pf.claims.length, 0, `${why}: the persisted claim is never asked`);
  }
});

// ---- a letter that only one tab at a time may apply: a tab that can't take it leaves it BEFORE the replay claim ----

type Takes = ReadonlyMap<string, () => boolean>;
const tsession = (persisted: unknown, takes?: Takes) => _createGateSessionWithClockForTests({ mailboxId: MB, config: CFG, book: book(), persisted, ...(takes ? { takes } : {}) } as never, () => NOW_MS);
const cell = (x = 1): string => JSON.stringify({ type: 'cell-test', x });

test('L1 a tab that can\'t take a type leaves the letter, and the replay claim is never asked: "no", a throw, and anything that is not exactly true', async () => {
  const no: Array<[string, () => boolean]> = [
    ['false', () => false],
    ['a throw', () => { throw new Error('no lock manager'); }],
    ['undefined', () => undefined as never],
    ['1', () => 1 as never],
    ['a promise', () => Promise.resolve(true) as never],
  ];
  for (const [why, ask] of no) {
    const pf = fakePersisted('won');
    const s = tsession(pf, new Map([['cell-test', ask]]));
    const p = pkg();
    bound(s, p);
    assert.equal(await s.wrap(opens(frame(cell())))(p), null, why);
    assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'left' }, why);
    assert.equal(pf.claims.length, 0, `${why}: nothing was claimed`);
    await (s as unknown as { settle(b: string): Promise<void> }).settle(blobOf(p));
    assert.equal(pf.settles.length, 0, `${why}: and there is nothing to settle`);
    assert.deepEqual(s.takeCounts(), {}, `${why}: it is no refusal`);
    assert.equal(s.passOf(blobOf(p)), null, why);
  }
  const pf = fakePersisted('won');
  const s = tsession(pf, new Map([['cell-test', () => true]]));
  const p = pkg();
  bound(s, p);
  assert.equal(decode(await s.wrap(opens(frame(cell())))(p)), cell(), 'control: with a yes it is claimed and opened');
  assert.equal(pf.claims.length, 1);
});

test('L2 the question is told nothing about the letter', async () => {
  const seen: number[] = [];
  const ask = function (...a: unknown[]) { seen.push(a.length); return true; } as () => boolean;
  const s = tsession(fakePersisted('won'), new Map([['cell-test', ask]]));
  const p = pkg();
  bound(s, p);
  await s.wrap(opens(frame(cell())))(p);
  assert.deepEqual(seen, [0]);
});

test('L3 only a registered type is asked about: every other body is claimed as before, in a tab that takes nothing', async () => {
  let asked = 0;
  const takes: Takes = new Map([['cell-test', () => { asked++; return false; }]]);
  for (const body of [JSON.stringify({ type: 'svrnty-note-v1' }), JSON.stringify({ type: 'cell-test-2' }), JSON.stringify({ type: ['cell-test'] }), JSON.stringify({ x: 'cell-test' }), JSON.stringify([cell()]), 'null', 'not json', '']) {
    const pf = fakePersisted('won');
    const s = tsession(pf, takes);
    const p = pkg();
    bound(s, p);
    assert.equal(decode(await s.wrap(opens(frame(body)))(p)), body, body);
    assert.equal(pf.claims.length, 1, body);
  }
  assert.equal(asked, 0);
});

test('L4 a letter the gate refuses is refused, whatever this tab takes: the question comes after the gate', async () => {
  let asked = 0;
  const pf = fakePersisted('won');
  const s = tsession(pf, new Map([['cell-test', () => { asked++; return false; }]]));
  const p = pkg();
  bound(s, p);
  assert.equal(await s.wrap(opens(frame(cell(), 50)))(p), null);
  assert.deepEqual(s.verdictOf(blobOf(p)), { kind: 'policy', reason: 'epoch-window', passId: bytesToHex(PASS_ID) });
  assert.deepEqual([asked, pf.claims.length], [0, 0]);
});

test('L5 a session that may leave letters needs the persisted store: with the in-memory one the gate has claimed before the question', () => {
  const base = { mailboxId: MB, config: CFG, book: book() };
  const takes: Takes = new Map([['cell-test', () => true]]);
  assert.throws(() => _createGateSessionWithClockForTests({ ...base, dedupe: createGateReplayStore(), takes }, () => NOW_MS), /persisted replay store/);
  assert.doesNotThrow(() => _createGateSessionWithClockForTests({ ...base, dedupe: createGateReplayStore(), takes: new Map() }, () => NOW_MS), 'control: nothing to leave');
});

test('L6 two tabs, the REAL store: the tab without the lock leaves the letter, and the tab with it wins the claim at once; without the question it would be busy', async () => {
  await initSessionKey(PASS);
  const real = getGateClaimStore(owner());
  const run = async (takes: Takes | undefined, f: Uint8Array, p: ReturnType<typeof pkg>) => {
    const s = tsession(real, takes);
    bound(s, p);
    const body = decode(await s.wrap(opens(f))(p));
    return { body, verdict: s.verdictOf(blobOf(p)) };
  };
  const [f, p] = [frame(cell(1)), pkg()];
  assert.deepEqual(await run(new Map([['cell-test', () => false]]), f, p), { body: null, verdict: { kind: 'left' } });
  assert.deepEqual(await run(new Map([['cell-test', () => true]]), f, p), { body: cell(1), verdict: { kind: 'accepted' } });
  const [g, q] = [frame(cell(2)), pkg()];
  assert.equal((await run(undefined, g, q)).body, cell(2), 'control: a tab that doesn\'t ask takes the claim');
  assert.deepEqual((await run(new Map([['cell-test', () => true]]), g, q)).verdict, { kind: 'fault', cause: 'dedupe' }, 'control: and the tab that could apply it waits');
  lockSession();
});

test('L7 whether this tab takes what it left is answered by the same questions, now: the two never say different things', async () => {
  let here: () => boolean = () => false;
  const s = tsession(fakePersisted('won'), new Map([['cell-test', () => here()]]));
  const answers: Array<[string, () => boolean, boolean]> = [['no', () => false, false], ['yes', () => true, true], ['a throw', () => { throw new Error('no lock manager'); }, false], ['1', () => 1 as never, false], ['no again', () => false, false]];
  for (const [why, ask, yes] of answers) {
    here = ask;
    const p = pkg();
    bound(s, p);
    const body = await s.wrap(opens(frame(cell())))(p);
    assert.deepEqual([s.takesLeft(), body !== null], [yes, yes], why);
  }
  assert.equal(tsession(fakePersisted('won')).takesLeft(), false, 'a session that leaves nothing');
  assert.equal(session().takesLeft(), false, 'nor one with the in-memory store');
});
