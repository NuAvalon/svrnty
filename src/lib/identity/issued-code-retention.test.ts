// src/lib/identity/issued-code-retention.test.ts
// What the poll's issued-code map KEEPS and COUNTS, on the REAL loader and the real store (fake IndexedDB), never a hand-made map.
//
// The finding (measured 2026-12-01): loadIssuedCodeMap used to drop every row past its window with its accepted list, so a redelivery after the window found nothing to recognise. Rulings:
//  - a row that holds an accepted joiner (or a released slot) is KEPT, non-outstanding, until acceptUntil + the relay's hold (ONE named constant, shared with the relay's own default);
//  - when the user removes someone their fingerprint leaves EVERY code row and the slot stays USED as a number (`consumed`), so a cap-1 link stays spent and nothing names the person;
//  - every place that asks "is this code used up?" counts accepted + consumed through ONE helper.
// Run: npx tsx --test src/lib/identity/issued-code-retention.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  storeKey,
  recordIssuedGrowCode,
  recordAcceptedJoiner,
  loadIssuedCodeMap,
  alreadyAccepted,
  isCodeOutstanding,
  codeUnderCap,
  issuedCodeSpent,
  releaseAcceptedJoiner,
  pruneIssuedCodes,
  type IssuedCodeMap,
} from './client-store';
import { decryptContactRecord } from './contact-crypto';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';
import { mailboxConfig } from '../relay/mailbox-config';

const DAY = 24 * 60 * 60 * 1000;
const WINDOW = 7 * DAY; // the code's own acceptance window (R1_ACCEPTANCE_WINDOW_MS)
const fp = (): string => bytesToHex(randomBytes(32)); // a canonical 64 lower-hex id; unique per test so the raw map never carries another test's rows
const issuedKey = (owner: string): string => `atrest:codes:${owner}`;

async function withClock<T>(offsetMs: number, f: () => Promise<T>): Promise<T> {
  const real = Date.now;
  Date.now = () => real() + offsetMs;
  try {
    return await f();
  } finally {
    Date.now = real;
  }
}
/** The persisted sealed bag OPENED as JSON. contacts-at-rest means the stored row itself is ciphertext, so the release assertions open it with the test passphrase rather than reading plaintext off the device. */
async function rawSetting(key: string): Promise<{ value?: unknown } | undefined> {
  const dbs = await (indexedDB as unknown as { databases(): Promise<Array<{ name?: string }>> }).databases();
  const name = dbs.map((d) => d.name).find((n) => n === 'svrnty');
  assert.ok(name, 'the client database exists');
  const db: IDBDatabase = await new Promise((res, rej) => { const r = indexedDB.open(name!); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise<{ value?: unknown } | undefined>((res, rej) => { const r = db.transaction('settings', 'readonly').objectStore('settings').get(key); r.onsuccess = () => res(r.result as { value?: unknown } | undefined); r.onerror = () => rej(r.error); });
  } finally {
    db.close();
  }
}
let testKey: CryptoKey | null = null;
async function rawIssued(owner: string): Promise<string> {
  const rec = await rawSetting(issuedKey(owner));
  const sealed = rec?.value as { iv: string; ciphertext: string; enc_version?: number } | undefined;
  if (!sealed) return '';
  if (!testKey) {
    const saltRow = await rawSetting('key_encryption_salt');
    const km = await crypto.subtle.importKey('raw', new TextEncoder().encode('pw-retention-test'), 'PBKDF2', false, ['deriveKey']);
    testKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: Uint8Array.from(Buffer.from(String(saltRow?.value), 'base64')), iterations: 600_000, hash: 'SHA-256' },
      km,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }
  return JSON.stringify(await decryptContactRecord(testKey, 'atrest:codes', owner, sealed));
}
let unlocked = false;
async function unlock(): Promise<void> {
  if (!unlocked) await initSessionKey('pw-retention-test');
  unlocked = true;
}
/** An owner whose own key record opens under this session (the A11/M9 proof every at-rest write requires). */
async function verifiedOwner(): Promise<string> {
  const owner = fp();
  await storeKey(owner, 'private-key-material', 'p');
  return owner;
}

test('K1 (a\') on the REAL loader a redelivery AFTER the window still finds the accepted joiner: the row is kept, non-outstanding, until acceptUntil + the relay hold, then gone', async () => {
  await unlock();
  const owner = await verifiedOwner();
  const joiner = fp();
  await recordIssuedGrowCode(owner, 'KEEP1', 1, 'remote');
  await recordAcceptedJoiner(owner, 'KEEP1', joiner);
  const inWindow = await loadIssuedCodeMap(owner);
  assert.equal(alreadyAccepted(inWindow, owner, 'KEEP1', joiner), true, 'in the window');
  // 8 days on: the window is over, the relay may still hold the envelope
  const later = await withClock(WINDOW + DAY, () => loadIssuedCodeMap(owner));
  assert.equal(alreadyAccepted(later, owner, 'KEEP1', joiner), true, 'after the window the accepted joiner is still known (this was FALSE: the row was pruned)');
  assert.equal(isCodeOutstanding(later, owner, 'KEEP1', Date.now() + WINDOW + DAY), false, 'but the code is NOT outstanding: nothing new is ever accepted from a kept row');
  assert.equal(issuedCodeSpent(later, owner, 'KEEP1'), true);
  // the bound: acceptUntil + the relay hold, read from ONE constant
  const justInside = await withClock(WINDOW + RELAY_ENVELOPE_HOLD_MS - 60_000, () => loadIssuedCodeMap(owner));
  assert.equal(alreadyAccepted(justInside, owner, 'KEEP1', joiner), true, 'still kept a minute before the bound');
  const justPast = await withClock(WINDOW + RELAY_ENVELOPE_HOLD_MS + 60_000, () => loadIssuedCodeMap(owner));
  assert.equal(justPast[owner]?.KEEP1, undefined, 'gone a minute after the bound: the retention is bounded, not forever');
});

test('K2 a row that holds NOBODY is kept past the window too, until acceptUntil + the relay hold, then gone (a reply to a link nobody used must not look like a stranger\'s)', async () => {
  await unlock();
  const owner = await verifiedOwner();
  await recordIssuedGrowCode(owner, 'EMPTY1', 1, 'remote');
  assert.ok((await loadIssuedCodeMap(owner))[owner]?.EMPTY1, 'present in the window');
  const later = await withClock(WINDOW + DAY, () => loadIssuedCodeMap(owner));
  assert.ok(later[owner]?.EMPTY1, 'unused and expired, but the relay may still hold a reply: kept (this was FALSE: the row was pruned at the window)');
  assert.equal(isCodeOutstanding(later, owner, 'EMPTY1', Date.now() + WINDOW + DAY), false, 'and it is NOT outstanding: nothing new is ever accepted from a kept row');
  const justInside = await withClock(WINDOW + RELAY_ENVELOPE_HOLD_MS - 60_000, () => loadIssuedCodeMap(owner));
  assert.ok(justInside[owner]?.EMPTY1, 'still kept a minute before the bound');
  const justPast = await withClock(WINDOW + RELAY_ENVELOPE_HOLD_MS + 60_000, () => loadIssuedCodeMap(owner));
  assert.equal(justPast[owner]?.EMPTY1, undefined, 'gone a minute after the bound: bounded, as before');
});

test('K3 the shared hold: the relay\'s own envelope default and the client retention read the SAME constant, and it is the 30 days the relay holds (the owner\'s rule)', () => {
  assert.equal(RELAY_ENVELOPE_HOLD_MS, 30 * DAY);
  const saved = process.env.RELAY_ENVELOPE_TTL_MS;
  delete process.env.RELAY_ENVELOPE_TTL_MS;
  try {
    assert.equal(mailboxConfig().envelopeTtlMs, RELAY_ENVELOPE_HOLD_MS, 'the relay default IS the constant (one number, two readers)');
    assert.match(readFileSync(join(__dirname, '..', 'relay', 'mailbox-config.ts'), 'utf8'), /intEnv\('RELAY_ENVELOPE_TTL_MS', RELAY_ENVELOPE_HOLD_MS\)/, 'and the relay reads it BY NAME, not a second copy of the number (a raised relay hold changes ONE constant)');
    assert.match(readFileSync(join(__dirname, 'client-store.ts'), 'utf8'), /RELAY_ENVELOPE_HOLD_MS/, 'and so does the client retention');
  } finally {
    if (saved !== undefined) process.env.RELAY_ENVELOPE_TTL_MS = saved;
  }
});

test('K4 the stored shape is read defensively: a legacy row has no consumed (0), and a junk one is clamped to a whole number in range', () => {
  const owner = fp();
  const base = { acceptUntil: Date.now() + DAY, accepted: [] as string[], cap: 3, channel: 'remote' };
  const map = (consumed: unknown): IssuedCodeMap => ({ [owner]: { C: { ...base, ...(consumed === undefined ? {} : { consumed }) } as never } });
  const got = (c: unknown) => (pruneIssuedCodes(map(c), Date.now())[owner]?.C as { consumed?: number } | undefined)?.consumed ?? 0;
  assert.equal(got(undefined), 0, 'legacy');
  assert.equal(got(2), 2);
  assert.equal(got(-5), 0, 'negative');
  assert.equal(got(Number.NaN), 0, 'NaN');
  assert.equal(got('2'), 0, 'a string');
  assert.equal(got(1.9), 1, 'a fraction is floored');
  assert.ok(got(1e9) <= 1000, 'huge is clamped to the same ceiling as a code\'s cap');
});

test('K5 release is OWNER-SCOPED: the fingerprint leaves EVERY code row of the identity that removed them, each place stays USED as a number, and the persisted rows of that identity name nobody who was released; ANOTHER identity on the device is untouched', async () => {
  await unlock();
  const [ownerA, ownerB, a, b] = [await verifiedOwner(), await verifiedOwner(), fp(), fp()];
  await recordIssuedGrowCode(ownerA, 'R-A1', 5, 'remote');
  await recordIssuedGrowCode(ownerA, 'R-A2', 1, 'remote');
  await recordIssuedGrowCode(ownerB, 'R-B1', 5, 'remote');
  for (const [o, c, j] of [[ownerA, 'R-A1', a], [ownerA, 'R-A1', b], [ownerA, 'R-A2', a], [ownerB, 'R-B1', a]] as const) await recordAcceptedJoiner(o, c, j);
  assert.ok((await rawIssued(ownerA)).includes(a), 'control: the person is in the stored row before the release');
  await releaseAcceptedJoiner(ownerA, a);
  const map = await loadIssuedCodeMap(ownerA);
  assert.deepEqual(map[ownerA]['R-A1'].accepted, [b], 'identity A: the person is off the code, the other joiner stays');
  assert.deepEqual(map[ownerA]['R-A2'].accepted, [], 'and off A\'s second code');
  assert.equal((map[ownerA]['R-A1'] as { consumed?: number }).consumed, 1);
  assert.equal((map[ownerA]['R-A2'] as { consumed?: number }).consumed, 1);
  assert.equal(alreadyAccepted(map, ownerA, 'R-A1', a), false);
  const rowsOfA = JSON.stringify(map[ownerA]);
  assert.equal(rowsOfA.includes(a), false, 'nothing in identity A\'s rows names the released person');
  assert.equal(rowsOfA.includes(b), true, 'and still names the one who was not released (the strip is targeted)');
  // ANOTHER identity on the same device: its rows are exactly as they were (accepted AND consumed), so it still recognises the same person's redelivery.
  const mapB = await loadIssuedCodeMap(ownerB);
  assert.deepEqual(mapB[ownerB]['R-B1'].accepted, [a], 'identity B still has the person');
  assert.equal((mapB[ownerB]['R-B1'] as { consumed?: number }).consumed, undefined, 'and its consumed is untouched');
  assert.equal(alreadyAccepted(mapB, ownerB, 'R-B1', a), true);
});

test('K6 a released slot stays USED: a cap-1 link stays spent (the Grow sheet and the oracle agree), and a multi-use link has one fewer place, never one more', async () => {
  await unlock();
  const [owner, a, b] = [await verifiedOwner(), fp(), fp()];
  await recordIssuedGrowCode(owner, 'U-1', 1, 'remote');
  await recordIssuedGrowCode(owner, 'U-3', 3, 'remote');
  await recordAcceptedJoiner(owner, 'U-1', a);
  await recordAcceptedJoiner(owner, 'U-3', a);
  await recordAcceptedJoiner(owner, 'U-3', b);
  const before = await loadIssuedCodeMap(owner);
  assert.deepEqual([issuedCodeSpent(before, owner, 'U-1'), codeUnderCap(before, owner, 'U-1'), codeUnderCap(before, owner, 'U-3')], [true, false, true]);
  await releaseAcceptedJoiner(owner, a);
  const after = await loadIssuedCodeMap(owner);
  assert.equal(issuedCodeSpent(after, owner, 'U-1'), true, 'cap 1 stays SPENT after the release (issuedCodeSpent, used by the Grow sheet)');
  assert.equal(codeUnderCap(after, owner, 'U-1'), false, 'and the oracle agrees: no room');
  assert.equal(codeUnderCap(after, owner, 'U-3'), true, 'cap 3 with b + one released slot still has one place');
  await recordAcceptedJoiner(owner, 'U-3', fp());
  assert.equal(codeUnderCap(await loadIssuedCodeMap(owner), owner, 'U-3'), false, 'and then it is full: 1 accepted + 1 accepted + 1 released = 3');
});

test('K7 release is idempotent and writes nothing for someone who is on no code; a re-issue of a code keeps its released slots', async () => {
  await unlock();
  const [owner, a] = [await verifiedOwner(), fp()];
  await recordIssuedGrowCode(owner, 'I-1', 2, 'remote');
  await recordAcceptedJoiner(owner, 'I-1', a);
  const stranger = fp();
  const before = await rawIssued(owner);
  // count the REAL writes to the issued-code row (a no-op write serialises to the same string, so comparing the string alone cannot see it)
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: { put: (this: IDBObjectStore, v: unknown, k?: IDBValidKey) => IDBRequest } } }).IDBObjectStore.prototype;
  const realPut = proto.put;
  let writes = 0;
  proto.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'settings' && (v as { key?: string } | null)?.key === issuedKey(owner)) writes++;
    return realPut.call(this, v, k);
  };
  try {
    await releaseAcceptedJoiner(owner, stranger);
    assert.equal(writes, 0, 'a fingerprint on no code is NOT written at all (not even a rewrite of the same bytes)');
    assert.equal(await rawIssued(owner), before, 'and the persisted row is unchanged');
    await releaseAcceptedJoiner(owner, a);
    assert.equal(writes, 1, 'releasing someone who is on a code is ONE write');
    await releaseAcceptedJoiner(owner, a);
    assert.equal(writes, 1, 'and releasing the same person again writes nothing');
  } finally {
    proto.put = realPut;
  }
  const once = await rawIssued(owner);
  await releaseAcceptedJoiner(owner, a);
  assert.equal(await rawIssued(owner), once, 'a second release of the same person changes nothing (consumed is not bumped twice)');
  await recordIssuedGrowCode(owner, 'I-1', 2, 'remote'); // re-issue: a fresh window
  const again = (await loadIssuedCodeMap(owner))[owner]['I-1'] as { consumed?: number };
  assert.equal(again.consumed, 1, 'the released slot survives a re-issue (a person cannot be un-counted by re-issuing the link)');
});

// ---- source pins over the shipped tree (src, app and the repo root's own code files, as V5 and W9 do) ----
const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
function shippedCodeFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name === '.next') continue;
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else out.push(full);
    }
  };
  for (const r of ['src', 'app']) walk(join(REPO, r));
  for (const n of readdirSync(REPO)) if (statSync(join(REPO, n)).isFile()) out.push(join(REPO, n));
  return out.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f));
}
const rel = (f: string): string => f.slice(REPO.length + 1);

test('K8 no expression compares a code\'s accepted.length with its cap: "is this code used up?" is answered ONLY through the one helper that adds consumed; a planted comparison is found', () => {
  const re = /\baccepted\b[^;\n]*\.length[^;\n]*(?:>=|<=|>|<|===|!==)[^;\n]*\bcap\b|\bcap\b[^;\n]*(?:>=|<=|>|<|===|!==)[^;\n]*\baccepted\b[^;\n]*\.length/;
  const files = shippedCodeFiles();
  assert.ok(files.some((f) => rel(f) === 'src/lib/identity/client-store.ts') && files.some((f) => rel(f) === 'src/components/GrowSheet.tsx'), 'the scan reaches the store and the Grow sheet');
  assert.ok(files.some((f) => rel(f) === 'middleware.ts'), 'and the repo root\'s own code');
  const hits = (list: Array<[string, string]>): string[] => list.filter(([, t]) => re.test(noComments(t))).map(([f]) => f);
  assert.deepEqual(hits(files.map((f): [string, string] => [rel(f), readFileSync(f, 'utf8')])), [], 'no shipped file compares accepted.length with a cap');
  for (const planted of ['if (e.accepted.length >= cap) return true;', 'const full = cap <= (entry.accepted?.length ?? 0);', 'return (Array.isArray(e.accepted) ? e.accepted.length : 0) >= cap;']) {
    assert.deepEqual(hits([['middleware.ts', `export function x(e: any, cap: number) { ${planted} }`]]), ['middleware.ts'], `control: ${planted}`);
  }
  assert.deepEqual(hits([['planted.ts', 'const used = issuedCodeUsedSlots(e); return used >= cap;']]), [], 'control: going through the helper is NOT flagged');
});

test('K9 a joiner verify result is never read by truthiness alone: the only non-test callers are the seam and the consume loop, and the consume loop narrows with \'replay\' in; a planted third caller (at the root too) is found', () => {
  const callRe = /\bverifyJoinerResponse\s*\(|\bjoiner\??\.verify\s*\(/;
  const files = shippedCodeFiles();
  const callers = files.filter((f) => callRe.test(noComments(readFileSync(f, 'utf8')))).map(rel).sort();
  assert.deepEqual(callers, ['src/lib/sync/consume-mailbox.ts', 'src/lib/sync/live-book-poll.ts', 'src/lib/trust/joiner-response.ts'], 'the definition, the seam that returns it untouched, and the one consumer; any new caller must be reviewed against isPendingJoiner / \'replay\' in');
  const consume = noComments(readFileSync(join(REPO, 'src/lib/sync/consume-mailbox.ts'), 'utf8'));
  const at = consume.indexOf('deps.joiner.verify(');
  assert.ok(at > 0);
  const after = consume.slice(at, at + 2500);
  assert.match(after, /'replay' in pj/, 'the consume loop narrows the result with \'replay\' in before it reads it');
  assert.doesNotMatch(after.slice(0, after.indexOf("'replay' in pj")), /\bif \(pj\)/, 'and no bare truthiness test of the result comes before the narrowing');
  const planted = 'export async function f(blob: string) { if (await verifyJoinerResponse(blob, g, o)) { return 1; } }';
  assert.equal(callRe.test(noComments(planted)), true, 'control: a planted truthiness caller matches the scan, so it would be listed as a third caller and fail the set above');
});
