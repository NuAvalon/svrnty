// src/lib/identity/key-epoch-seal.test.ts: every sealed write carries the device's key epoch, as the context read it at unlock.
// The context reads the settings row `key_epoch` ONCE when it unlocks and keeps it exactly as read (null = the row is absent = epoch 0, every device today).
// Every readwrite of a sealed store puts that row in its compare set, so a write sealed under keys that a re-key has since replaced can never commit. Nothing
// in this change writes the row, so nothing here can refuse a write on a real device; these tests move the row by hand, the way a re-key would.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/key-epoch-seal.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { emptySuppression } from '@/lib/trust/suppression';

const PASS = 'key-epoch-seal-passphrase';
/** The neutral lock-screen line for a key_epoch row that is not exactly {key:'key_epoch', value:n}, byte for byte (it names no identity and does not read as a wrong passphrase). */
const UNLOCK_LINE = "svrnty can't unlock on this device because some of its stored data isn't in a form it can use. This isn't about your passphrase, and nothing was changed.";
const ROOT = join(__dirname, '..', '..', '..');
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peer = (c: string): string => c.repeat(64).slice(0, 64);
const bytes = (from: number, len: number): Uint8Array => Uint8Array.from({ length: len }, (_, i) => (from + i) & 0xff);

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function all<T>(storeName: string): Promise<T[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).getAll(); q.onsuccess = () => res(q.result as T[]); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
const settings = () => all<{ key: string; value: unknown }>('settings');

async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'ke@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}

/** The app creates its object stores on its first open; a raw indexedDB.open() before that would make an EMPTY database. Unlock once, then lock, so the schema exists. */
let schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  return (schemaReady ??= (async () => { store.lockSession(); await store.initSessionKey(PASS); store.lockSession(); })());
}
const rowsSnapshot = async (): Promise<string> => JSON.stringify({ s: (await settings()).sort((a, b) => a.key.localeCompare(b.key)), k: await all('keys'), c: await all('contacts') });

/** A clean unlock with the epoch row ABSENT (the state of every device today). */
async function unlockAbsent(): Promise<void> {
  await ensureSchema();
  store.lockSession();
  await deleteRaw('settings', 'key_epoch');
  await store.initSessionKey(PASS);
}
/** What a re-key would do: another context writes the epoch row while this one is unlocked. */
const moveEpoch = (value = 1) => putRaw('settings', { key: 'key_epoch', value });
const ns = store as unknown as Record<string, unknown>;
const isMoved = (e: unknown): boolean => typeof ns.KeyEpochMoved === 'function' && e instanceof (ns.KeyEpochMoved as new (...a: never[]) => Error);

// ── strict read at unlock ──────────────────────────────────────────────────────────────────────────────────────────────────────
test('E0 a key_epoch row that is not exactly {key, value: safe integer >= 1} makes the unlock REFUSE with the neutral line, changes nothing, and leaves the session locked', { timeout: 120_000 }, async () => {
  const bad: unknown[] = [
    { key: 'key_epoch', value: '1' }, { key: 'key_epoch', value: 0 }, { key: 'key_epoch', value: -1 }, { key: 'key_epoch', value: 1.5 },
    { key: 'key_epoch', value: 2 ** 53 }, { key: 'key_epoch', value: null }, { key: 'key_epoch', value: 1, extra: true }, { key: 'key_epoch' },
  ];
  await ensureSchema();
  for (const row of bad) {
    store.lockSession();
    await putRaw('settings', row);
    const before = await rowsSnapshot();
    let thrown: unknown;
    try { await store.initSessionKey(PASS); } catch (e) { thrown = e; }
    const label = JSON.stringify(row);
    assert.ok(typeof ns.KeyEpochUnreadable === 'function' && thrown instanceof (ns.KeyEpochUnreadable as new (...a: never[]) => Error), `${label}: the unlock throws KeyEpochUnreadable (it was: ${String(thrown)})`);
    assert.equal((thrown as Error).message, UNLOCK_LINE, `${label}: the error's message IS the neutral line`);
    assert.equal(await rowsSnapshot(), before, `${label}: the refused unlock wrote and changed NOTHING (every settings, keys and contacts row is byte-identical)`);
    await assert.rejects(store.storeKey(owner(), 'k', 'p'), /Session locked/, `${label}: the session stays locked`);
  }
});

test('E0b creating an identity against an unusable key_epoch row is refused with the typed error BEFORE anything is written (the screen\'s "nothing was changed" is true)', { timeout: 120_000 }, async () => {
  await ensureSchema();
  store.lockSession();
  await putRaw('settings', { key: 'key_epoch', value: '1' });
  try {
    const { BrowserIdentity } = await import('@/lib/identity/browser-identity');
    const identities = async () => (await all<Record<string, unknown>>('identities')).length;
    const before = JSON.stringify({ s: await rowsSnapshot(), i: await identities(), v: (await all('vaults')).length, p: (await all('pq_keys')).length, sh: (await all('shards')).length });
    let thrown: unknown;
    try { await new BrowserIdentity().generateIdentity({ name: 'Unusable', email: 'unusable@example.com' } as never, { unlockPassphrase: PASS }); } catch (e) { thrown = e; }
    assert.ok(typeof ns.KeyEpochUnreadable === 'function' && thrown instanceof (ns.KeyEpochUnreadable as new (...a: never[]) => Error), `the create throws KeyEpochUnreadable (it threw: ${String(thrown)})`);
    const after = JSON.stringify({ s: await rowsSnapshot(), i: await identities(), v: (await all('vaults')).length, p: (await all('pq_keys')).length, sh: (await all('shards')).length });
    assert.equal(after, before, 'no identity, key, vault, shard or setting was written');
    assert.equal(store.isSessionUnlocked(), false, 'and the session stays locked');
  } finally { await deleteRaw('settings', 'key_epoch'); }
});

test('E1 CONTROL: with no key_epoch row the unlock works and a sealed write commits', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const fp = owner();
  await store.storeKey(fp, 'private-key-material', 'p');
  assert.ok((await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp), 'the key record was written');
});

test('E2 CONTROL: a well-formed key_epoch row is accepted, and a write commits while the row is exactly as the context read it', { timeout: 120_000 }, async () => {
  for (const value of [1, 7, Number.MAX_SAFE_INTEGER]) {
    store.lockSession();
    await putRaw('settings', { key: 'key_epoch', value });
    await store.initSessionKey(PASS);
    const fp = owner();
    await store.storeKey(fp, 'private-key-material', 'p');
    assert.ok((await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp), `epoch ${value}: the write committed`);
  }
  await deleteRaw('settings', 'key_epoch');
});

// ── a write sealed under an epoch that has since moved is REFUSED, one test per writer family ──────────────────────────────────────
test('E3a key stores: storeKey refuses once the epoch has moved and writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  await moveEpoch();
  const fp = owner();
  await assert.rejects(store.storeKey(fp, 'private-key-material', 'p'), isMoved);
  assert.ok(!(await all<{ fingerprint: string }>('keys')).some((r) => r.fingerprint === fp), 'no key record');
  await deleteRaw('settings', 'key_epoch');
});

test('E3b a raw-put sealed writer (the delivery default) refuses once the epoch has moved and writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  await moveEpoch();
  await assert.rejects(store.writeDeliveryDefault(o, { v: 1, value: 'on' } as never), isMoved);
  assert.equal((await settings()).filter((r) => r.key.includes(o)).length, 0, 'no row for this owner');
  await deleteRaw('settings', 'key_epoch');
});

test('E3c an updateSealed writer (the suppression record) refuses once the epoch has moved and writes nothing', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  await moveEpoch();
  await assert.rejects(store.updateSuppressionRecord(o)((held) => {
    const cur = held.state === 'ok' ? held.value : emptySuppression();
    return { write: { ...cur, persons: [...cur.persons, peer('c')] }, result: undefined };
  }), isMoved);
  assert.equal((await settings()).filter((r) => r.key.includes(o)).length, 0, 'no row for this owner');
  await deleteRaw('settings', 'key_epoch');
});

test('E3d a contact write refuses once the epoch has moved (the index-version marker is in its compare set too, and does NOT stand in for the epoch)', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  const k = await keyset('e3d');
  await moveEpoch();
  await assert.rejects(store.addContact(o, { name: 'C', email: '', ...k, trust_level: 'known', metadata: {} } as never), isMoved);
  assert.equal((await all<Record<string, unknown>>('contacts')).filter((c) => c.owner_fingerprint === o).length, 0, 'no contact row');
  await deleteRaw('settings', 'key_epoch');
});

test('E3e a beacon latch write refuses once the epoch has moved: a Block must not look applied', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  const p = store.blockLatchPortsFor(o);
  const pid = await p.pairIdFor(peer('d'));
  await moveEpoch();
  await assert.rejects(p.latch.setLatched(pid, 'local'), isMoved);
  assert.equal((await settings()).filter((r) => r.key.startsWith(`beacon_latch:${o}:`)).length, 0, 'no latch row');
  await deleteRaw('settings', 'key_epoch');
});

test('E3f a gate-claim write throws a TYPED error once the epoch has moved: never "duplicate", never "busy", and no replay row', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  const claims = store.getGateClaimStore(o);
  await moveEpoch();
  let answer: unknown; let thrown: unknown;
  try { answer = await claims.claim({ passId: bytes(0x40, 16), nonce: bytes(0x50, 16), env: 'e-epoch', nowEpoch: 100, keepUntilEpoch: 110 } as never); } catch (e) { thrown = e; }
  assert.equal(answer, undefined, `claim must not ANSWER (it answered ${String(answer)}): a replay row that did not commit must never read as won, duplicate or busy`);
  assert.ok(isMoved(thrown), `claim throws KeyEpochMoved (it threw: ${String(thrown)})`);
  assert.equal((await settings()).filter((r) => r.key.startsWith(`gc:${o}:`)).length, 0, 'no gate-claim row of this owner');
  await deleteRaw('settings', 'key_epoch');
});

test('E4 CONTROL: the same families commit while the epoch row is unchanged since unlock', { timeout: 120_000 }, async () => {
  await unlockAbsent();
  const o = owner();
  await store.writeDeliveryDefault(o, { v: 1, value: 'on' } as never);
  await store.updateSuppressionRecord(o)((held) => {
    const cur = held.state === 'ok' ? held.value : emptySuppression();
    return { write: { ...cur, persons: [...cur.persons, peer('e')] }, result: undefined };
  });
  const p = store.blockLatchPortsFor(o);
  await p.latch.setLatched(await p.pairIdFor(peer('e')), 'local');
  assert.equal(await store.getGateClaimStore(o).claim({ passId: bytes(0x41, 16), nonce: bytes(0x51, 16), env: 'e-ok', nowEpoch: 100, keepUntilEpoch: 110 } as never), 'won');
  assert.ok((await settings()).filter((r) => r.key.includes(o)).length >= 4, 'delivery, suppression, latch and claim rows are there');
});

// ── the context's copy of the row: one setter, one clear; never "unset = absent" ───────────────────────────────────────────────
test('E5 pin: `_keyEpochRow` has ONE setter (beside `_sessionKey` in initSessionKey) and ONE clear (lockSession), and an UNSET epoch throws as locked, never read as absent', () => {
  const s = code('src/lib/identity/client-store.ts');
  assert.equal((s.match(/\b_keyEpochRow\s*=(?!=)/g) ?? []).length, 3, 'the declaration, the one setter and the one clear');
  const beside = s.match(/\b_sessionKey\s*=\s*derived;([\s\S]{0,200}?)\b_keyEpochRow\s*=/);
  assert.ok(beside && !/\bawait\b/.test(beside[1]), 'the setter sits right beside the one place _sessionKey is set (same synchronous step, no await between)');
  assert.match(s, /_keyEpochRow\s*===\s*undefined/, 'an epoch that was never read is detected');
  assert.doesNotMatch(s, /_keyEpochRow\s*\?\?\s*null/, 'and is never turned into "absent"');
});

// ── the transaction helper: one place for readwrite, one place for the sealed compare ────────────────────────────────────────────
test('E6 pin: client-store.ts opens a readwrite transaction in exactly ONE place (rwTx), and nothing writes the key_epoch row in this change', () => {
  const s = code('src/lib/identity/client-store.ts');
  assert.equal((s.match(/'readwrite'/g) ?? []).length, 1, "one 'readwrite' literal in client-store.ts");
  assert.match(s, /function rwTx\(/, 'and it is inside rwTx');
  for (const f of ['src/lib/identity/client-store.ts', 'src/lib/sync/gate-claim-store.ts', 'src/lib/identity/contact-cas.ts', 'src/lib/identity/commit-if-unchanged.ts']) {
    let t = ''; try { t = code(f); } catch { continue; }
    assert.doesNotMatch(t, /\.(put|add)\(\s*\{\s*key:\s*['"]key_epoch['"]/, `${f}: nothing PUTS a key_epoch row in this change (the only writer is the re-key, a later change)`);
  }
});

test('E7 pin: every commitIfUnchanged in client-store.ts goes through sealedCommit (adds the epoch) or plainCommit (a deliberate, named exception)', () => {
  const s = code('src/lib/identity/client-store.ts');
  const calls = (s.match(/\bcommitIfUnchanged\(/g) ?? []).length;
  assert.equal(calls, 3, 'the definition and the two wrapper calls, nothing else');
  assert.match(s, /function sealedCommit\(/);
  assert.match(s, /function plainCommit\(/);
});

// ── the shown line ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('E8 the copy module exports the neutral unlock line byte for byte, and maps the typed error to it and everything else to today\'s line', async () => {
  const mod = (await import('@/lib/identity/key-epoch-copy').catch(() => null)) as null | { KEY_EPOCH_UNREADABLE_COPY: string; unlockFailureLine: (e: unknown) => string };
  assert.ok(mod, 'src/lib/identity/key-epoch-copy.ts exists');
  assert.equal(mod!.KEY_EPOCH_UNREADABLE_COPY, UNLOCK_LINE);
  const T = ns.KeyEpochUnreadable as new () => Error;
  assert.equal(mod!.unlockFailureLine(new T()), UNLOCK_LINE);
  assert.equal(mod!.unlockFailureLine(new Error('anything else')), 'Incorrect passphrase', 'every other failure reads exactly as it does today');
  assert.doesNotMatch(UNLOCK_LINE, /try again|right now|corrupt|tamper|attack/i, 'the words the neutral line must not use');
});

test('E9 pin: the lock screens show the mapped line (not a literal "Incorrect passphrase" for every throw)', () => {
  for (const f of ['app/page.tsx', 'app/msg/page.tsx']) {
    const s = code(f);
    assert.match(s, /unlockFailureLine\(/, `${f}: the unlock catch asks unlockFailureLine`);
  }
  assert.doesNotMatch(code('app/page.tsx'), /setUnlockError\(\s*'Incorrect passphrase'\s*\)/, 'app/page.tsx no longer sets the literal for every throw');
});
