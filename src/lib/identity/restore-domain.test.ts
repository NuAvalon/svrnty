// A restore must never write an owner's records under a different passphrase than that owner's existing records.
// The decision is pure and tested here over its whole truth table. The IndexedDB wiring has no runtime harness in this repo, so it is
// pinned by static guards in the same style as blocker-c-failclosed.test.ts; the browser proof with a no-change control is separate.
//   npx tsx --test src/lib/identity/restore-domain.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { STORED_THINGS } from './sealed-stores';
import {
  restoreDomainDecision, restoreDomainPartial, RestoreDomainRefused, isRestoreDomainRefusal, restoreDomainRefusalMessage, RESTORE_DOMAIN_CODE, keyRecordOpens, type RestoreDomainFacts,
} from './restore-domain';

const read = (p: string) => readFileSync(new URL(p, import.meta.url), 'utf8');
const facts = (held: boolean, unlocked: boolean, sessionOpens: boolean, passphraseOpens: boolean): RestoreDomainFacts =>
  ({ held, unlocked, sessionOpens, passphraseOpens });
const B = [false, true];

test('an owner this device has never held always proceeds, on every path (a new owner gets a new domain)', () => {
  for (const unlocked of B) for (const sessionOpens of B) for (const passphraseOpens of B) {
    assert.equal(restoreDomainDecision('keeps-open-session', facts(false, unlocked, sessionOpens, passphraseOpens)), 'proceed');
    assert.equal(restoreDomainDecision('always-derives', facts(false, unlocked, sessionOpens, passphraseOpens)), 'proceed');
  }
});

test('keeps-open-session, session open: only the owner\'s own domain may write', () => {
  for (const passphraseOpens of B) {
    assert.equal(restoreDomainDecision('keeps-open-session', facts(true, true, true, passphraseOpens)), 'proceed');
    // The passphrase opening X is no use here: this path writes under the OPEN session, which is someone else's.
    assert.equal(restoreDomainDecision('keeps-open-session', facts(true, true, false, passphraseOpens)), 'refuse');
  }
});

test('keeps-open-session, locked: the incoming passphrase must open the existing rows', () => {
  for (const sessionOpens of B) {
    assert.equal(restoreDomainDecision('keeps-open-session', facts(true, false, sessionOpens, true)), 'proceed');
    assert.equal(restoreDomainDecision('keeps-open-session', facts(true, false, sessionOpens, false)), 'refuse');
  }
});

test('always-derives: this path re-keys the session from the typed passphrase, so only that passphrase counts', () => {
  for (const unlocked of B) for (const sessionOpens of B) {
    assert.equal(restoreDomainDecision('always-derives', facts(true, unlocked, sessionOpens, true)), 'proceed');
    assert.equal(restoreDomainDecision('always-derives', facts(true, unlocked, sessionOpens, false)), 'refuse');
  }
});

test('the refusal is recognisable without instanceof, and says nothing was changed', () => {
  for (const use of ['keeps-open-session', 'always-derives'] as const) {
    const e = new RestoreDomainRefused(use);
    assert.equal(e.code, 'restore-domain');
    assert.equal(RESTORE_DOMAIN_CODE, 'restore-domain');
    assert.ok(isRestoreDomainRefusal(e));
    assert.match(e.message, /nothing was changed/i);
    assert.match(e.message, /new browser profile/i);
    assert.ok(e.message.endsWith('Your current profile is left as it is.'), 'the remedy line ends with the final sentence, exactly');
  }
  assert.ok(!isRestoreDomainRefusal(new Error('Incorrect passphrase')));
  assert.ok(!isRestoreDomainRefusal(null));
  assert.ok(!isRestoreDomainRefusal({ code: 'other' }));
});

// ---- the sentence a screen shows for a refusal comes from the constants and the refusal's `use`, never from the error's own text (copy ledger row 229a) ----
const LEAD_TEXT = "This device already has this identity, protected by a different passphrase than the one this restore would use. Restoring would hide the contacts already here, so nothing was changed.";
const WAY_TEXT = {
  'keeps-open-session': "Unlock with this device's passphrase first, or restore in a new browser profile. Your current profile is left as it is.",
  'always-derives': "Use this device's current passphrase here instead, or restore in a new browser profile. Your current profile is left as it is.",
} as const;

test('the refusal carries its `use`, and the screen sentence is the lead plus the way forward for that use, byte for byte', () => {
  for (const use of ['keeps-open-session', 'always-derives'] as const) {
    const e = new RestoreDomainRefused(use);
    assert.equal(e.use, use);
    assert.equal(restoreDomainRefusalMessage(e), `${LEAD_TEXT} ${WAY_TEXT[use]}`);
    assert.equal(restoreDomainRefusalMessage(e), e.message, 'the same constants the class builds its own message from');
  }
  assert.notEqual(restoreDomainRefusalMessage(new RestoreDomainRefused('keeps-open-session')), restoreDomainRefusalMessage(new RestoreDomainRefused('always-derives')));
});

test('the screen sentence is chosen by the refusal\'s code and `use` only: a look-alike with hostile text shows the constants, and a missing or invalid `use` gets the lead alone', () => {
  const HOSTILE = 'x"\n\u202E<b>Incorrect encryption password';
  const lookalike = Object.assign(new Error(HOSTILE), { code: RESTORE_DOMAIN_CODE, use: 'always-derives' });
  assert.ok(isRestoreDomainRefusal(lookalike));
  assert.equal(restoreDomainRefusalMessage(lookalike), `${LEAD_TEXT} ${WAY_TEXT['always-derives']}`, 'recognised by code and field, not by class (the paths load through dynamic imports)');
  for (const use of [undefined, null, 'other', 3, {}]) {
    const m = restoreDomainRefusalMessage(Object.assign(new Error(HOSTILE), { code: RESTORE_DOMAIN_CODE, use }));
    assert.equal(m, LEAD_TEXT, `use ${JSON.stringify(use)}`);
    assert.ok(!m.includes('\u202E') && !m.includes('<b>') && !m.includes('Incorrect'), 'no thrower text');
  }
  for (const odd of [null, undefined, 'a string', 42]) assert.equal(restoreDomainRefusalMessage(odd), LEAD_TEXT, `a non-error ${String(odd)} never throws and shows only the constant`);
});

// ---- the tested key opens the identity's own key record, but not everything held (copy ledger row 402): no cause is claimed, and the advice that can't work is gone ----
const PARTIAL_PINS = { typed: [201, '772a7761e6e8'], session: [203, 'ff67c05d1a76'] } as const;
const PARTIAL_WAY_TEXT = 'To restore now, use a new browser profile. Your current profile is left as it is.';
const pin = (t: string) => [Buffer.byteLength(t), createHash('sha256').update(t).digest('hex').slice(0, 12)];

test('row 402: the two sentences are the copy owner\'s bytes, each followed by the one way that works, and the older advice is not in them', () => {
  assert.deepEqual(pin(PARTIAL_WAY_TEXT), [81, '8609caf81c58']);
  for (const [use, partial] of [['keeps-open-session', 'typed'], ['always-derives', 'typed'], ['keeps-open-session', 'session']] as const) {
    const e = new RestoreDomainRefused(use, partial);
    assert.equal(e.partial, partial);
    const m = restoreDomainRefusalMessage(e);
    assert.equal(m, e.message);
    assert.ok(m.endsWith(` ${PARTIAL_WAY_TEXT}`));
    assert.deepEqual(pin(m.slice(0, -PARTIAL_WAY_TEXT.length - 1)), [...PARTIAL_PINS[partial]]);
    assert.doesNotMatch(m, /different passphrase|current passphrase|Unlock with|damaged|corrupt|wrong/i);
  }
});

test('row 402: a missing, unknown or impossible `partial` shows the older sentence, unchanged', () => {
  for (const use of ['keeps-open-session', 'always-derives'] as const) {
    const old = `${LEAD_TEXT} ${WAY_TEXT[use]}`;
    for (const partial of [undefined, null, '', 'other', 'TYPED', true, 1, {}, ['typed']]) assert.equal(restoreDomainRefusalMessage({ code: RESTORE_DOMAIN_CODE, use, partial }), old, JSON.stringify(partial));
  }
  assert.equal(restoreDomainRefusalMessage({ code: RESTORE_DOMAIN_CODE, use: 'always-derives', partial: 'session' }), `${LEAD_TEXT} ${WAY_TEXT['always-derives']}`, 'that path never writes under the session');
  for (const partial of ['typed', 'session']) assert.equal(restoreDomainRefusalMessage({ code: RESTORE_DOMAIN_CODE, partial }), LEAD_TEXT, 'no valid use: the lead alone, as before');
});

test('restoreDomainPartial names the key the path would write under, over its whole truth table', () => {
  for (const unlocked of B) for (const session of B) for (const passphrase of B) {
    assert.equal(restoreDomainPartial('always-derives', unlocked, { session, passphrase }), passphrase ? 'typed' : undefined);
    assert.equal(restoreDomainPartial('keeps-open-session', unlocked, { session, passphrase }), unlocked ? (session ? 'session' : undefined) : (passphrase ? 'typed' : undefined));
  }
});

test('the wording a user is given differs where the way forward differs', () => {
  const open = new RestoreDomainRefused('keeps-open-session').message;
  const derive = new RestoreDomainRefused('always-derives').message;
  assert.notEqual(open, derive);
  assert.match(open, /unlock/i);
  assert.match(derive, /current passphrase/i);
});

// ---- the key check, with real WebCrypto ----------------------------------------------------------------------------------------------
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');
async function aes() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function record(key: CryptoKey, enc_version: unknown = 1) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode('{"k":1}')));
  return { enc_version, iv: b64(iv), ciphertext: b64(ct) };
}

test('keyRecordOpens: true only for the key that wrote the record', async () => {
  const [a, other] = [await aes(), await aes()];
  const r = await record(a);
  assert.equal(await keyRecordOpens(r, a, 1), true);
  assert.equal(await keyRecordOpens(r, other, 1), false, 'a wrong key is a GCM failure, and must read as false');
});

test('keyRecordOpens: every malformed or absent record is false and nothing throws', async () => {
  const a = await aes();
  const good = await record(a);
  for (const bad of [null, undefined, 'x', 7, {}, { ...good, enc_version: 2 }, { ...good, enc_version: undefined }, { ...good, iv: 5 },
    { ...good, ciphertext: null }, { ...good, iv: '!!not base64!!' }, { ...good, ciphertext: '' }, { ...good, iv: '' }]) {
    assert.equal(await keyRecordOpens(bad, a, 1), false, JSON.stringify(bad));
  }
});

test('a tampered ciphertext does not open', async () => {
  const a = await aes();
  const r = await record(a);
  const raw = Buffer.from(r.ciphertext, 'base64');
  raw[0] ^= 1;
  assert.equal(await keyRecordOpens({ ...r, ciphertext: raw.toString('base64') }, a, 1), false);
});

// ---- wiring pins: the guard runs BEFORE any key derivation or write ----------------------------------------------------------------
function before(src: string, a: string, b: string, why: string) {
  const i = src.indexOf(a), j = src.indexOf(b);
  assert.ok(i >= 0, `${a} not found`);
  assert.ok(j >= 0, `${b} not found`);
  assert.ok(i < j, why);
}
const GUARD = 'assertRestoreKeepsOwnerDomain(';

function fnBody(src: string, signature: string): string {
  const start = src.indexOf(signature);
  assert.ok(start >= 0, `${signature} not found`);
  const ends = ['\nexport ', '\n/**'].map((m) => src.indexOf(m, start + 1)).filter((i) => i !== -1);
  return src.slice(start, ends.length ? Math.min(...ends) : src.length);
}

test('vault restore: guard after the fingerprint is derived, before initSessionKey and the import', () => {
  const s = fnBody(read('../../components/recovery/vaultPassphraseRestore.ts'), 'export async function restoreIdentityFromVaultReport');
  before(s, 'reconstructCanonicalIdentityForRestore(', GUARD, 'the guard must use the DERIVED fingerprint, not a claimed one');
  before(s, GUARD, 'initSessionKey(vaultPassphrase)', 'the guard must run before the session key is derived');
  before(s, GUARD, 'importVaultContentsReport(', 'the guard must run before anything is written');
  assert.match(s, /assertRestoreKeepsOwnerDomain\(derivedFp, vaultPassphrase, 'keeps-open-session'\)/);
});

test('seed restore: guard before the unconditional initSessionKey and every write, using the derive-always rule', () => {
  const s = fnBody(read('../../components/recovery/seedVaultRestore.ts'), 'async function restoreSeed');
  before(s, 'reconstructCanonicalIdentityForRestore(', GUARD, 'guard after the fingerprint is derived');
  before(s, GUARD, 'initSessionKey(newPassphrase)', 'guard before the session key is derived');
  before(s, GUARD, 'storeKey(', 'guard before anything is written');
  assert.match(s, /assertRestoreKeepsOwnerDomain\(fingerprint, newPassphrase, 'always-derives'\)/);
});

test('encrypted key-file import: guard before initSessionKey and storeKey', () => {
  const src = read('../../components/SoverentityFrontend.tsx');
  const i = src.indexOf("data.type === 'svrnty-keys'");
  assert.ok(i >= 0);
  const s = src.slice(i, src.indexOf('Raw identity object', i));
  before(s, GUARD, 'initSessionKey(vaultPassphrase)', 'guard before the session key is derived');
  before(s, GUARD, 'storeKey(fp', 'guard before anything is written');
  assert.match(s, /assertRestoreKeepsOwnerDomain\(fp, vaultPassphrase, 'keeps-open-session'\)/);
});

test('plain-backup import: guard right after the identity binds, before the first write', () => {
  const s = fnBody(read('./client-store.ts'), 'export async function importAll');
  before(s, 'assertPlaintextBackupIdentityBinds(backup)', GUARD, 'guard uses the bound fingerprint');
  before(s, GUARD, 'storeIdentity(', 'guard before the first write');
  assert.match(s, /assertRestoreKeepsOwnerDomain\(fingerprint, '', 'keeps-open-session'\)/);
});

test('the gate shows the refusal as itself, never as a wrong passphrase', () => {
  const src = read('../../components/SoverentityFrontend.tsx');
  // The message is chosen by classifyRestoreFailure (by type and code). In EVERY handler that runs a restore, a restore-domain refusal must still be handled
  // BEFORE that call, so it is shown as itself. The file-PICK handler runs no restore and cannot see a refusal, so it is the one call site exempt from this.
  const calls = [...src.matchAll(/classifyRestoreFailure\(err/g)].map((m) => m.index as number);
  assert.ok(calls.length >= 4, `the handlers classify the failure (found ${calls.length} call sites)`);
  let checked = 0;
  for (const at of calls) {
    const before = src.slice(Math.max(0, at - 900), at);
    if (/Picking a file/.test(before)) continue;
    checked++;
    assert.match(before, /isRestoreDomainRefusal\(err\)/, `the call at offset ${at}: a restore-domain refusal must be handled before the failure is classified, so it is never shown as a wrong passphrase`);
  }
  assert.ok(checked >= 3, `the vault restore, the device-password step and the seed restore are each checked (checked ${checked})`);
});

test('the seed-restore handler also shows the refusal as itself', () => {
  const src = read('../../components/SoverentityFrontend.tsx');
  const i = src.indexOf('restoreIdentityFromSeedVault(arrayBuffer');
  assert.ok(i >= 0);
  const s = src.slice(i, src.indexOf('finally', i));
  assert.match(s, /isRestoreDomainRefusal\(/);
});

test('the store helper computes facts without writing and fails closed', () => {
  const s = read('./client-store.ts');
  const heldFn = fnBody(s, 'export async function deviceHoldsOwner');
  const set = fnBody(s, 'async function readHeldSet(');
  // The held set is the ONE definition of what a device holds: the six key stores, the contact rows by owner, the sealed records and the beacon rows (owner-sealed-settings.test.ts holds the last two).
  assert.match(s, /const OWNER_KEY_STORES = \['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth'\];/, 'the six key stores');
  for (const n of ['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth', 'contacts']) assert.equal(STORED_THINGS.find((t) => t.name === n)?.held, 'member', `${n}: the held set looks there`);
  const rows = fnBody(s, 'async function storedRowsOf(');
  assert.match(rows, /txGetByIndex<RowAsStored>\('contacts', 'owner', fingerprint\)/, 'contact rows count as holding the owner');
  assert.doesNotMatch(set + rows + fnBody(s, 'function heldRecordOf('), /txPut|txDelete|initSessionKey|deriveSessionKey/, 'the held set only reads');
  assert.match(heldFn, /\(await readHeldSet\(fingerprint\)\)\.some\(\(r\) => r\.form !== 'legacy' && r\.rowLocal !== true\)/, 'holding = the held set has a member that is not legacy (a legacy-only device is not held)');
  assert.doesNotMatch(heldFn, /txPut|txDelete|decrypt|\.open\(/, 'presence only: no writes, no decryption');
  const opens = fnBody(s, 'export async function sessionOpensOwner');
  assert.match(opens, /if \(!sessionKey\) return false;/, 'a locked session opens nothing');
  assert.match(opens, /return \(await openHeldRecords\(fingerprint, async \(\) => sessionKey\)\)\.every;/, 'the open session opens the SAME held set as the passphrase check');
  assert.doesNotMatch(opens, /txPut|txDelete|initSessionKey/);
  const guard = fnBody(s, 'export async function assertRestoreKeepsOwnerDomain');
  assert.match(guard, /restoreDomainDecision\(/);
  // These two facts ARE the locked-device case. No unit test can see them without an IndexedDB harness; the browser run is the proof.
  assert.match(guard, /bySession = held && sessionKey \? await openHeldRecords\(fingerprint, async \(\) => sessionKey\) : OPENS_NOTHING/);
  assert.match(guard, /byPassphrase = held && passphrase \? await openHeldRecords\(fingerprint, keyPerSalt\(passphrase\)\) : OPENS_NOTHING/);
  // EVERY held key record must open, not just the keys row: a half-finished restore can hold records with no keys row, and a device holding the owner under
  // two passphrases must refuse a restore under either one.
  const every = fnBody(s, 'export async function passphraseOpensEveryHeldKeyRecord');
  const loop = fnBody(s, 'async function openHeldRecords(');
  assert.match(every, /return \(await openHeldRecords\(fingerprint, keyPerSalt\(passphrase\)\)\)\.every;/, 'the passphrase check opens the SAME held set');
  assert.match(fnBody(s, 'function keyPerSalt('), /deriveSessionKey\(passphrase, fromBase64\(salt\)\)/, 'with a key derived from the passphrase, per salt');
  assert.match(fnBody(s, 'function heldRecordOf('), /open: \(k\) => ownerRowOpens\(store, fingerprint, row, k\), attempt: \(k\) => tryOwnerRow\(store, fingerprint, row, k\)/, 'a key record opens through the one row opener: keyRecordOpens, or the owner-bound reader for a recovery kit');
  assert.match(loop, /if \(!\(await opens\(rec\)\)\) \{[\s\S]{0,120}return \{ every: false,/, 'one record that does not open fails the whole check');
  assert.match(loop, /return \{ every: opened > 0,/, 'at least one encrypted record must exist');
  assert.doesNotMatch(every + loop, /txPut|txDelete|initSessionKey/);
  assert.match(guard, /throw new RestoreDomainRefused\(/);
  assert.doesNotMatch(guard, /txPut|txDelete|initSessionKey\(/);
});

test('initSessionKey itself is not the guard: a second identity under another passphrase stays legitimate', () => {
  const s = fnBody(read('./client-store.ts'), 'export async function initSessionKey');
  assert.ok(!s.includes(GUARD));
});
