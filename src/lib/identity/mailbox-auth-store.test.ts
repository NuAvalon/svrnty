// src/lib/identity/mailbox-auth-store.test.ts
// The mailbox root at rest, and the mint wiring. The identity store has NO runtime IndexedDB test in
// this loop, so most of these are STATIC guards that read the real source; they say what the code IS, not what a browser ran. The real-browser
// upgrade is e2e/mailbox-auth-upgrade.spec.ts. The helper (mailbox-auth-mint.ts) is pure and IS tested at runtime here.
//
// What is pinned: the new store and the 4-to-5 upgrade; create-if-absent, fail-closed when locked, null only on absence; the stored record holds the
// root, the generation and the counter and NOTHING else; the root reaches NO export, NO import, NO healer or seedless import; clearAll stays generic;
// the mint derives BEFORE the master secret is zeroed and a failed write is typed, counted and quiet.
// Run: npx tsx --test src/lib/identity/mailbox-auth-store.test.ts

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex } from '@noble/hashes/utils.js';
import { mailboxRootFromMasterSecret } from '@/lib/crypto/mailbox-auth-seed';
import {
  mintMailboxAuth,
  mailboxRootState,
  mailboxAuthMintFailureCount,
  resetMailboxAuthMintFailureCount,
  type MailboxAuthRecord,
} from './mailbox-auth-mint';

const REPO = join(__dirname, '..', '..', '..');
const read = (rel: string): string => {
  const text = readFileSync(join(REPO, rel), 'utf8');
  assert.ok(text.length > 200, `${rel} was read (a rename must not turn a guard into a pass over nothing)`);
  return text;
};
const clientStore = () => read('src/lib/identity/client-store.ts');
const browserIdentity = () => read('src/lib/identity/browser-identity.ts');

/** The text of a top-level function: from its signature to its OWN closing brace (the first line that is just "}" at column 0). */
function fnBody(src: string, signature: string): string {
  const start = src.indexOf(signature);
  assert.ok(start >= 0, `${signature} not found`);
  const end = src.indexOf('\n}\n', start);
  assert.ok(end > start, `${signature} has no closing brace`);
  return src.slice(start, end + 2);
}
/** The text of a class method (indented two spaces): from `async name(` to its own closing brace. */
function methodBody(src: string, name: string): string {
  const start = src.indexOf(`async ${name}(`);
  assert.ok(start >= 0, `method ${name} not found`);
  const end = src.indexOf('\n  }\n', start);
  assert.ok(end > start, `method ${name} has no closing brace`);
  return src.slice(start, end + 4);
}
/** Block comments and line comments removed (a `//` after a colon is kept: a URL, not a comment). */
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const FORBID = /mailbox_auth|MailboxAuth|mailbox-auth-seed|mailbox-auth-mint|loadMailboxAuthRoot|storeMailboxAuthRoot/;

// ---- the store and the upgrade ----

test('S1 DB_VERSION is 5; the upgrade creates mailbox_auth (keyed by fingerprint, guarded) and exactly the 10 known stores, and does nothing else', () => {
  const src = clientStore();
  assert.match(src, /const DB_VERSION = 5;/);
  assert.match(src, /objectStoreNames\.contains\('mailbox_auth'\)/, 'creation is idempotent-guarded');
  assert.match(src, /createObjectStore\('mailbox_auth', \{ keyPath: 'fingerprint' \}\)/);
  const upgrade = src.slice(src.indexOf('request.onupgradeneeded'), src.indexOf('request.onsuccess'));
  assert.ok(upgrade.length > 500, 'the upgrade block was read');
  const names = [...upgrade.matchAll(/createObjectStore\('(\w+)'/g)].map((m) => m[1]);
  assert.deepEqual(names, ['identities', 'keys', 'pq_keys', 'vaults', 'contacts', 'settings', 'shards', 'held_shards', 'device_mailbox', 'mailbox_auth']);
  assert.doesNotMatch(upgrade, /deleteObjectStore|\.clear\(|\.put\(|\.add\(|\.delete\(/, 'the upgrade touches no existing store');
});

test('S2 storeMailboxAuthRoot is CREATE-IF-ABSENT (txAdd, never txPut), fails closed when locked, encrypts, and has no plaintext else-branch', () => {
  const body = fnBody(clientStore(), 'export async function storeMailboxAuthRoot(');
  assert.match(body, /if \(!_sessionKey\)/, 'a missing session key is refused');
  assert.match(body, /throw new Error\(/);
  assert.doesNotMatch(body, /}\s*else\s*{/, 'no plaintext fallback');
  assert.match(body, /encryptKeyData\(/, 'sealed at rest');
  assert.match(body, /txAdd\(\s*'mailbox_auth'/, 'create-if-absent: a second write can never overwrite a root');
  assert.doesNotMatch(body, /txPut\(/, 'a blind put could overwrite a root already moved to a later generation');
});

test('S3 loadMailboxAuthRoot: locked => no read; null ONLY on absence; a present-but-unreadable or malformed record THROWS', () => {
  const body = fnBody(clientStore(), 'export async function loadMailboxAuthRoot(');
  const lockAt = body.indexOf('_sessionKey');
  const readAt = body.search(/txGet<[^>]*>\('mailbox_auth'/);
  assert.ok(lockAt >= 0 && readAt > lockAt, 'the lock check comes BEFORE the read (locked => no read)');
  assert.match(body, /if \(!record\) return null/, 'null only when genuinely absent');
  assert.equal((body.match(/return null/g) ?? []).length, 1, 'there is exactly ONE path that returns null');
  assert.match(body, /enc_version !== ENC_VERSION/, 'a record that is not sealed is corrupt, not absent');
  assert.match(body, /decryptKeyData\(/, 'an unreadable record throws out of the decrypt');
  assert.match(body, /throw new Error\(/, 'a malformed record throws');
});

test('S9 a plain load never bumps the generation or the counter (the restart half of the generation rule, static; the runtime half is in mailbox-auth-runtime.test.ts)', () => {
  const body = fnBody(clientStore(), 'export async function loadMailboxAuthRoot(');
  assert.doesNotMatch(body, /generationAfterPhraseEntry|generation\s*\+|counter\s*\+|\+\+|txPut\(|txAdd\(/, 'loading reads and returns; it never writes or increments');
});

test('S11 the stored record holds the root, the generation and the counter and NOTHING else (no keypair, no seed leg, no master secret)', () => {
  const body = fnBody(clientStore(), 'export async function storeMailboxAuthRoot(');
  const sealed = body.match(/JSON\.stringify\(\{([^}]*)\}\)/);
  assert.ok(sealed, 'the sealed payload literal was found');
  const keys = sealed![1].split(',').map((k) => k.trim().split(':')[0].trim()).filter(Boolean).sort();
  assert.deepEqual(keys, ['counter', 'generation', 'root']);
  assert.match(body, /\{ fingerprint, \.\.\.encrypted \}/, 'the row is the fingerprint plus the sealed envelope only');
  const mint = read('src/lib/identity/mailbox-auth-mint.ts');
  const iface = mint.match(/export interface MailboxAuthRecord \{([^}]*)\}/);
  assert.ok(iface, 'the record type was found');
  const fields = [...iface![1].matchAll(/(\w+)\s*:/g)].map((m) => m[1]).sort();
  assert.deepEqual(fields, ['counter', 'generation', 'root']);
});

test('S7 clearAll stays GENERIC: it clears every store it finds, with no fixed list of store names (so the new store is cleared too)', () => {
  const body = fnBody(clientStore(), 'export async function clearAll(');
  assert.match(body, /Array\.from\(db\.objectStoreNames\)/);
  assert.match(body, /\.clear\(\)/);
  assert.doesNotMatch(body, /'(identities|keys|pq_keys|vaults|contacts|settings|shards|held_shards|device_mailbox|mailbox_auth)'/, 'no fixed list');
});

// ---- the root reaches no export, no import, no healer, no restore ----

test('S4 the root leaves in ONE place, the passphrase-sealed vault (readLinksForVault, with the links): exportAll and every other exit name none of the mailbox-auth symbols', () => {
  const store = clientStore();
  const a = store.indexOf('export async function exportAll(');
  const exportAll = store.slice(a, store.indexOf('\n}\n', a));
  assert.ok(exportAll.length > 500 && exportAll.includes('loadIdentity('), 'exportAll was read');
  assert.doesNotMatch(exportAll, FORBID, 'E1 exportAll (client-store.ts)');
  const dialog = read('src/components/export/VaultExportDialog.tsx');
  const i = dialog.indexOf('const vaultKeys = {');
  const j = dialog.indexOf('await packVault(contents, password, ctl.signal)');
  assert.ok(i >= 0 && j > i, 'the vault payload block markers exist');
  assert.doesNotMatch(dialog.slice(i, j), FORBID, 'E2 the vault payload block');
  const bi = browserIdentity();
  for (const m of ['exportSovereignBackup', 'exportEncryptedBackup', 'exportIdentity']) assert.doesNotMatch(methodBody(bi, m), FORBID, `E3-E5 browser-identity.ts ${m}`);
  assert.doesNotMatch(methodBody(read('src/lib/identity/core.ts'), 'exportIdentity'), FORBID, 'E5 core.ts exportIdentity');
  assert.doesNotMatch(read('src/components/SecureImportExportDialogs.tsx'), FORBID, 'E6 the secure export dialogs');
  assert.doesNotMatch(read('src/lib/contacts/book-export.ts'), FORBID, 'E7 the contacts book export');
  assert.doesNotMatch(read('src/components/ContactManagement.tsx'), FORBID, 'E7 the contacts screen');
  assert.doesNotMatch(read('src/lib/crypto/encrypted-backup.ts'), FORBID, 'E4 encryptBackup');
  assert.equal(read('src/lib/sync/vault.ts').match(/mailbox_auth/g)?.length, 1, 'vault.ts names it once: the optional member');
  assert.deepEqual(filesMatching(/\breadLinksForVault\(/, ['client-store.ts']), ['src/components/export/VaultExportDialog.tsx'], 'one caller: the sealed vault export');
});

function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) out.push(p);
  }
  return out;
}
const SRC_FILES = (): string[] => ['src', 'app'].flatMap((d) => walk(join(REPO, d)));
const rel = (p: string) => p.slice(REPO.length + 1);
const filesMatching = (re: RegExp, skip: string[] = []): string[] =>
  SRC_FILES().filter((p) => re.test(readFileSync(p, 'utf8')) && !skip.some((s) => p.endsWith(s))).map(rel).sort();

test('S5 who may touch the root: the mint helper has ONE non-test importer; the seed derivation is imported by mint, seed recovery, the v2 transport and the invite formats', () => {
  assert.ok(SRC_FILES().length > 500, 'the scan saw the tree');
  // by real import statements (a static import, a dynamic import or a require), NOT by any mention of the name in a comment
  const importOf = (name: string) => new RegExp(`(?:from\\s*|import\\(\\s*|require\\(\\s*)['"][^'"]*${name}['"]`);
  assert.deepEqual(filesMatching(importOf('mailbox-auth-mint'), ['mailbox-auth-mint.ts']), ['src/lib/identity/browser-identity.ts'], 'the mint helper is imported by the genesis code only');
  assert.deepEqual(filesMatching(importOf('mailbox-auth-seed'), ['mailbox-auth-seed.ts']), ['src/components/recovery/seedVaultRestore.ts', 'src/lib/identity/mailbox-auth-mint.ts', 'src/lib/invite/meeting.ts', 'src/lib/sync/mailbox-v2-transport.ts', 'src/lib/sync/vault-v5-body.ts'], 'seed restore, mint, the v2 transport and the invite formats import the derivation; the invite formats derive an invite\'s one-time mailbox from that invite\'s own random root and never read the identity\'s');
  assert.deepEqual(filesMatching(/loadMailboxAuthRoot/), ['src/components/recovery/seedVaultRestore.ts', 'src/lib/identity/client-store.ts', 'src/lib/sync/mailbox-v2-transport.ts'], 'only restore checks an existing root outside the transport');
  assert.deepEqual(filesMatching(/storeMailboxAuthRoot/), ['src/components/recovery/seedVaultRestore.ts', 'src/lib/identity/browser-identity.ts', 'src/lib/identity/client-store.ts'], 'the store function is defined in client-store and called by genesis and seed recovery only');
});

test('S6 only phrase recovery can rederive a root, never the unlock healer or a seedless import; the sealed vault brings the root itself back, last and only with the links', () => {
  const store = clientStore();
  for (const sig of ['async function ensureDeviceMailboxesOnUnlock(', 'export async function importAll(', 'export async function importAllWithPassword(']) {
    assert.doesNotMatch(fnBody(store, sig), FORBID, sig);
  }
  const vault = fnBody(store, 'export async function importVaultContentsReport(');
  assert.doesNotMatch(vault, /mailboxRootFromMasterSecret|mailbox-auth-seed|mailbox-auth-mint|storeMailboxAuthRoot/, 'the vault restore derives and mints nothing');
  assert.match(vault, /bringListsBack\(fp, contents, \{ mailboxRoot: contents\.keys\?\.mailbox_auth,/, 'the root it hands on is the file\'s own');
  const lists = fnBody(store, 'export async function bringListsBack(');
  assert.doesNotMatch(lists, /mailboxRootFromMasterSecret|mailbox-auth-seed|mailbox-auth-mint|storeMailboxAuthRoot/);
  assert.match(lists, /links\.state === 'restored' \? await restoreCarriedMailboxRoot\(fp, given\.mailboxRoot, madeAt\)/, 'the root only with the links');
  assert.equal((store.match(/\brestoreCarriedMailboxRoot\(/g) ?? []).length, 2, 'its definition and that one call');
  assert.match(read('src/components/recovery/seedVaultRestore.ts'), /mailboxRootFromMasterSecret\(_ms, generation, vaultSecret\)/, 'the phrase restore');
  const bi = browserIdentity();
  for (const m of ['importSovereignBackup', 'importEncryptedBackup']) assert.doesNotMatch(methodBody(bi, m), FORBID, `browser-identity.ts ${m}`);
});

// ---- the mint wiring ----

test('S8a the genesis code derives BEFORE the master secret is zeroed, as an unconditional top-level statement, and writes nothing onto the identity (no new wrapper field)', () => {
  const src = browserIdentity();
  const code = noComments(methodBody(src, 'commitIdentity'));
  const mintAt = code.indexOf('await mintMailboxAuth(masterSecret');
  const deviceAt = code.indexOf('await initDeviceMailboxAtGenesis(fingerprint, masterSecret, vaultSecret)');
  const wipeAt = code.indexOf('wipe(pending);');
  assert.ok(mintAt >= 0 && mintAt < deviceAt && deviceAt < wipeAt, 'both mailboxes derive before wipe');
  assert.match(code, /pending\.saved = 'maybe';\s*const minted = await mintMailboxAuth\(masterSecret,[^;]+;\s*if \(vaultSecret && minted !== 'rooted'\) throw [^;]+;\s*await storeKey\(fingerprint, privateKey, passphrase\);\s*await storePQKeys\(fingerprint, pq\);\s*identity\.device_mailbox = await initDeviceMailboxAtGenesis/);
  assert.doesNotMatch(code, /masterSecret\.fill\(/);
  assert.equal(code.match(/wipe\(pending\)/g)?.length, 1);
  assert.match(code, /\} finally \{\s*wipe\(pending\);\s*\}/);
  assert.match(noComments(fnBody(src, 'function wipe(')), /\{\s*pending\.masterSecret\.fill\(0\);\s*pending\.vaultSecret\?\.fill\(0\);\s*pending\.keyBytes\.fill\(0\);/);
  assert.match(code, /mintMailboxAuth\(masterSecret,\s*\(rec\) => storeMailboxAuthRoot\(fingerprint, rec\), vaultSecret\)/, 'the persist step is the create-if-absent store function');
  assert.doesNotMatch(src, /identity\.\w+\s*=\s*await mintMailboxAuth/, 'the "no mailbox root" state is the loader\'s typed result, never a field on the identity wrapper (it is exported and feeds the card)');
});

test('S13 preparation wipes on failure, commit and core wipe in finally around all secret uses', () => {
  const commit = noComments(methodBody(browserIdentity(), 'commitIdentity'));
  const protectedCommit = /pending\.state = 'committing';\s*try \{([\s\S]+)\} finally \{\s*wipe\(pending\);\s*\}\s*\}$/.exec(commit);
  assert.ok(protectedCommit);
  const writes = protectedCommit[1];
  assert.doesNotMatch(commit.slice(0, protectedCommit.index), /masterSecret|keyBytes/);
  assert.doesNotMatch(writes, /\}\s*(?:catch|finally)\b/);
  for (const use of ['await mintMailboxAuth(masterSecret', 'await initDeviceMailboxAtGenesis(', 'await storeVault(']) {
    assert.ok(writes.includes(use), use);
  }
  assert.match(writes, /return await \(locks \? locks\.request\('svrnty:signup', persist\) : persist\(\)\);\s*$/);

  for (const file of ['src/lib/identity/browser-identity.ts', 'src/lib/identity/core.ts']) {
    const preparing = file.endsWith('browser-identity.ts');
    const code = noComments(methodBody(read(file), preparing ? 'prepareIdentity' : 'generateIdentity'));
    const open = /const masterSecret = generateMasterSecret\(\);\s*try \{/.exec(code);
    assert.ok(open, `${file}: the try opens IMMEDIATELY after the statement that creates the master secret (no statement, and so no throw, between them)`);
    const tryAt = open.index + open[0].length;
    const fin = preparing
      ? /\} catch \(error\) \{\s*masterSecret\.fill\(0\);\s*vaultSecret\?\.fill\(0\);\s*throw error;\s*\}/.exec(code)
      : /\} finally \{\s*masterSecret\.fill\(0\);\s*vaultSecret\?\.fill\(0\);\s*\}/.exec(code);
    assert.ok(fin, 'unconditional wipe on failed preparation or core exit');
    assert.ok(fin.index > tryAt, `${file}: the cleanup closes the try that was opened above`);
    const body = code.slice(tryAt, fin.index);
    assert.doesNotMatch(body, /\bcatch\s*\{|\bfinally\b/, `${file}: no catch (it could swallow a failure), no inner finally`);
    assert.ok(body.includes('await seedGenesis(masterSecret, vaultSecret)'));
    assert.ok(body.indexOf('await seedGenesis(masterSecret, vaultSecret)') < body.indexOf('await createKeyVault('));
    assert.match(body, /await createKeyVault\(\s*keyBundle, threshold, totalShares, fingerprint, masterSecret, \{ createShards: false \}/);
    assert.doesNotMatch(body, /storeShards\(/);
    assert.equal(body.match(/\breturn\b/g)?.length, 1);
    assert.doesNotMatch(body, /Secret\??\.fill\(|wipe\(/);
    if (preparing) {
      assert.match(body, /return \{[^;]*vault, masterSecret, state: 'pending'/);
      assert.doesNotMatch(body, /mintMailboxAuth|initDeviceMailboxAtGenesis|storeVault/);
    } else assert.match(body, /return \{ identity, fingerprint, seedPhrase, shards, vault \};\s*$/);
    const uses = [...code.matchAll(/\bmasterSecret\b/g)].map((m) => m.index as number);
    const outside = uses.filter((i) => !(i > tryAt && i < fin.index + fin[0].length) && i > open.index + open[0].length);
    assert.deepEqual(outside, [], `${file}: no use of the master secret AFTER cleanup`);
    assert.equal(uses.filter((i) => i < tryAt).length, 1, `${file}: before the try the master secret only appears in the generation statement`);
    const needles = ['deriveNextAuthorityCommitment(masterSecret'];
    if (!preparing) needles.push('await this.storeVault(');
    for (const needle of needles) {
      assert.ok(body.indexOf(needle) >= 0, `${file}: ${needle} sits inside the protected window`);
    }
  }
});

const MASTER = new Uint8Array(32).fill(0x33);
beforeEach(() => resetMailboxAuthMintFailureCount());

test('S8b the helper: persist gets {generation 0, counter 0, root_0} while the master secret is intact; the master is untouched; a "rooted" result; the helper zeroes its own copy of the root', async () => {
  const master = MASTER.slice();
  const seen: { rec?: MailboxAuthRecord; masterWasIntact?: boolean; rootAtCall?: string } = {};
  const result = await mintMailboxAuth(master, async (rec) => {
    seen.rec = rec;
    seen.masterWasIntact = master.some((b) => b !== 0);
    seen.rootAtCall = bytesToHex(rec.root);
    return 'added';
  });
  assert.equal(result, 'rooted');
  assert.equal(seen.rec!.generation, 0);
  assert.equal(seen.rec!.counter, 0);
  assert.equal(seen.rootAtCall, bytesToHex(mailboxRootFromMasterSecret(MASTER, 0)), 'the persisted root IS root_0');
  assert.equal(seen.masterWasIntact, true, 'the master secret is still intact while the root is persisted');
  assert.deepEqual(master, MASTER, 'the helper never zeroes or changes the master: the CALLER zeroes it');
  assert.ok(seen.rec!.root.every((b) => b === 0), 'the helper wipes its own copy of the root once it is persisted');
  assert.equal(mailboxAuthMintFailureCount(), 0);
});

test('S8c an existing root is not overwritten and not an error: "exists" still means rooted', async () => {
  assert.equal(await mintMailboxAuth(MASTER.slice(), async () => 'exists'), 'rooted');
  assert.equal(mailboxAuthMintFailureCount(), 0);
});

test('S10 a FAILED write: typed "no-root", nothing else written, the root copy wiped, counted once, and the warning line carries a reason code and NO fingerprint, key or secret', async () => {
  const FP = 'ab'.repeat(32);
  const master = MASTER.slice();
  const rootHex = bytesToHex(mailboxRootFromMasterSecret(MASTER, 0));
  const writes: MailboxAuthRecord[] = [];
  let captured: MailboxAuthRecord | undefined;
  const lines: string[] = [];
  const orig = console.warn;
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  let result;
  try {
    result = await mintMailboxAuth(master, async (rec) => {
      captured = rec;
      writes.push(rec);
      throw new Error(`quota exceeded for ${FP} while writing ${rootHex} (master ${bytesToHex(MASTER)})`);
    });
  } finally { console.warn = orig; }
  assert.equal(result, 'no-root', 'the mint continues, visibly');
  assert.equal(writes.length, 1, 'one attempt, no retry, no second record');
  assert.ok(captured!.root.every((b) => b === 0), 'the helper wipes its copy of the root even when the write failed');
  assert.deepEqual(master, MASTER, 'the master is not changed by the helper (the caller zeroes it unconditionally)');
  assert.equal(mailboxAuthMintFailureCount(), 1, 'counted');
  assert.equal(lines.length, 1, 'one warning line');
  assert.match(lines[0], /mailbox-auth/);
  assert.match(lines[0], /mint-root-not-persisted/, 'a fixed reason code');
  for (const secret of [FP, rootHex, bytesToHex(MASTER), 'quota exceeded']) assert.ok(!lines[0].includes(secret), 'the line leaks nothing from the error: ' + secret.slice(0, 12));
});

test('S8d the typed state: a missing record is "no-root", a present one is "rooted" (the loader\'s result IS the state; no wrapper field)', () => {
  assert.equal(mailboxRootState(null), 'no-root');
  assert.equal(mailboxRootState({ generation: 0, counter: 0, root: new Uint8Array(32).fill(1) }), 'rooted');
});
