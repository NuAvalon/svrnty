// src/lib/identity/mailbox-auth-runtime.test.ts
// Mailbox-auth slice 2A-2b: the RUNTIME half of what mailbox-auth-store.test.ts can only read as source. The real client-store and the real genesis run in Node against
// fake-indexeddb (a test double: a bug in it could pass here what a real browser fails, so the real-browser upgrade spec e2e/mailbox-auth-upgrade.spec.ts STAYS).
//
// What runs for real: genesis (BrowserIdentity.generateIdentity), the sealed root store, exportAll, the sovereign backup and the encrypted backup (decrypted again here).
// What is NOT run: the vault-export dialog (VaultExportDialog builds its fields inline in a component; the static guard S4 covers that file), the unlock healer,
// Firefox and Safari. The root is read here by the test only (a test is not a non-test importer; S5 stays true).
// Run: npx tsx --test src/lib/identity/mailbox-auth-runtime.test.ts   (the package resolves from node_modules after `npm ci`)

import 'fake-indexeddb/auto';
import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { mailboxRootFromMasterSecret } from '@/lib/crypto/mailbox-auth-seed';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import {
  initSessionKey,
  loadMailboxAuthRoot,
  storeMailboxAuthRoot,
  exportAll,
  clearAll,
} from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { mailboxAuthMintFailureCount, resetMailboxAuthMintFailureCount, mailboxRootState } from './mailbox-auth-mint';

const PASS = 'runtime-test-passphrase';

// ---- harness: record the master secret (by the function that makes it), inject a failure into one store, count writes ----
const masters: Uint8Array[] = []; // the live arrays, to read after genesis
const masterValues: Uint8Array[] = []; // their value at creation, to derive the expected root
const realRandom = crypto.getRandomValues.bind(crypto);
(crypto as unknown as { getRandomValues: (a: unknown) => unknown }).getRandomValues = (a: unknown) => {
  const r = realRandom(a as ArrayBufferView & { length: number });
  if (a instanceof Uint8Array && a.length === 32 && String(new Error().stack).includes('generateMasterSecret')) {
    masters.push(a);
    masterValues.push(a.slice());
  }
  return r;
};
let failStore = '';
let writes = 0;
const proto = (globalThis as unknown as { IDBObjectStore: { prototype: Record<string, (...args: unknown[]) => unknown> } }).IDBObjectStore.prototype;
for (const op of ['put', 'add'] as const) {
  const real = proto[op];
  proto[op] = function (this: { name: string }, ...args: unknown[]) {
    writes += 1;
    if (this.name === failStore) throw new Error(`injected failure: ${op} on ${this.name}`);
    return real.apply(this, args);
  };
}
const warnings: string[] = [];
const realWarn = console.warn;
console.warn = (...a: unknown[]) => { warnings.push(a.map(String).join(' ')); };

beforeEach(() => {
  failStore = '';
  masters.length = 0;
  masterValues.length = 0;
  warnings.length = 0;
  resetMailboxAuthMintFailureCount();
});

let n = 0;
async function mint(): Promise<string> {
  n += 1;
  const r = await new BrowserIdentity().generateIdentity({ name: `Runtime ${n}`, email: `runtime${n}@example.com` } as never, { unlockPassphrase: PASS });
  return r.fingerprint;
}
const isZero = (b: Uint8Array) => b.every((x) => x === 0);

// ---- search a structure for a secret in every form it could take ----
function b64(bytes: Uint8Array): string { return Buffer.from(bytes).toString('base64'); }
function toUrl(s: string): string { return s.replace(/\+/g, '-').replace(/\//g, '_'); }
/** Alignment-independent needles: the secret may sit at any byte offset inside a larger base64 value, so encode it behind 0, 1 and 2 bytes and keep only the characters the neighbours cannot change. */
function base64Needles(secret: Uint8Array): string[] {
  const out: string[] = [];
  for (let k = 0; k < 3; k++) {
    const enc = b64(Buffer.concat([Buffer.alloc(k), secret])).replace(/=+$/, '');
    const drop = Math.ceil((k * 8) / 6);
    const tail = (k + secret.length) % 3 === 0 ? 0 : 1;
    const needle = enc.slice(drop, enc.length - tail);
    out.push(needle, toUrl(needle));
  }
  return out;
}
function strings(v: unknown, out: string[] = []): string[] {
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => strings(x, out));
  else if (v && typeof v === 'object') Object.values(v as object).forEach((x) => strings(x, out));
  return out;
}
function indexOfBytes(hay: Uint8Array, needle: Uint8Array): number {
  return Buffer.from(hay).indexOf(Buffer.from(needle));
}
/** Which forms of the secret appear anywhere in the structure. [] means none. */
function findSecret(structure: unknown, secret: Uint8Array): string[] {
  const text = JSON.stringify(structure, (_k, v) => (v instanceof Uint8Array ? { __u8: Array.from(v) } : v));
  const hex = bytesToHex(secret);
  const found: string[] = [];
  if (text.includes(hex)) found.push('hex');
  if (text.includes(hex.toUpperCase())) found.push('HEX');
  if (text.includes(Array.from(secret).join(','))) found.push('decimal bytes');
  if (base64Needles(secret).some((x) => text.includes(x))) found.push('base64/base64url text');
  // a string value that DECODES (base64, base64url or hex) to bytes containing the secret
  for (const s of strings(structure)) {
    for (const enc of ['base64', 'hex'] as const) {
      if (s.length < 40) continue;
      const dec = Buffer.from(s, enc === 'hex' ? 'hex' : 'base64');
      if (dec.length >= secret.length && indexOfBytes(dec, secret) >= 0) { found.push(`decoded ${enc} value`); break; }
    }
  }
  return found;
}

// ---- the search itself must be able to find things ----
test('R0 control: the byte search finds the secret in every form and at every base64 alignment, and finds nothing for another secret', () => {
  const secret = realRandom(new Uint8Array(32));
  const other = realRandom(new Uint8Array(32));
  assert.deepEqual(findSecret({ a: 'x' }, secret), [], 'nothing planted, nothing found');
  assert.ok(findSecret({ a: bytesToHex(secret) }, secret).includes('hex'));
  assert.ok(findSecret({ a: bytesToHex(secret).toUpperCase() }, secret).includes('HEX'));
  assert.ok(findSecret({ a: Array.from(secret).join(',') }, secret).includes('decimal bytes'));
  for (let k = 0; k < 3; k++) {
    const blob = Buffer.concat([realRandom(new Uint8Array(k + 5)), secret, realRandom(new Uint8Array(7 - k))]);
    assert.ok(findSecret({ keys: b64(blob) }, secret).length > 0, `base64 at offset ${k + 5}`);
    assert.ok(findSecret({ keys: toUrl(b64(blob)) }, secret).length > 0, `base64url at offset ${k + 5}`);
    assert.ok(findSecret({ keys: blob.toString('hex') }, secret).length > 0, `hex blob at offset ${k + 5}`);
  }
  assert.ok(findSecret({ raw: new Uint8Array(Buffer.concat([Buffer.alloc(3), secret])) }, secret).length > 0, 'a raw byte array');
  assert.deepEqual(findSecret({ a: bytesToHex(other), b: b64(other) }, secret), [], 'another secret is not found');
});

// ---- the store ----
test('R1 genesis stores root_0 (generation 0, counter 0) derived from the master; the master is all zero afterwards; nothing counted', async () => {
  const fp = await mint();
  assert.equal(masters.length, 1, 'exactly one master secret was made (the control that the capture works)');
  assert.ok(isZero(masters[0]), 'the master secret is zeroed after genesis');
  assert.ok(!isZero(masterValues[0]), 'and it was not zero to begin with');
  const rec = await loadMailboxAuthRoot(fp);
  assert.ok(rec, 'a root was stored');
  assert.equal(rec.generation, 0);
  assert.equal(rec.counter, 0);
  assert.equal(rec.root.length, 32);
  assert.equal(bytesToHex(rec.root), bytesToHex(mailboxRootFromMasterSecret(masterValues[0], 0)), 'the stored root is the generation-0 derivation of THIS master');
  assert.equal(mailboxRootState(rec), 'rooted');
  assert.equal(mailboxAuthMintFailureCount(), 0);
});

test('R2 create-if-absent at runtime: a second store of a different root is "exists" and the FIRST root is kept; a plain load writes nothing and changes nothing', async () => {
  const fp = await mint();
  const first = await loadMailboxAuthRoot(fp);
  assert.ok(first);
  const second = await storeMailboxAuthRoot(fp, { generation: 9, counter: 9, root: new Uint8Array(32).fill(9) });
  assert.equal(second, 'exists');
  const before = writes;
  const a = await loadMailboxAuthRoot(fp);
  const b = await loadMailboxAuthRoot(fp);
  assert.equal(writes, before, 'two loads wrote nothing');
  for (const got of [a, b]) {
    assert.ok(got);
    assert.equal(got.generation, 0);
    assert.equal(got.counter, 0);
    assert.equal(bytesToHex(got.root), bytesToHex(first.root));
  }
});

// ---- no export carries the root ----
test('R3 the root is in NO export: exportAll (with and without private keys), the sovereign backup, and the encrypted backup (decrypted again) hold no form of it; the control finds it', async () => {
  const id = new BrowserIdentity();
  const fp = await mint();
  const rec = await loadMailboxAuthRoot(fp);
  assert.ok(rec, 'a root exists to look for (the search is not vacuous)');
  assert.ok(findSecret({ planted: bytesToHex(rec.root) }, rec.root).length > 0, 'control: the search finds THIS root if it is there');
  const plain = await exportAll(fp, false);
  const withKeys = await exportAll(fp, true);
  const sovereign = await id.exportSovereignBackup(fp, true);
  const file = await id.exportEncryptedBackup(fp, PASS);
  const decrypted = await decryptBackup(file, PASS);
  assert.ok(Object.keys(withKeys).length > Object.keys(plain).length, 'the private-key export really carries more (the export ran for real)');
  assert.ok(withKeys.vault && withKeys.keys, 'and it carries the vault and keys');
  for (const [name, structure] of Object.entries({ plain, withKeys, sovereign, file, decrypted })) {
    assert.deepEqual(findSecret(structure, rec.root), [], `${name} holds no form of the root`);
    assert.equal(Object.keys(structure as object).some((k) => /mailbox_auth|mailbox-auth|auth_root/i.test(k)), false, `${name} has no key that names the root store`);
  }
});

// ---- genesis zeroes the master on every path ----
test('R4 genesis: when the vault store throws, or the shard store throws, the error propagates and the master secret is still all zero', async () => {
  for (const store of ['vaults', 'shards']) {
    failStore = store;
    masters.length = 0;
    await assert.rejects(() => mint(), new RegExp(`injected failure: \\w+ on ${store}`), `genesis fails when ${store} fails`);
    assert.equal(masters.length, 1, `${store}: exactly one master secret was made (the control that the capture works)`);
    assert.ok(isZero(masters[0]), `${store}: the master secret is zeroed although the store threw`);
  }
});

test('R5 genesis with a root write that fails: no throw, no record, typed "no-root", counted once, one fixed warning line, master zeroed', async () => {
  failStore = 'mailbox_auth';
  const fp = await mint();
  assert.equal(masters.length, 1);
  assert.ok(isZero(masters[0]), 'the master secret is zeroed');
  failStore = '';
  const rec = await loadMailboxAuthRoot(fp);
  assert.equal(rec, null, 'no record, and no partial record');
  assert.equal(mailboxRootState(rec), 'no-root');
  assert.equal(mailboxAuthMintFailureCount(), 1);
  const lines = warnings.filter((w) => w.includes('[mailbox-auth]'));
  assert.equal(lines.length, 1, 'one warning line');
  assert.ok(!lines[0].includes(fp) && !lines[0].includes('injected') && !/[0-9a-f]{32}/.test(lines[0]), 'it carries no fingerprint, no error text and no key-like value');
});

// ---- clearAll (last: it wipes the database) ----
test('R6 clearAll removes the root with the other stores', async () => {
  const fp = await mint();
  assert.ok(await loadMailboxAuthRoot(fp), 'a root exists before');
  await clearAll('I understand this deletes all keys');
  await initSessionKey(PASS);
  assert.equal(await loadMailboxAuthRoot(fp), null, 'no root after clearAll');
});

after(() => { console.warn = realWarn; });
