// src/lib/identity/check-passphrase-for.test.ts: checking a passphrase without using it. checkPassphraseFor answers whether a typed passphrase is the one this device's records
// are sealed under; it must never become the live key, change the open session or write anything. And a fence: only a real unlock may call initSessionKey.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/check-passphrase-for.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import * as store from './client-store';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'check-passphrase-right', WRONG = 'check-passphrase-wrong';
const ROOT = join(__dirname, '..', '..', '..');
type Row = Record<string, unknown>;

async function withDb<T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await run(d); } finally { d.close(); }
}
const put = (name: string, row: Row) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).put(row); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));
const del = (name: string, key: string) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));
/** Every row of every store, keys included. */
const everything = () => withDb(async (d) => {
  const out: Record<string, unknown> = {};
  for (const name of Array.from(d.objectStoreNames)) {
    out[name] = await new Promise((res, rej) => {
      const s = d.transaction(name, 'readonly').objectStore(name); const keys = s.getAllKeys(); const rows = s.getAll();
      rows.onsuccess = () => res(rows.result.map((r, i) => [keys.result[i], r])); rows.onerror = () => rej(rows.error);
    });
  }
  return JSON.stringify(out);
});

/** An owner whose key record is sealed under PASS. Leaves the session open. */
async function sealedOwner(): Promise<FixtureOwner> {
  const o = await mintFixtureOwner('checked');
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  await store.storePQKeys(o.fingerprint, o.pq);
  return o;
}
const putPlainKey = (o: FixtureOwner) => put('keys', { fingerprint: o.fingerprint, privateKey: o.classical.privateKey, passphrase: o.classical.passphrase });
/** The same owner with the key record in its old plaintext form beside the sealed one. */
async function mixedOwner(): Promise<FixtureOwner> {
  const o = await sealedOwner();
  await putPlainKey(o);
  return o;
}
/** An owner from before anything was sealed: only the plaintext key. */
async function legacyOwner(): Promise<FixtureOwner> {
  const o = await mintFixtureOwner('legacy');
  await putPlainKey(o);
  return o;
}
async function withSubtle<T>(name: 'importKey' | 'decrypt', fake: (...a: unknown[]) => Promise<unknown>, run: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const real = subtle[name];
  subtle[name] = fake;
  try { return await run(); } finally { subtle[name] = real; }
}

interface World { name: string; answer: store.PassphraseCheck; typed?: string; make: () => Promise<string>; run?: <T>(check: () => Promise<T>) => Promise<T>; undo?: () => Promise<void> }
const fpOf = (make: () => Promise<FixtureOwner>) => async () => (await make()).fingerprint;
const WORLDS: World[] = [
  { name: 'sealed key, right passphrase', answer: 'ok', make: fpOf(sealedOwner) },
  { name: 'sealed key, wrong passphrase', answer: 'wrong', typed: WRONG, make: fpOf(sealedOwner) },
  { name: 'sealed key, the engine fails while deriving', answer: 'fault', make: fpOf(sealedOwner), run: (check) => withSubtle('importKey', async () => { throw new Error('injected'); }, check) },
  { name: 'sealed key, the engine fails while opening', answer: 'fault', make: fpOf(sealedOwner), run: (check) => withSubtle('decrypt', async () => { throw new Error('injected'); }, check) },
  { name: 'plaintext key beside sealed records, right passphrase', answer: 'ok', make: fpOf(mixedOwner) },
  { name: 'plaintext key beside sealed records, wrong passphrase', answer: 'wrong', typed: WRONG, make: fpOf(mixedOwner) },
  { name: 'plaintext key beside records under TWO passphrases, one of them typed', answer: 'wrong', make: async () => { const o = await mixedOwner(); await store.initSessionKey(WRONG); await store.storeShards(o.fingerprint, { shards: [], threshold: 2, total: 3 } as never); await store.initSessionKey(PASS); await putPlainKey(o); /* the unlock sealed it again */ return o.fingerprint; } },
  { name: 'plaintext key beside sealed records, the engine fails while opening', answer: 'fault', make: fpOf(mixedOwner), run: (check) => withSubtle('decrypt', async () => { throw new Error('injected'); }, check) },
  { name: 'plaintext key beside a record in a form svrnty does not know', answer: 'unreadable-record', make: async () => { const o = await mixedOwner(); await put('pq_keys', { fingerprint: o.fingerprint, enc_version: 99, salt: 'AA==', iv: 'AA==', ciphertext: 'AA==' }); return o.fingerprint; } },
  { name: 'plaintext key, nothing sealed, and the browser cannot list its databases', answer: 'nothing-to-check', make: fpOf(legacyOwner), run: async (check) => { const idb = indexedDB as unknown as { databases?: unknown }; const had = Object.getOwnPropertyDescriptor(idb, 'databases'); Object.defineProperty(idb, 'databases', { value: undefined, configurable: true, writable: true }); try { return await check(); } finally { if (had) Object.defineProperty(idb, 'databases', had); else delete idb.databases; } } },
  { name: 'plaintext key and nothing sealed', answer: 'needs-passphrase', make: fpOf(legacyOwner) },
  { name: 'no key record', answer: 'skipped-plaintext', make: async () => (await mintFixtureOwner('nobody')).fingerprint },
  { name: 'a key_epoch row that cannot be used', answer: 'unreadable', make: async () => { const o = await sealedOwner(); await put('settings', { key: 'key_epoch', value: '1' }); return o.fingerprint; }, undo: () => del('settings', 'key_epoch') },
];

for (const w of WORLDS) test(`each device gets its own answer, and nothing changes: ${w.name} -> ${w.answer}`, { timeout: 120_000 }, async () => {
  const fp = await w.make();
  try {
    if (!store.isSessionUnlocked()) await store.initSessionKey(PASS);
    const session = store.openSessionStamp();
    assert.ok(session, 'a session is open');
    const before = await everything();
    const ask = () => store.checkPassphraseFor(fp, w.typed ?? PASS);
    assert.equal(await (w.run ? w.run(ask) : ask()), w.answer);
    assert.equal(store.openSessionStamp(), session, 'the same session is still open');
    assert.equal(await everything(), before, 'no row was written, changed or removed');
    // And on a locked app: the same answer, and it stays locked.
    store.lockSession();
    assert.equal(await (w.run ? w.run(ask) : ask()), w.answer, 'the answer does not depend on the open session');
    assert.equal(store.isSessionUnlocked(), false, 'a check never unlocks');
    assert.equal(await everything(), before);
  } finally { await w.undo?.(); store.lockSession(); }
});

test('the stamp: none while locked, the same for one session, another after a lock and a new unlock', { timeout: 120_000 }, async () => {
  store.lockSession();
  assert.equal(store.openSessionStamp(), null);
  await store.initSessionKey(PASS);
  const first = store.openSessionStamp();
  assert.ok(first && first === store.openSessionStamp());
  assert.deepEqual(Reflect.ownKeys(first), [], 'it carries nothing of the session');
  await store.initSessionKey(PASS);
  const second = store.openSessionStamp();
  assert.ok(second && second !== first, 'an unlock over an open session is another session');
  store.lockSession();
  assert.equal(store.openSessionStamp(), null);
});

// ── by source ────────────────────────────────────────────────────────────────────────────────────────────────

function shippedFiles(dir: string): string[] {
  return readdirSync(join(ROOT, dir), { withFileTypes: true }).flatMap((e) => {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : shippedFiles(rel);
    return /\.(tsx?|mjs|jsx?)$/.test(e.name) && !/\.(test|selftest|spec)\.|test-fixture|\.d\.ts$/.test(e.name) ? [rel] : [];
  });
}
const parse = (rel: string, text = readFileSync(join(ROOT, rel), 'utf8')) => ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);

test('by source: the check and its helpers name none of the session\'s state', () => {
  const sf = parse('src/lib/identity/client-store.ts');
  const bodies = new Map<string, string[]>();
  sf.forEachChild((n) => { if (ts.isFunctionDeclaration(n) && n.name && n.body) { const ids: string[] = []; const walk = (x: ts.Node) => { if (ts.isIdentifier(x)) ids.push(x.text); x.forEachChild(walk); }; walk(n.body); bodies.set(n.name.text, ids); } });
  assert.ok(bodies.get('initSessionKey')?.includes('_sessionKey'), 'control: the state is found where it is set');
  for (const fn of ['checkPassphraseFor', 'tryRecord', 'tryOwnerRow']) {
    const ids = bodies.get(fn); assert.ok(ids, `${fn} is found`);
    assert.deepEqual(ids.filter((i) => /^_[a-z]/.test(i) || ['initSessionKey', 'lockSession', 'sealSnapshot', 'txPut', 'txDelete'].includes(i)), [], fn);
  }
});

/** Calls of initSessionKey, and any other use of the name that could hide one (an alias, a callback). Imports, the declaration and the destructuring of an import don't count. */
function unlockUses(sf: ts.SourceFile): { calls: number; other: number } {
  let calls = 0, other = 0;
  const walk = (n: ts.Node) => {
    if (ts.isIdentifier(n) && n.text === 'initSessionKey') {
      const p = n.parent, g = p.parent;
      if (ts.isCallExpression(p) && p.expression === n) calls++;
      else if (ts.isPropertyAccessExpression(p) && p.name === n && ts.isCallExpression(g) && g.expression === p) calls++;
      else if (!(ts.isImportSpecifier(p) || (ts.isFunctionDeclaration(p) && p.name === n) || (ts.isBindingElement(p) && !p.propertyName && p.name === n))) other++;
    }
    n.forEachChild(walk);
  };
  walk(sf);
  return { calls, other };
}

/** Every place that makes a typed passphrase the live key, and why that is right there. A screen that only CONFIRMS something uses checkPassphraseFor. */
const REAL_UNLOCKS: Record<string, number> = {
  'app/msg/page.tsx': 1, // the unlock of /msg
  'app/page.tsx': 1, // the lock screen
  'src/components/JoinerCeremony.tsx': 2, // its two unlock prompts
  'src/components/SoverentityFrontend.tsx': 2, // a new identity, and a vault restore with no session open
  'src/components/biometric/biometric-seam.ts': 1, // the device unlock
  'src/components/recovery/seedVaultRestore.ts': 1, // a restore under a new passphrase
  'src/components/recovery/vaultPassphraseRestore.ts': 1, // a restore with no session open
  'src/lib/identity/browser-identity.ts': 2, // the same two for callers of the identity class
  'src/lib/identity/client-store.ts': 2, // setting a first passphrase, and a key-file import with no session open
};
test('a fence: initSessionKey is called by the real unlocks listed here and by nothing else', () => {
  const found: Record<string, number> = {}; const hidden: string[] = [];
  const files = [...shippedFiles('app'), ...shippedFiles('src')];
  assert.ok(files.length > 200, `the walk sees the app (${files.length} files)`);
  for (const rel of files) {
    const text = readFileSync(join(ROOT, rel), 'utf8');
    if (!text.includes('initSessionKey')) continue;
    const u = unlockUses(parse(rel, text));
    if (u.calls) found[relative('.', rel)] = u.calls;
    if (u.other) hidden.push(`${rel}: ${u.other}`);
  }
  assert.deepEqual(hidden, [], 'the name is only ever called, never handed on');
  assert.deepEqual(found, REAL_UNLOCKS);
});
test('the fence can see: a plain call, a call through a module, a second call in one file, an alias and a callback', () => {
  const u = unlockUses(parse('x.ts', "import { initSessionKey } from 's'; const { initSessionKey: no } = m; await initSessionKey(a); await store.initSessionKey(b); const f = initSessionKey; run(initSessionKey); /* initSessionKey(c) */"));
  assert.deepEqual(u, { calls: 2, other: 3 });
});
