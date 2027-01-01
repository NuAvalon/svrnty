import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { seedPhraseToMasterSecret } from '../crypto/recovery';
import { seedGenesis } from './seed-genesis';
import { readFirst, readFirstKeys } from './identity-chain';

const hex = (value: Uint8Array) => Buffer.from(value).toString('hex');
const did = '964764805a91835608719728cd1497f8db2c4de1e79bd2f1e323d7cc57cb717d';
const state = '353a29d84f5eb86e36d29dfe9b32222b0c0e2fe2fe2ccda8744d835e53058120';

test('fixed words bind a separate root and lifelong authority to the everyday keys', async () => {
  const master = seedPhraseToMasterSecret('abandon '.repeat(23) + 'art');
  const g = await seedGenesis(master);
  const parsed = readFirst(g.first);
  assert.ok(parsed.ok);
  assert.equal(hex(parsed.value.did), did);
  assert.equal(hex(parsed.value.authorityHash), 'be49aa82d27901b2a0f6ff780a4ca7ca541f2994cc539432f1d7978ab711f939');
  assert.equal(hex(parsed.value.stateHash), state);
  assert.equal(hex(parsed.value.fingerprint), g.fingerprint);
  assert.ok(readFirstKeys(g.firstKeys, parsed.value).ok);
  assert.deepEqual(Object.keys(g).sort(), ['fingerprint', 'first', 'firstKeys', 'keyBundle', 'passphrase', 'pq', 'privateKey', 'publicKey']);
  assert.ok(!('first' in g.keyBundle || 'firstKeys' in g.keyBundle));
});

test('the same words reproduce the document identity and state independently of signature bytes', async () => {
  for (let i = 0; i < 2; i++) {
    const g = await seedGenesis(new Uint8Array(32));
    const parsed = readFirst(g.first);
    assert.ok(parsed.ok);
    assert.equal(hex(parsed.value.did), did);
    assert.equal(hex(parsed.value.stateHash), state);
  }
});

test('only the first encoder consumes the root and no seed secret leaves genesis', () => {
  const keys = readFileSync('src/lib/identity/seed-keys.ts', 'utf8').split('// These signing keys')[1];
  const genesis = readFileSync('src/lib/identity/seed-genesis.ts', 'utf8');
  assert.doesNotMatch(keys + genesis, /\b(console|fetch|localStorage|indexedDB|store\w*|packVault|createKeyVault|JSON|postMessage)\b/);
  assert.deepEqual(keys.match(/\breturn [^;]+;/g), [
    'return bytes;', 'return concatBytes(ed, dsa.publicKey);', 'return bytes;', 'return { first, firstKeys };',
  ]);
  assert.equal(keys.match(/\bencodeFirst\(/g)?.length, 1);
  assert.equal(keys.match(/for \(const bytes of seeds\) bytes.fill\(0\)/g)?.length, 2);
  assert.equal(keys.match(/dsa\?\.secretKey.fill\(0\)/g)?.length, 2);
  assert.match(keys, /kem\?\.secretKey.fill\(0\)/);
  assert.match(keys, /prk.fill\(0\)/);
  assert.deepEqual(genesis.match(/\breturn [^;]+;/g), ['return { publicKey, privateKey, passphrase, fingerprint, pq, keyBundle, first, firstKeys };']);
  assert.doesNotMatch(genesis.slice(genesis.indexOf('const keyBundle:')), /masterSecret|seedPhrase|rootSecret|authoritySecret/);
});

test('every identity writer has an explicit document policy', () => {
  const roads = {
    'src/components/SoverentityFrontend.tsx': 1, // Raw, encrypted and key imports never make a document.
    'src/components/recovery/seedVaultRestore.ts': 1, // Only verified modern words.
    'src/lib/identity/browser-identity.ts': 3, // Sign-up only, never update or import.
    'src/lib/identity/client-store.ts': 3, // Definition and two backup imports.
    'src/lib/identity/core.ts': 4, // Private method and three paths, only sign-up writes the file.
  };
  const found: Record<string, number> = {};
  const writers: string[] = [];
  for (const dir of ['src', 'app']) {
    for (const path of readdirSync(dir, { recursive: true, encoding: 'utf8' })) {
      if (!/\.tsx?$/.test(path) || /\.(test|d)\.tsx?$/.test(path)) continue;
      const file = dir + '/' + path;
      const text = readFileSync(file, 'utf8');
      const count = text.match(/\bstoreIdentity\(/g)?.length;
      if (count) found[file] = count;
      if (/\bstoreOwnDocument\b/.test(text)) writers.push(file);
      if (file.endsWith('/browser-identity.ts') || file.endsWith('/core.ts')) {
        assert.doesNotMatch(text.split('async importIdentity(')[1], /storeOwnDocument|\.document\b|encodeSeedDocument/);
      }
    }
  }
  assert.deepEqual(found, roads);
  assert.deepEqual(writers.sort(), [
    'src/components/recovery/seedVaultRestore.ts', 'src/lib/identity/browser-identity.ts', 'src/lib/identity/client-store.ts',
  ]);
});
