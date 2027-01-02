// What a failed restore left on the device: the verdict from two snapshots. A snapshot that could not be read is "unknown", never "unchanged".
// Run: node --import tsx --test src/lib/identity/restore-writes.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { restoreWritesVerdict, restoreWritesOf, tagRestoreWrites, type OwnerSnapshot } from './restore-writes';
import { STORED_THINGS } from './sealed-stores';

const snap = (over: Partial<Record<string, { n: number; d: string }>> = {}): OwnerSnapshot => ({
  identities: { n: 1, d: 'a' }, keys: { n: 1, d: 'b' }, contacts: { n: 2, d: 'c' }, 'contact-manifest': { n: 1, d: 'd' },
  ...(over as OwnerSnapshot),
});

test('W1 identical snapshots = none; a different count or digest in ANY place = some', () => {
  assert.equal(restoreWritesVerdict(snap(), snap()), 'none');
  assert.equal(restoreWritesVerdict(snap(), snap({ contacts: { n: 3, d: 'c' } })), 'some', 'a row added');
  assert.equal(restoreWritesVerdict(snap(), snap({ keys: { n: 1, d: 'changed' } })), 'some', 'a row rewritten');
  assert.equal(restoreWritesVerdict(snap({ keys: { n: 0, d: 'e' } }), snap()), 'some', 'a first write on an empty store');
  const withExtra = { ...snap(), shards: { n: 1, d: 'z' } };
  assert.equal(restoreWritesVerdict(snap(), withExtra), 'some', 'a place only one side has');
});

test('W2 a snapshot that could not be read (either side) is unknown, never none', () => {
  assert.equal(restoreWritesVerdict(null, snap()), 'unknown');
  assert.equal(restoreWritesVerdict(snap(), null), 'unknown');
  assert.equal(restoreWritesVerdict(null, null), 'unknown');
});

test('W3 the verdict rides on the thrown error and is read back from it; an untagged error has none', () => {
  const e = new Error('boom');
  assert.equal(restoreWritesOf(e), undefined);
  tagRestoreWrites(e, 'some');
  assert.equal(restoreWritesOf(e), 'some');
  assert.equal(restoreWritesOf('a string'), undefined);
  assert.equal(restoreWritesOf(null), undefined);
  assert.doesNotThrow(() => tagRestoreWrites('a string', 'none'));
});

// The order in importAllWithPassword: the owner-domain check, then the session, then the snapshot, then the first owner-record write; and the failure path.
const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
const fn = (() => {
  const a = src.indexOf('export async function importAllWithPassword(');
  const b = src.indexOf('/**\n * Persist an already-decrypted .svrnty VaultContents', a);
  assert.ok(a >= 0 && b > a, 'importAllWithPassword is found');
  return src.slice(a, b);
})();
const at = (s: string) => { const i = fn.indexOf(s); assert.ok(i >= 0, `${s} is in importAllWithPassword`); return i; };

test('W4 the snapshot is taken after the session step and before the first write; an unreadable snapshot is null, and the failure is tagged from a comparison', () => {
  assert.ok(at('initSessionKey(use)') < at('snapshotOwnerRows(fingerprint)'), 'the snapshot comes after the session step');
  assert.ok(at('snapshotOwnerRows(fingerprint)') < at('importAll(backup)'), 'and before the first write');
  assert.match(fn, /try \{ before = await snapshotOwnerRows\(fingerprint\); \} catch \{ before = null; \}/, 'a snapshot that throws is null (unknown)');
  assert.match(fn, /try \{ after = await snapshotOwnerRows\(fingerprint\); \} catch \{ after = null; \}/, 'so is the compare side');
  assert.match(fn, /tagRestoreWrites\(err, restoreWritesVerdict\(before, after\)\)/, 'the verdict is the comparison of the two');
});

// The screen's mapping from the verdict to a sentence: an unreadable comparison must NEVER reach "nothing saved".
const screen = readFileSync(new URL('../../components/SoverentityFrontend.tsx', import.meta.url), 'utf8');

test('W5 the handler maps none -> nothing saved, some -> part saved, anything else (unknown) -> may have been saved', () => {
  const a = screen.indexOf('const writes = restoreWritesOf(err);');
  assert.ok(a >= 0, 'the handler reads the verdict');
  const h = screen.slice(a, a + 700);
  assert.match(h, /writes === 'none' \? new RestoreStoppedNothingSaved\(\) : writes === 'some' \? new RestoreStoppedPartway\(\) : new RestoreMayHaveSaved\(\)/);
  assert.match(h, /classifyRestoreFailure\(err\)\.code === 'unknown'/, 'only an error nobody classified is read this way');
  assert.match(h, /!isRestoreDomainRefusal\(err\)/, 'a refusal is never read this way');
});

test('W6 the snapshot covers every place importAll writes for the owner, and every owner-sealed settings record from the one list', () => {
  const a = src.indexOf('export async function snapshotOwnerRows(');
  assert.ok(a >= 0, 'snapshotOwnerRows is found');
  const body = src.slice(a, src.indexOf('\n}\n', a));
  const pictured = STORED_THINGS.filter((t) => t.snapshot).map((t) => t.name);
  for (const place of ['identities', 'keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth', 'contacts', 'contact-manifest']) assert.ok(pictured.includes(place), `${place} is in the snapshot`);
  const list = src.slice(src.indexOf('export const OWNER_SEALED_SETTINGS = ['), src.indexOf('\n] as const', src.indexOf('export const OWNER_SEALED_SETTINGS = [')));
  const names = [...list.matchAll(/\{ name: '([a-z-]+)'/g)].map((m) => m[1]);
  assert.ok(names.length >= 32, `the sealed records are found (${names.length})`);
  for (const n of names) assert.ok(pictured.includes(n), `${n} is in the snapshot`);
  assert.match(body, /for \(const \{ thing, place \} of snapshotPlaces\(STORED_THINGS\)\) \{/, 'every marked entry of the table, and no list of its own');
  assert.match(body, /out\[place\] = \{ n: seen\.length/, 'each is a place of its own in the snapshot');
});

test('W7 a restore renews the install marker only AFTER the identity is stored, so a failed first owner write reads as "none"; the vault path keeps its lock check before any write', () => {
  const body = (name: string) => {
    const a = src.indexOf(`export async function ${name}(`);
    assert.ok(a >= 0, `${name} is found`);
    return src.slice(a, src.indexOf('\n}\n', a));
  };
  for (const [name, fp] of [['importAll', 'fingerprint'], ['importVaultContentsReport', 'fp']] as const) {
    const b = body(name);
    const store = b.indexOf(`await storeIdentity(${fp},`), renew = b.indexOf(`await renewInstall(${fp});`);
    assert.ok(store >= 0 && renew >= 0, `${name}: both writes are found`);
    assert.ok(store < renew, `${name}: the install marker is renewed after the identity`);
  }
  const v = body('importVaultContentsReport');
  assert.ok(v.indexOf("if (!_sessionKey) throw new Error('Session locked');") >= 0, 'the vault path checks the session itself');
  assert.ok(v.indexOf("if (!_sessionKey) throw new Error('Session locked');") < v.indexOf('await storeIdentity(fp,'), 'and before its first write');
});
