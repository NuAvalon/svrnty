// src/lib/identity/contact-key-writers.test.ts
// A LIST AND A GUARD. No road in the app may replace the key of a contact that already has one without the identity hold knowing: a new key
// is a new contact. That holds today because every write of a contact row goes through a short list of places, and every update among them
// passes one guard. This file walks the source and pins that list. A writer it does not know turns it red: before adding the new place here,
// show that it can't replace a stored key, or that it writes the identity hold in the same commit.
// Reads source text only; runs nothing of the app. Run: npx tsx --test src/lib/identity/contact-key-writers.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..', '..');
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const sources = (): Array<{ rel: string; text: string }> => {
  const out: Array<{ rel: string; text: string }> = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) { if (n !== 'node_modules') walk(p); }
      else if (/\.(ts|tsx)$/.test(n) && !/\.(test|spec|selftest)\.tsx?$/.test(n) && !/test-kit\.ts$/.test(n)) out.push({ rel: p.slice(ROOT.length + 1), text: stripComments(readFileSync(p, 'utf8')) });
    }
  };
  walk(join(ROOT, 'src'));
  walk(join(ROOT, 'app'));
  return out;
};
const count = (text: string, re: RegExp): number => (text.match(re) ?? []).length;
const perFile = (files: Array<{ rel: string; text: string }>, re: RegExp): Record<string, number> =>
  Object.fromEntries(files.map((f) => [f.rel, count(f.text, re)] as const).filter(([, n]) => n > 0));
const textOf = (files: Array<{ rel: string; text: string }>, rel: string): string => {
  const f = files.find((x) => x.rel === rel);
  assert.ok(f, `${rel} is gone: the list of writers must be made again`);
  return f.text;
};
const STORE = 'src/lib/identity/client-store.ts';

test('W1 a contact row is written to the app\'s store in eight known places by a sealed commit, in one by a raw transaction, and nowhere else', () => {
  const files = sources();
  // One operation of a sealed commit that stores a contact row.
  assert.deepEqual(perFile(files, /\{\s*store:\s*'contacts'\s*,\s*value\b/g), { 'src/lib/identity/contact-cas.ts': 1, [STORE]: 7 },
    'a new place writes a contact row: show it can\'t replace a stored key (or writes the identity hold in the same commit), then add it here');
  // The other shape: a raw transaction on the contacts object store. One place opens it by name: the index migration, which gives each
  // row a new index value and no key. One place clears every store: the owner's "delete everything".
  assert.deepEqual(perFile(files, /objectStore\(\s*['"]contacts['"]\s*\)/g), { [STORE]: 1 }, 'a raw transaction on the contacts store goes round every guard');
  assert.deepEqual(perFile(files, /objectStore\(name\)\.clear\(\)/g), { [STORE]: 1 }, 'one place clears every store');
  // The generic write helpers are never called with the contacts store.
  assert.deepEqual(perFile(files, /\btx(Put|PutIfAbsent|Add|Delete)(<[^>]*>)?\(\s*['"]contacts['"]/g), {}, 'a generic write helper on the contacts store goes round every guard');
});

test('W2 every update passes the one guard: the fingerprint never changes, and the keys must fit it', () => {
  const files = sources();
  const store = textOf(files, STORE);
  const guard = store.slice(store.indexOf('export async function finalizeContactUpdate('));
  const body = guard.slice(0, guard.indexOf('\nexport '));
  assert.match(body, /assertFingerprintUnchanged\(existing\.fingerprint, next\.fingerprint\);/, 'the fingerprint of a row is never replaced');
  assert.match(body, /fingerprintMatchesKey\(next\.fingerprint, pk, \{ kem_public_key: next\.pq_kem_public_key, sig_public_key: next\.pq_sig_public_key \}\)/, 'all the keys of the new row must fit the fingerprint');
  assert.match(body, /if \(!bound && !isExactBlockUpdate\(existing, next\)\)/, 'the one exception is exactly the Block patch');
  // The guard has three callers: the two generic updates' finalize, and the update of several rows in one commit.
  assert.equal(count(store, /finalizeContactUpdate\(/g), 4, 'the guard itself and its three callers');
  const cas = textOf(files, 'src/lib/identity/contact-cas.ts');
  assert.ok(cas.indexOf('await io.finalize(existing, built)') > 0 && cas.indexOf('await io.finalize(existing, built)') < cas.indexOf("{ store: 'contacts', value: stored }"), 'the generic update calls the guard before its only write');
  const rule = textOf(files, 'src/lib/identity/contact-identity.ts');
  assert.match(rule, /if \(!before\) return;/, 'only a row without a fingerprint may gain one');
  assert.match(rule, /if \(after !== before\) \{\s*throw new ContactUpdateRefused\('identity-immutable'/);
});

test('W3 who a contact is (its person and current fingerprint) is stored in one list, written in one place', () => {
  const files = sources();
  // The write is the sealed value under the list's settings key; a read pins the same key without a value.
  assert.deepEqual(perFile(files, /value:\s*\{\s*key:\s*provenIdentitiesSettingKey\(/g), { [STORE]: 1 }, 'the proven identities are sealed in one function');
});

test('W4 the known writers outside the app\'s store, and the road that will replace a key', () => {
  const files = sources();
  // The headless store (the Node client) replaces the keys of an existing fingerprint and leaves the binding check to its callers.
  assert.deepEqual(perFile(files, /this\.data\.contacts\[i\]\s*=/g), { 'src/lib/headless/headless-store.ts': 2 }, 'the headless store writes a contact row in two known places');
  // The one function that accepts a new key for the same person has no caller. The day it gets one, that caller writes the identity hold
  // in the same commit as the key change, and this line changes with it.
  assert.deepEqual(perFile(files, /\bverifyRotationSuccessor\(/g), { 'src/lib/trust/contact-update.ts': 1 }, 'a key change now has a caller: it must write the identity hold in the same commit');
});
