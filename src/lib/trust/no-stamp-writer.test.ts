// A verification stamp is written by ONE entry (ownerVerifyContact) and read through ONE decision (ownerHasVerified). This is a static guard: it
// counts who may call what, so a new caller, a direct write, or a stamp option on the Grow admit fails here.
// NOT covered, said plainly: a whole hostile object spread into a record is invisible to a text scan; the store's own refusal (owner-stamp-store.test.ts)
// is what catches that, at run time, for every caller. And this counts callers; it cannot tell whether a caller is the owner's own tap.
//   npx tsx --test src/lib/trust/no-stamp-writer.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC = new URL('../../', import.meta.url).pathname;
const APP = new URL('../../../app/', import.meta.url).pathname;
const ROOT = new URL('../../../', import.meta.url).pathname;

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { sourceFiles(p, out); continue; }
    if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
    out.push(p);
  }
  return out;
}
/** Code only: block comments and the rest of a line after `//` are dropped, so a sentence that names a function is not a call. */
function code(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').split('\n').map((l) => l.replace(/(^|[^:'"`])\/\/.*$/, '$1')).join('\n');
}
const FILES = [...sourceFiles(SRC), ...sourceFiles(APP)].map((f) => ({ path: f.replace(ROOT, ''), code: code(readFileSync(f, 'utf8')) }));
const hits = (re: RegExp) => FILES.map((f) => ({ path: f.path, n: (f.code.match(re) || []).length })).filter((h) => h.n > 0).sort((a, b) => a.path.localeCompare(b.path));

test('ownerVerifyContact has exactly two callers, the two Verify screens, one call each', () => {
  const calls = hits(/\bownerVerifyContact\(/g).filter((h) => h.path !== 'src/lib/identity/client-store.ts');
  assert.deepEqual(calls, [
    { path: 'app/page.tsx', n: 1 },
    { path: 'src/components/ContactManagement.tsx', n: 1 },
  ]);
});

test('addContactFromProvenRestore has exactly one caller, inside the vault restore in client-store.ts', () => {
  const store = FILES.find((f) => f.path === 'src/lib/identity/client-store.ts')!;
  const calls = hits(/\baddContactFromProvenRestore\(/g);
  assert.deepEqual(calls, [{ path: 'src/lib/identity/client-store.ts', n: 2 }], 'its definition and its one call');
  const at = store.code.indexOf('restoreVaultContacts(contacts, (contact, backAsKnown, blockTightened) => addContactFromProvenRestore(');
  assert.ok(at > 0, 'the one call is the vault restore\'s contact loop');
});

test('the group add of the restore keeps stamps too: exactly one caller, the same vault restore, beside the single one', () => {
  const store = FILES.find((f) => f.path === 'src/lib/identity/client-store.ts')!;
  assert.deepEqual(hits(/\baddPlainFromProvenRestore\(/g), [{ path: 'src/lib/identity/client-store.ts', n: 2 }], 'its definition and its one call');
  assert.match(store.code, /addContactFromProvenRestore\(fp, contact, backAsKnown, blockTightened\), \{ size: KEYED_GROUP, add: \(group\) => addPlainFromProvenRestore\(fp, group\) \}\);/);
  assert.deepEqual(hits(/\bdraftOfAdd\(/g), [{ path: 'src/lib/identity/client-store.ts', n: 3 }], 'both adds ask the same questions: the definition, the single add, the group');
  assert.deepEqual(hits(/\brestoredAs\(/g), [{ path: 'src/lib/identity/client-store.ts', n: 3 }]);
  assert.deepEqual(hits(/\bjudgeAdd\(/g), [{ path: 'src/lib/identity/client-store.ts', n: 3 }]);
});

test('the vault restore that uses it is started from ONE place: the step that rebuilds the fingerprint from the secret keys first', () => {
  assert.deepEqual(hits(/\bimportVaultContentsReport\(/g), [
    { path: 'src/components/recovery/vaultPassphraseRestore.ts', n: 1 },
    { path: 'src/lib/identity/client-store.ts', n: 2 }, // its definition, and the wrapper importVaultContents
  ]);
  assert.deepEqual(hits(/\bimportVaultContents\(/g), [{ path: 'src/lib/identity/client-store.ts', n: 1 }], 'nothing the app ships calls the wrapper: only its definition is here');
  const proven = FILES.find((f) => f.path === 'src/components/recovery/vaultPassphraseRestore.ts')!.code;
  const rebuilt = proven.indexOf('= await reconstructCanonicalIdentityForRestore('), handedOn = proven.indexOf('return importVaultContentsReport(contents, derivedFp)');
  assert.ok(rebuilt > 0 && handedOn > rebuilt, 'the keys are proven first, and the fingerprint handed on is the rebuilt one');
});

test('only the entry builds a stamp (ownerVerifyPersistPatch / buildOwnerVerifyMeta have one non-test caller)', () => {
  const callers = hits(/\b(ownerVerifyPersistPatch|buildOwnerVerifyMeta)\(/g).filter((h) => h.path !== 'src/lib/trust/trust-recipe.ts');
  assert.deepEqual(callers, [{ path: 'src/lib/identity/client-store.ts', n: 1 }]);
});

test('no component and no page names owner_verify; the files that do are the builder, the projection, the type, and the store', () => {
  const allowed = new Set([
    'src/lib/trust/trust-recipe.ts', 'src/lib/trust/contact-edge.ts', 'src/lib/trust/types.ts', 'src/lib/trust/owner-made-state.ts', 'src/lib/identity/client-store.ts',
  ]);
  const named = hits(/\bowner_verify\b/g).map((h) => h.path);
  assert.deepEqual(named.filter((p) => !allowed.has(p)), [], 'a screen or helper reads or writes the stamp directly');
  assert.deepEqual(named.filter((p) => p.startsWith('src/components/') || p.startsWith('app/')), []);
});

test('every screen reads a mark through ownerHasVerified (it is called, and the reader of the raw stamp is one function)', () => {
  const readers = hits(/\bownerHasVerified\(/g).map((h) => h.path);
  for (const must of ['src/components/TrustMap.tsx', 'src/components/ContactManagement.tsx']) assert.ok(readers.includes(must), `${must} reads the mark through the one decision`);
  // The one place that reads the stamp's own fields to decide is stampMatchesKey (via ownerHasVerified); nothing else compares owner_verified_at.
  const raw = hits(/\bowner_verified_at\b/g).map((h) => h.path).filter((p) => !['src/lib/trust/trust-recipe.ts', 'src/lib/trust/types.ts', 'src/lib/trust/owner-made-state.ts'].includes(p));
  assert.deepEqual(raw, [], 'something outside the one decision reads the stamp time');
});

test('Grow admit takes no verify choice (no option, no caller passes one, no stamp is built there)', () => {
  const gate = FILES.find((f) => f.path === 'src/lib/trust/grow-gate.ts')!.code;
  assert.doesNotMatch(gate, /\bverify\??\s*:/, 'AdmitOptions has no verify option');
  assert.doesNotMatch(gate, /\bopts\.verify\b/);
  assert.doesNotMatch(gate, /ownerVerifyPersistPatch|owner_verify/);
  const panel = FILES.find((f) => f.path === 'src/components/GrowGatePanel.tsx')!.code;
  assert.doesNotMatch(panel, /\bverify\s*:/, 'the panel passes no verify');
});

test('addContact and addContactFromProvenRestore are thin wrappers over ONE body, differing only in the flag (and the restore\'s "came back as known" call)', () => {
  const store = FILES.find((f) => f.path === 'src/lib/identity/client-store.ts')!.code;
  const wrapper = (head: string) => {
    const a = store.indexOf(head);
    assert.ok(a > 0, `${head} exists`);
    return store.slice(store.indexOf('{', store.indexOf(')', a + head.length)), store.indexOf('\n}\n', a) + 3).replace(/\s+/g, ' ').trim();
  };
  assert.match(wrapper('export async function addContact('), /^\{ return addContactChecked\(ownerFingerprint, contact, false\); \}$/);
  assert.match(wrapper('export async function addContactFromProvenRestore('), /^\{ return addContactChecked\(ownerFingerprint, contact, true, backAsKnown, blockTightened\); \}$/);
  const within = store.slice(store.indexOf('export async function addContactWithin('), store.indexOf('\n}\n', store.indexOf('export async function addContactWithin(')));
  assert.match(within, /await addContactChecked\(ownerFingerprint, contact, false, undefined, undefined, \(r, snap\) => \{ newId = r\.id; return extra\(r, snap\); \}, undefined, options\?\.askBlockList, undefined, source\);/, 'the add with extra rows never keeps a stamp either');
  assert.match(wrapper('export async function addContactFromFile('), /^\{ return addContactChecked\(ownerFingerprint, \{ \.\.\.contact, metadata: withKnowOrigin\(withStartChoice\(contact\.metadata, 'pending'\), 'file'\) as ContactRecord\['metadata'\] \}, false\); \}$/, 'the file road is the plain add with the pending start and the file road marked, no stamp kept');
  // The hand-add dialog's entry: ONE call, never keeping a stamp (false), the person stamped pending and the road marked 'hand' before the start rule, so no default is read.
  const byHand = wrapper('export async function addContactByHand(');
  assert.match(byHand, /const record = await addContactChecked\(ownerFingerprint, \{ \.\.\.contact, metadata: withKnowOrigin\(withStartChoice\(contact\.metadata, 'pending'\), 'hand'\) as ContactRecord\['metadata'\] \}, false, undefined, undefined, undefined, \(\) => \{ here = true; \}, async \(person\) => \(last = await blockStanding\(ownerFingerprint, person\)\), document\);/);
  assert.match(byHand, /if \(here\) throw new ContactAlreadyHere\(record\);/, 'a person already a contact is refused, never returned as if added');
  assert.equal((byHand.match(/\baddContactChecked\(/g) || []).length, 1);
  assert.equal((store.match(/\baddContactChecked\(/g) || []).length, 6, 'its definition, the four wrappers and the hand-add\'s one call, no other caller');
});

test('the stamp-change refusal and the create refusal are still in the store, and the entry is the only user of the allow flag', () => {
  const store = FILES.find((f) => f.path === 'src/lib/identity/client-store.ts')!.code;
  assert.match(store, /!opts\?\.stampEntry && ownerStampChanged\(existing, next\)/);
  assert.match(store, /!keepStamp && carriesOwnerStamp\(contact\)/);
  assert.equal((store.match(/stampEntry:\s*true/g) || []).length, 1, 'one place sets the allow flag');
  const flag = store.indexOf('stampEntry: true');
  assert.ok(store.lastIndexOf('const ownerVerifyCasIO', flag) > 0 && flag - store.lastIndexOf('const ownerVerifyCasIO', flag) < 200, 'the flag is set only in the entry\'s own CAS');
  // Verify makes a stamp and ending Verify and Trust can only remove one.
  // carryStamp can only move a stamp naming exactly this id to current_fp with
  // the same time and method. It cannot make one or change what one says.
  assert.equal((store.match(/\bownerVerifyCasIO\b/g) || []).length, 4, 'its definition and its three users');
  assert.ok(store.includes('await casWithin(ownerVerifyCasIO, answer.id, (row) => carryStamp(row, currentId), extra)'));
  assert.match(store, /await casWithin\(ownerVerifyCasIO, contact\.id, \(c\) => withoutVerifyAndTrust\(c\), async \(snap\) =>/);
  assert.match(store, /return casWithin\(contactCasIO, id, decide, extra\);/, 'every other write with extra rows keeps the gate');
});
