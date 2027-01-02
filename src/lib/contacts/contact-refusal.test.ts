// src/lib/contacts/contact-refusal.test.ts
// Ledger row 233. A store REFUSAL keeps its own sentence at every catch that replaces an error's text; "didn't finish" never stands in for "refused".
//   A. the mapper, with the REAL classes the store throws (a lookalike object would pass while the real class drifted)
//   B. the matrix: every refusal x every contact-book site never yields that site's fixed fallback
//   C. text is never the key: a plain Error with the old message is not a refusal
//   D. the registry: a new Refus* class fails here until someone says where its sentence comes from
//   E. the update path throws typed refusals only, and the mapper stays a leaf
// Run: npx tsx --test src/lib/contacts/contact-refusal.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { contactRefusalMessage, CONTACT_REFUSAL_MESSAGES as M, type ContactRefusalContext } from './contact-refusal';
import { ContactRefused } from '@/lib/identity/client-store';
import { ContactUpdateRefused } from '@/lib/identity/contact-identity';
import { TrustRefusedError } from '@/lib/trust/apply-trust-transition';
import { CONTACT_FAILURE_MESSAGES, contactFailureMessage, type ContactFailureSite } from '@/components/contact-management-copy';
import { BlockListUnreadableError, BlockNotListableError } from '../trust/block-list-error';

const SRC = resolve(__dirname, '..', '..');
const read = (rel: string) => readFileSync(join(SRC, rel), 'utf8');

type Case = { name: string; make: () => Error; expect: (ctx: ContactRefusalContext) => string };
const CASES: Case[] = [
  { name: 'ContactRefused binding', make: () => new ContactRefused('binding', 'x'), expect: (c) => (c === 'import' ? M.importBinding : c === 'add' ? M.addBinding : M.updateBinding) },
  { name: 'ContactRefused verify-before-trust', make: () => new ContactRefused('verify-before-trust', 'x'), expect: () => M.verifyBeforeTrust },
  { name: 'ContactUpdateRefused binding', make: () => new ContactUpdateRefused('binding', 'x'), expect: () => M.updateBinding },
  { name: 'ContactUpdateRefused verify-before-trust', make: () => new ContactUpdateRefused('verify-before-trust', 'x'), expect: () => M.verifyBeforeTrust },
  { name: 'ContactUpdateRefused identity-immutable', make: () => new ContactUpdateRefused('identity-immutable', 'x'), expect: () => M.identityImmutable },
  { name: 'TrustRefusedError blocked', make: () => new TrustRefusedError(), expect: () => M.blocked },
  { name: 'TrustRefusedError not-mutual', make: () => new TrustRefusedError('not-mutual'), expect: () => M.notMutual },
];

test('A1 each real refusal class maps to its ledgered sentence, by code and reason, in each context', () => {
  for (const c of CASES) for (const ctx of ['import', 'add', 'other'] as const) assert.equal(contactRefusalMessage(c.make(), ctx), c.expect(ctx), `${c.name} @ ${ctx}`);
});

test('A2 the sentences are the ledger row 233 words', () => {
  assert.equal(M.importBinding, 'This card could not be verified — its fingerprint does not match its key, so it was not imported. Ask them to send a fresh one. This can mean it was changed after they signed it.');
  assert.equal(M.addBinding, "This contact wasn't added: its fingerprint doesn't match its public key, so they may not belong to the same person. Check both and try again.");
  assert.equal(M.updateBinding, "Nothing was saved: this contact's fingerprint doesn't match its public key, so the details may have been changed. Check them with the person another way.");
  assert.equal(M.verifyBeforeTrust, 'Verify this person in person or another way before you trust them. Nothing was changed.');
  assert.equal(M.identityImmutable, "Nothing was saved: a contact's fingerprint can't be changed. If they have a new key, add them as a new contact.");
  assert.equal(M.blocked, 'This contact is blocked. Unblock them before trusting them.');
  assert.equal(M.blocked, new TrustRefusedError().message, 'the blocked sentence is the one TrustRefusedError already carried');
  assert.equal(M.notMutual, "Trust opens once you've both added each other.");
  assert.equal(M.notMutual, new TrustRefusedError('not-mutual').message, 'one sentence for the refusal and its error');
  assert.equal(Object.values(M).length, new Set(Object.values(M)).size, 'no two refusals share a sentence');
});

test('A3 a tampered card names the RISK on screen: the import context carries the "changed after they signed it" warning, and no other path says it (it would be false there)', () => {
  const WARNING = /changed after they signed it/;
  assert.match(M.importBinding, WARNING);
  assert.match(contactRefusalMessage(new ContactRefused('binding', 'x'), 'import')!, WARNING, 'the refusal the store throws on import carries the warning');
  assert.match(contactFailureMessage(new ContactRefused('binding', 'x'), 'import'), WARNING, 'and so does what the screen shows');
  for (const [name, text] of [['add', M.addBinding], ['update', M.updateBinding], ['verify-before-trust', M.verifyBeforeTrust], ['blocked', M.blocked], ['not-mutual', M.notMutual], ['identity-immutable', M.identityImmutable]] as const) {
    assert.doesNotMatch(text, /signed/, `${name}: there is no signed card on this path, so a clause about one would be false`);
  }
  // the spec asserts the WARNING is on screen, not just a refusal: its pattern must accept R1 and must NOT accept a refusal without the warning
  const spec = readFileSync(join(SRC, '..', 'e2e', 'beacon-card-import-compat.spec.ts'), 'utf8');
  const m = /const TAMPER = (\/.+\/i);/.exec(spec);
  assert.ok(m, 'the spec still has its TAMPER pattern');
  const TAMPER = new RegExp(m![1].slice(1, m![1].lastIndexOf('/')), 'i');
  assert.match(M.importBinding, TAMPER, 'the spec accepts the screen\'s warning');
  assert.doesNotMatch("This card could not be verified — its fingerprint does not match its key, so it was not imported. Ask them to send a fresh one.", TAMPER, 'and refuses to pass a refusal WITHOUT the warning (that was the #496 regression)');
});

test('B1 every refusal at every contact-book site shows the refusal, never that site\'s fallback', () => {
  const sites = Object.keys(CONTACT_FAILURE_MESSAGES) as ContactFailureSite[];
  assert.ok(sites.length >= 15, `the matrix covers every site (${sites.length})`);
  const quiet = console.error; console.error = () => {};
  try {
    for (const site of sites) for (const c of CASES) {
      const ctx = site === 'import' ? 'import' : site === 'add' ? 'add' : 'other';
      const got = contactFailureMessage(c.make(), site);
      assert.notEqual(got, CONTACT_FAILURE_MESSAGES[site], `${c.name} at ${site} fell to the generic sentence`);
      assert.equal(got, c.expect(ctx), `${c.name} at ${site}`);
    }
  } finally { console.error = quiet; }
});

test('C1 text is never the key: a plain Error carrying a refusal message is not a refusal, and an unknown reason is not either', () => {
  const quiet = console.error; console.error = () => {};
  try {
    for (const msg of ['fingerprint↔key binding failed — refusing to update a contact whose fingerprint does not match its public key', 'verify-before-trust: refusing to promote a contact', 'This contact is blocked. Unblock them before trusting them.']) {
      assert.equal(contactRefusalMessage(new Error(msg)), null);
      assert.equal(contactFailureMessage(new Error(msg), 'edit'), CONTACT_FAILURE_MESSAGES.edit);
    }
  } finally { console.error = quiet; }
  assert.equal(contactRefusalMessage({ code: 'contact-refused', reason: 'something-new' }), null);
  assert.equal(contactRefusalMessage({ code: 'contact-update-refused' }), null);
  assert.equal(contactRefusalMessage(null), null);
  assert.equal(contactRefusalMessage('contact-refused'), null);
});

// D. Every exported Refus* class in src, and where its sentence comes from. Adding one fails this test until it is classified.
const REGISTRY: Record<string, string> = {
  ContactRefused: 'contact-refusal',
  ContactUpdateRefused: 'contact-refusal',
  TrustRefusedError: 'contact-refusal',
  RestoreDomainRefused: 'restore-domain helper (restoreDomainRefusalMessage)',
  RestoreDurableRefused: 'RESTORE_DURABLE_MESSAGE, by code',
  ContactIoRefused: 'contact-io-errors helpers',
  SealedBookRefused: 'contact-io-errors helpers',
  EnvelopeRefused: 'contact-io-errors helpers',
  ArtifactRefused: 'no screen catch: no user outside its own file',
  ProverRefused: 'no screen catch: no user outside its own file',
  SatelliteEnvRefused: 'no screen catch: no user outside its own file',
  PrivateDirRefusedError: 'no screen: the Node adapter (identity/core) only, its message names the folder',
  GiverSetRefused: 'no screen catch: the accept of a giver\'s set turns it into a result reason; a refused message is dropped and nothing is shown',
  LegacyDeviceRefused: "unlock screens: classifyUnlockFailure (reason does-not-open = the screen's own wrong-passphrase line); the set step: LEGACY_DEVICE_COPY.setRefused",
  FileLockRefused: 'no screen catch: nothing reads a v5 backup file yet (sync/vault-v5.ts); its sentence comes with the restore that does',
  IssuedCodeAcceptRefusedError: 'no screen catch: the joiner accept path classes it as missing/full inside the poll seam',
};
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { if (n !== 'node_modules') walk(p, out); }
    else if (/\.(ts|tsx)$/.test(n) && !/\.(test|spec)\.tsx?$/.test(n)) out.push(p);
  }
  return out;
}
test('D1 every exported Refus* error class is in the registry, and the registry has no stale entry', () => {
  const found = new Set<string>();
  for (const f of walk(SRC)) for (const m of readFileSync(f, 'utf8').matchAll(/export class (\w*Refus\w*) extends Error/g)) found.add(m[1]);
  assert.deepEqual([...found].sort(), Object.keys(REGISTRY).sort(), 'a Refus* class was added or removed: say where its screen sentence comes from');
});

test('E1 the update path throws typed refusals only: no plain Error that says "refusing"', () => {
  const store = read('lib/identity/client-store.ts');
  const fn = store.slice(store.indexOf('export async function finalizeContactUpdate'), store.indexOf('Write `ops` in one transaction'));
  assert.ok(fn.length > 500, 'sliced the function');
  assert.equal((fn.match(/throw new ContactUpdateRefused\(/g) || []).length, 5);
  assert.match(fn, /throw new ContactUpdateRefused\('identity-immutable', 'contact identity is immutable: refusing to take the key off/, 'taking the key off a contact carries its reason');
  assert.match(fn, /throw new ContactUpdateRefused\('hand-not-linked', 'hand-not-linked: refusing to show/, 'showing a hand-added contact before the phones are linked carries its reason');
  assert.match(fn, /throw new ContactUpdateRefused\('owner-stamp', 'owner-stamp: refusing to change/, 'the stamp refusal carries its own reason');
  assert.match(fn, /throw new ContactUpdateRefused\('binding', 'fingerprint↔key binding failed/, 'the binding refusal carries the binding reason');
  assert.match(fn, /throw new ContactUpdateRefused\('verify-before-trust', 'verify-before-trust: refusing to promote/, 'the promotion refusal carries its reason');
  assert.doesNotMatch(fn, /throw new Error\(/, 'a plain Error here is a refusal a screen cannot recognise');
  const ident = read('lib/identity/contact-identity.ts');
  assert.match(ident, /throw new ContactUpdateRefused\('identity-immutable'/);
  assert.doesNotMatch(ident, /throw new Error\(/);
});

test('E2 the two add refusals carry their reason; the restore loop still only skips ContactRefused, never an update refusal', () => {
  const store = read('lib/identity/client-store.ts');
  assert.match(store, /throw new ContactRefused\('binding', 'fingerprint↔key binding failed/);
  assert.match(store, /throw new ContactRefused\('verify-before-trust', 'verify-before-trust: refusing to create/);
  assert.match(store, /throw new ContactRefused\('hand-not-linked', 'hand-not-linked: refusing to show/);
  assert.match(store, /if \(!\(e instanceof ContactRefused\)\) throw e;/);
  assert.equal(new ContactUpdateRefused('binding', 'x') instanceof ContactRefused, false);
});

test('E3 the mapper is a leaf: no import, so a public page can use it without loading the store', () => {
  assert.doesNotMatch(read('lib/contacts/contact-refusal.ts'), /^import /m);
});

test('E4 an update refusal inside the plaintext restore loop still STOPS the restore (static slice of the loop + the class relation; no IndexedDB is run here)', () => {
  const store = read('lib/identity/client-store.ts');
  const start = store.indexOf('export async function importPlaintextContacts(');
  const loop = store.slice(start, store.indexOf('export async function importAll(', start));
  assert.ok(loop.length > 800, 'sliced the loop');
  const tryBody = loop.slice(loop.indexOf('try {'), loop.indexOf('} catch (e) {'));
  // The update sits in one helper, blockHere, which both roads of the loop call: for somebody who is here already, and for an entry the add gave back.
  const helper = loop.slice(loop.indexOf('const blockHere = async'), loop.indexOf('const byFingerprint'));
  assert.match(helper, /await updateContactIf\(id, /, 'the helper runs an update, which can refuse');
  assert.doesNotMatch(helper, /\bcatch\b/, 'and swallows nothing');
  assert.deepEqual(loop.match(/blockHere\(\w+\.id\)/g), ['blockHere(match.id)', 'blockHere(stored.id)'], 'two calls in the whole function');
  assert.deepEqual(tryBody.match(/await blockHere\(\w+\.id\)/g), ['await blockHere(match.id)', 'await blockHere(stored.id)'], 'both are awaited inside the same try');
  assert.match(tryBody, /addContact(?:FromFile)?\(/);
  assert.match(loop, /\} catch \(e\) \{[\s\S]*?if \(!\(e instanceof ContactRefused\)\) throw e;\s*skipped\+\+;/, 'only an add refusal is skipped and counted');
  const skips = (e: unknown) => e instanceof ContactRefused;
  assert.equal(skips(new ContactRefused('binding', 'x')), true);
  for (const reason of ['binding', 'verify-before-trust', 'identity-immutable'] as const) assert.equal(skips(new ContactUpdateRefused(reason, 'x')), false, `an update refusal (${reason}) must rethrow and stop the restore`);
});

test('E5 the paste import shows R1 from the shared constant when it refuses the card itself, and nowhere retypes the sentence', () => {
  const cm = read('components/ContactManagement.tsx');
  assert.equal((cm.match(/message: CONTACT_REFUSAL_MESSAGES\.importBinding/g) || []).length, 1);
  assert.doesNotMatch(cm, /could not be verified — its fingerprint/, 'the sentence lives in one place');
});

test('A-not-mutual the refusal for a contact who is not mutual says what opens Trust and NOTHING about the other person (neither side may learn the other\'s state from it)', () => {
  assert.match(M.notMutual, /both added each other/);
  assert.doesNotMatch(M.notMutual, /\b(they|them|their|he|she|hasn't|has not|haven't|never|yet)\b/i, 'no sentence about the other person\'s side');
  assert.equal(contactRefusalMessage({ code: 'trust-refused', reason: 'not-mutual' }), M.notMutual, 'by code and reason, not by instance');
  assert.equal(contactRefusalMessage({ code: 'trust-refused', reason: 'something-else' }), null, 'an unknown reason has no sentence (the caller\'s own fixed sentence is used)');
});

test('E3 the hand-not-linked refusal has its own sentence on both paths (the add and the update)', () => {
  assert.equal(contactRefusalMessage({ code: 'contact-refused', reason: 'hand-not-linked' }), M.handNotLinked);
  assert.equal(contactRefusalMessage({ code: 'contact-update-refused', reason: 'hand-not-linked' }), M.handNotLinked);
});

test('a Remove refused because the block list cannot be read has its own sentence on both screens, and says only what holds: the block stays', () => {
  assert.equal(contactRefusalMessage(new BlockListUnreadableError()), M.blockListUnreadable, 'by the code the store really throws');
  assert.equal(contactFailureMessage(new BlockListUnreadableError(), 'remove'), M.blockListUnreadable);
  assert.equal(contactRefusalMessage(new BlockNotListableError()), M.blockNotListable);
  assert.equal(contactFailureMessage(new BlockNotListableError(), 'remove'), M.blockNotListable);
  assert.match(M.blockListUnreadable, /can't be removed right now\. They stay blocked\.$/);
});
