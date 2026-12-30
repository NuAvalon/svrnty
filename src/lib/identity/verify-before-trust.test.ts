// pt5 verify-before-trust SINK gate (survivor-safety: going from Known to
// Trusted takes a deliberate step of its own). Trust promotion OR creation MUST require a
// REAL owner-verification. Gated BY CONSTRUCTION at the two write sinks (updateContact promotion +
// addContact creation) so no caller path (bulk-select Trust, TrustMap toggle, card dialog, import,
// future) can reach trusted-unverified. Static source guard (same style as blocker-c-failclosed.test.ts):
// the runtime enforces it via the throw; this test stops a future change from silently removing the gate.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');

function bodyOf(fn: string): string {
  const exported = src.indexOf(`export async function ${fn}(`);
  const start = exported >= 0 ? exported : src.indexOf(`async function ${fn}(`);
  assert.ok(start >= 0, `${fn} not found`);
  const body = src.slice(start, src.indexOf('\nexport ', start + 1));
  assert.ok(body.length > 0, `${fn} body empty`);
  return body;
}

// The promotion gate lives in finalizeContactUpdate, which the compare-and-swap runs on EVERY attempt before it encrypts and commits.
function gateBody(): string {
  const start = src.indexOf('async function finalizeContactUpdate(');
  assert.ok(start >= 0, 'finalizeContactUpdate not found');
  const body = src.slice(start, src.indexOf('\n}\n', start) + 3);
  assert.ok(body.length > 100, 'finalizeContactUpdate body empty');
  return body;
}
const casSrc = readFileSync(new URL('./contact-cas.ts', import.meta.url), 'utf8');

test('updateContact gates the unverified→trusted PROMOTION on a real owner-verify (fail-closed)', () => {
  const body = gateBody();
  assert.match(body, /verify-before-trust/, 'pt5 gate marker must be present');
  assert.match(body, /trustGrantRefused\(wasTrusted, nowTrusted, next/, 'must check the real owner-verify, through the ONE decision both sinks share');
  assert.match(body, /wasTrusted/, 'must gate the TRANSITION only (re-saving an already-trusted contact passes — non-regression)');
  assert.match(body, /throw new ContactUpdateRefused\('verify-before-trust', /, 'must throw (fail-closed) on an unverified promotion, typed so a screen can tell a refusal from a failure');
});

test('EVERY contact update path reaches that gate: updateContact and updateContactIf both run through the compare-and-swap, which finalizes each attempt before it encrypts', () => {
  assert.match(bodyOf('updateContact'), /casUpdateWith\(contactCasIO, /, 'updateContact goes through the compare-and-swap');
  assert.match(bodyOf('updateContactIf'), /casUpdateWith\(contactCasIO, /, 'updateContactIf (a new write path) goes through it too');
  assert.match(src, /finalize: \(existing, next\) => finalizeContactUpdate\(existing, next\),/, 'the store wires the gate in as the finalize step');
  const loop = casSrc.slice(casSrc.indexOf('export async function casUpdateWith'));
  const iFinalize = loop.indexOf('await io.finalize(existing, built)');
  const iEncrypt = loop.indexOf('await io.encrypt(next)');
  const iCommit = loop.indexOf('await io.commit(');
  assert.ok(iFinalize > 0 && iFinalize < iEncrypt && iEncrypt < iCommit, 'finalize runs before encrypt and commit, inside the attempt loop');
  assert.doesNotMatch(src.slice(src.indexOf('const contactCasIO'), src.indexOf('function assertUnlockedForContactWrite')), /finalize: \(\w+, \w+\) => \w+,/, 'the finalize step is not replaced by a pass-through');
});

test('addContact gates CREATING a trusted contact on a real owner-verify (fail-closed)', () => {
  const fn = (name: string) => bodyOf(name).split('\n}\n')[0];
  const body = fn('judgeAdd');
  assert.match(body, /trustGrantRefused\(false, addTrusted, record/, 'must check the real owner-verify on create, through the ONE decision both sinks share');
  assert.match(body, /if \(!keepStamp\) \{\s*throw new ContactRefused\('verify-before-trust', /, 'must throw (fail-closed) on an unverified trusted-create');
  // Every add reaches it: the single one before its first write, the owner's restore in each attempt, one by one or in a group.
  const add = fn('addContactChecked'); // addContact and addContactFromProvenRestore are thin wrappers over this one body
  const asked = add.indexOf('if (!keepStamp) ({ record } = await judgeAdd(ownerFingerprint, record, false, sealed));');
  assert.ok(asked > 0 && asked < add.indexOf('casRetry('));
  assert.match(add, /if \(keepStamp\) \{[^}]*\(\{ record, weakened \} = await restoredAs\(/);
  assert.match(fn('restoredAs'), /return judgeAdd\(ownerFingerprint, record, true, /);
  const group = fn('addPlainFromProvenRestore');
  assert.ok(group.indexOf('await restoredAs(') > 0 && group.indexOf('await restoredAs(') < group.indexOf('sealedCommit('));
});

test('addKeylessContactsFromFile, the add for a whole group, has the same gate for each person, before anything is written (fail-closed)', () => {
  const body = bodyOf('addKeylessContactsFromFile');
  const gate = body.search(/if \(trustGrantRefused\(false, claimsTrust\(record\), record/);
  assert.ok(gate > 0, 'must ask the ONE decision for each record of the group');
  assert.match(body.slice(gate), /^[^\n]*\n\s*throw new ContactRefused\('verify-before-trust', /, 'must throw (fail-closed) on an unverified trusted-create');
  const write = body.indexOf('sealedCommit(');
  assert.ok(write > gate, 'the whole group is checked before the first commit');
});

test('the gate reads the REAL owner-verify (ownerHasVerified), NOT the top-level trusted-since stamp', () => {
  // ownerHasVerified (trust-recipe) reads owner_verified_at / verification.verified_at(method in_person|
  // other_channel) — NEVER the top-level contact.verified_at a bare trust-toggle auto-stamps. The gate
  // must not be satisfiable by that stamp.
  assert.match(src, /import \{ trustGrantRefused[^}]*\} from '\.\.\/trust\/trust-recipe'/, 'imports the one shared decision (which reads the real verify predicate)');
  assert.doesNotMatch(gateBody(), /\.verified_at/, 'the promotion gate must not read a top-level verified_at stamp');
});
