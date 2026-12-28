// src/lib/identity/gate-waiting-document-static.test.ts
// Source pins and UI-caller wiring for the waiting-document road, without the cryptographic fixture.
// Run: npx tsx --test src/lib/identity/gate-waiting-document-static.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sheetCommit } from '../../components/joiner-sheet-commit';
import { gateExistingIdentityLine, gateHeldIdentityLine, gateOwnIdentityLine, joinerExistingIdentityLine, joinerHeldIdentityLine, joinerOwnIdentityLine } from '../contacts/identity-collision-copy';
import type { AdmitIdentityOutcome } from './client-store';

const root = join(__dirname, '..', '..', '..');
const read = (p: string) => readFileSync(join(root, p), 'utf8');

test('the collision sentences are the exact screen variants', () => {
  assert.equal(joinerHeldIdentityLine('Bob'), "This person wasn't let in, and nobody in your contacts was changed. Ask Bob in person before you do anything else.".replace('This person', 'This card').replace("wasn't let in", "wasn't added"));
  assert.equal(joinerOwnIdentityLine, "This card carries your own identity with other keys, so it wasn't added. Nobody in your contacts was changed.");
  assert.equal(joinerExistingIdentityLine('Bob'), "svrnty didn't take this card's identity for Bob. Ask Bob in person before you do anything else.");
  assert.equal(joinerExistingIdentityLine(''), 'svrnty didn\'t take this card\'s identity for the contact listed as "Unnamed". Ask them in person before you do anything else.');
  assert.equal(gateHeldIdentityLine('Bob'), "This person wasn't let in, and nobody in your contacts was changed. Ask Bob in person before you do anything else.");
  assert.equal(gateHeldIdentityLine(' '), 'This person wasn\'t let in, and nobody in your contacts was changed. Its identity belongs to a contact listed as "Unnamed". Ask them in person before you do anything else.');
  assert.equal(gateOwnIdentityLine, "This answer carries your own identity with other keys, so the person wasn't let in. Nobody in your contacts was changed.");
  assert.equal(gateExistingIdentityLine('Bob'), "svrnty didn't take the identity in Bob's answer. Ask Bob in person before you do anything else.");
  assert.equal(gateExistingIdentityLine(''), 'svrnty didn\'t take the identity in the answer of the contact listed as "Unnamed". Ask them in person before you do anything else.');
});

test('sheetCommit hands the document input through and returns the identity outcome of the committed accept', async () => {
  const outcome: AdmitIdentityOutcome = { kind: 'collision', collision: 'held-did', heldId: 'held' };
  const document = { card: null };
  let seen: unknown;
  const commit = sheetCommit('owner', {
    fingerprint: 'f'.repeat(64), displayName: 'Ann', publicKeyArmored: 'pub', epoch: 0, inviteNonce: 'code', mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'scanned_giver',
  }, null, {
    accept: async (_owner, _peer, deps) => ({ identity: await deps.admit(undefined) }) as never,
    acceptDeps: (admit) => ({ admit }) as never,
    admit: async (...args: unknown[]) => { seen = args[6]; return outcome; },
    lensRows: () => async () => ({ expects: [], ops: [] }),
  }, document as never);
  const result = await commit({ on: true, expected: 'none', answer: { answered: true } });
  assert.equal(seen, document);
  assert.equal((result as { identity?: unknown }).identity, outcome);
});

test('both UI callers catch the named collision as itself and use the outcome of the committed attempt', () => {
  const gate = read('src/components/GrowGatePanel.tsx');
  const joiner = read('src/components/JoinerCeremony.tsx');
  for (const [name, source] of [['gate', gate], ['joiner', joiner]] as const) {
    assert.match(source, /end\.error instanceof AdmitIdentityCollisionError/, `${name}: the named error is caught as itself`);
    const generic = source.indexOf(name === 'gate' ? 'admitBlockedMessage(end.error)' : 'joinerFailureMessage(end.error)');
    assert.ok(generic === -1 || source.indexOf('end.error instanceof AdmitIdentityCollisionError') < generic, `${name}: it is not folded into the general failure first`);
  }
  assert.match(gate, /identityOutcome = await admitWithVisibility/);
  assert.match(gate, /identityOutcome\?\.kind === 'collision'/);
  assert.match(joiner, /end\.result\.identity/);
  assert.match(joiner, /setIdentityCollisionNote\(collisionLine\)/);
});



test('U2/U11 source pins: repeat absence is pinned null and the sweep pins both Gate rows plus the document row', () => {
  const storeSource = read('src/lib/identity/client-store.ts');
  const repeat = storeSource.slice(storeSource.indexOf('async function writeRepeatGateDocument'), storeSource.indexOf('export async function takeAnswerAtGate'));
  assert.match(repeat, /key: read\.key, expected: null/, 'a repeat pins "no row" as null');
  assert.match(repeat, /key: gateKey, expected: gateRow/);
  assert.match(repeat, /key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow/);
  const sweep = storeSource.slice(storeSource.indexOf('export async function sweepGateDocumentsForOwner'), storeSource.indexOf("// ── The owner's PAIR KEYS"));
  assert.match(sweep, /key: gateKey, expected: gateRow/);
  assert.match(sweep, /key: GROW_GATE_ARRIVALS_KEY, expected: legacyGateRow/);
  assert.match(sweep, /rows\.map\(\(\{ key, row \}\) => \(\{ store: 'settings' as const, key, expected: row \}\)\)/);

  const cleanup = storeSource.slice(storeSource.indexOf('function gateDocumentDeleteRows'), storeSource.indexOf('/** Read and pin/delete a person'));
  assert.match(cleanup, /expects: \[\{ store: 'settings', key, expected: row \}\]/, 'a document delete pins the exact row bytes read');
  assert.match(cleanup, /ops: row \? \[\{ store: 'settings', delete: key \}\] : \[\]/, 'a document delete never happens by name alone');
  const block = storeSource.slice(storeSource.indexOf('export async function blockedLeavesGateRows'), storeSource.indexOf('/**\n * The rows that leave with an admitted arrival'));
  assert.match(block, /AtRestUnreadableError[\s\S]*ops: documentRows\.ops/, 'the unreadable-Gate Block return carries the document delete');
  assert.match(block, /stay\.length === Object\.keys\(bag\)\.length\) return \{ expects, ops: documentRows\.ops \}/, 'the nobody-waits Block return carries the document delete');
  assert.match(block, /\.\.\.documentRows\.ops/, 'the ordinary Block return carries the document delete');
  const restore = storeSource.slice(storeSource.indexOf('export async function restoreCarriedGate'), storeSource.indexOf('/** The same row read as the same bytes'));
  assert.match(restore, /key: read\.key, expected: read\.row \}\)/, 'restore pins an absent document row as null');
});

test('G4 source pin: the DID decision is inside the add commit and uses the Admit block answer', () => {
  const storeSource = read('src/lib/identity/client-store.ts');
  const add = storeSource.slice(storeSource.indexOf('async function addContactChecked'));
  assert.match(add, /identityOps = await identityForAdd\(record, additionEntry, remaining, standing, identityPins, snap, admitEntry \? admitDocument : undefined\)/);
  assert.match(add, /\[\.\.\.gone\.map[\s\S]*addManifestOp, \.\.\.identityOps, \.\.\.x\.ops, \.\.\.forgotten\.ops\]/, 'contact, manifest, cleanup and identity writes are one ops array of one sealedCommit');
  const pending = read('src/lib/contacts/pending-visibility.ts');
  assert.match(pending, /sharedStanding = await admitStanding\(owner, person\)/);
  assert.match(pending, /admitRows\(owner, fp, extra, m, lifted, snap, standing\?\.\(\)\)/);
});

test('U16 source pin: acceptJoinerAtGate hands no document, and no production caller hands one to takeAnswerAtGate', () => {
  const grow = read('src/lib/trust/grow-gate.ts');
  assert.match(grow, /takeAnswerAtGate\(ownerFp, arrival, pj\.inviteNonce, pj\.fingerprint, carried, repeat\)/);
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const f of readdirSync(dir)) {
      const p = join(dir, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f)) files.push(p);
    }
  };
  walk(join(root, 'src'));
  const callers = files.filter((p) => !p.endsWith('src/lib/trust/grow-gate.ts') && !p.endsWith('src/lib/identity/client-store.ts') && /takeAnswerAtGate\s*\(/.test(readFileSync(p, 'utf8')));
  assert.deepEqual(callers, []);
});
