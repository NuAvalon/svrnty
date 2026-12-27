import ts from 'typescript';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { contactRecordToEdge } from './contact-edge';
import { computeTrustLayout } from './trust-map-layout';
import { focusConstellation } from './constellation';
import { createPairGate } from './beacon-pair-gate';
import { ownerStampChanged } from './owner-made-state';
import {
  currentFingerprintOf, formatFingerprintForVerify, oldMarkStandsInOwnBackup, ownerHasVerified,
  ownerStampNames, ownerVerifyPersistPatch, trustGrantRefused,
} from './trust-recipe';
import { extractFingerprintFromScan, fingerprintsMatch } from '@/components/verify/fingerprint-from-scan';

const D = 'd'.repeat(64), K1 = 'a'.repeat(64), K2 = 'b'.repeat(64);
const base = { id: 'row', did: D, fingerprint: D, current_fp: K1, name: 'Contact' };
const patch = ownerVerifyPersistPatch({}, 'in_person', K1, base);
const first = { ...base, ...patch };
const next = { ...first, current_fp: K2 };
const scan = (number: string, qr: string) => fingerprintsMatch(number, extractFingerprintFromScan(qr));

test('the displayed number and the grant follow the current key through projection', () => {
  assert.equal(patch.owner_verify.current_fp, K1);
  assert.ok(!('fingerprint' in patch.owner_verify));
  for (const row of [first, contactRecordToEdge(first)]) {
    assert.equal(currentFingerprintOf(row), K1);
    assert.ok(ownerHasVerified(row));
    assert.equal(trustGrantRefused(false, true, row), false);
  }
  for (const row of [next, contactRecordToEdge(next)]) {
    assert.equal(formatFingerprintForVerify(currentFingerprintOf(row)), formatFingerprintForVerify(K2));
    assert.equal(ownerHasVerified(row), false);
    assert.ok(trustGrantRefused(false, true, row));
  }
  const other = { ...patch.owner_verify, current_fp: K2 };
  assert.ok(ownerStampChanged(first, { ...first, owner_verify: other }));
  assert.equal(oldMarkStandsInOwnBackup({ ...next, metadata: { owner_verify: { owner_verified_at: 'then' } } }), false);
});

test('scan checks the new key', () => {
  const number = currentFingerprintOf(contactRecordToEdge(next));
  assert.equal(scan(number, K1), false);
  assert.equal(scan(number, K2), true);
  assert.equal(scan(number, D), false);
});

test('a missing key or malformed present identity has no number or grant', () => {
  for (const fields of [{ did: D, current_fp: undefined }, ...[null, '', ' ', 3, {}, undefined].map(did => ({ did, current_fp: K1 }))]) {
    const source = { ...first, ...fields, metadata: { ...patch.metadata, sample_fingerprint: K1 } };
    for (const row of [source, contactRecordToEdge(source)]) {
      const number = currentFingerprintOf(row);
      assert.equal(number, '');
      assert.equal(scan(number, D), false);
      assert.equal(ownerHasVerified(row), false);
      assert.ok(trustGrantRefused(false, true, row));
    }
  }
});

test('a legacy stamp never crosses to a durable identity', () => {
  for (const fp of [D, K1]) {
    const row = { ...base, ...ownerVerifyPersistPatch({}, 'in_person', fp) };
    assert.equal(ownerHasVerified(contactRecordToEdge(row)), false);
  }
});

test('a current-key stamp never crosses to a legacy record', () => {
  assert.equal(ownerHasVerified(contactRecordToEdge({ id: 'row', fingerprint: K1, ...patch })), false);
});

test('two keyless rows have distinct graph keys and no fingerprints', () => {
  const edges = ['row1', 'row2'].map(id => contactRecordToEdge({ id, name: id }));
  assert.equal(edges[0].peer_fingerprint, '');
  assert.equal(currentFingerprintOf(edges[1]), '');
  assert.deepEqual(computeTrustLayout(D, 'Owner', edges).nodes.filter(n => !n.isOwner).map(n => n.id).sort(), ['row1', 'row2']);
});

test('the pair checks current keys and asks trust under the derived id', async () => {
  async function ask({ stamp = K2, trust = K2, derived = K2, signer = K2, identity = { did: D, current_fp: K2 } }:
    { stamp?: string; trust?: string; derived?: string; signer?: string; identity?: { did?: string; current_fp?: string } } = {}) {
    const row = { fingerprint: K2, ...identity, ...ownerVerifyPersistPatch({}, 'in_person', stamp,
      'did' in identity ? { did: D, current_fp: stamp } : {}),
      beacon_public_key: 'beacon-key', beacon_key_generation: 2, beacon_key_signer: signer };
    return (await createPairGate({
      contacts: async () => [row], pairIdOf: async id => id, deriveId: async () => derived,
      trustAnswer: (_, id) => id === trust, stampMatches: ownerStampNames,
    }).check(K2)).ok;
  }
  assert.equal(await ask(), true);
  assert.equal(await ask({ stamp: K1 }), false);
  assert.equal(await ask({ stamp: D }), false);
  assert.equal(await ask({ trust: D }), false);
  assert.equal(await ask({ identity: { did: D, current_fp: K1 } }), false);
  assert.equal(await ask({ derived: D }), false);
  assert.equal(await ask({ signer: D }), false);
  assert.equal(await ask({ identity: { did: 'bad', current_fp: K2 } }), false);
  assert.equal(await ask({ identity: { did: D } }), false);
  assert.equal(await ask({ identity: {} }), true);
});

test('contact comparisons use current keys and pictures use the seal source', () => {
  let seals = 0;
  const root = 'src/components/';
  let sheets = 0;
  const ownerSeals = new Set([
    'identity/CardAsSeenByDialog.tsx', 'identity/SovereignIdentityCard.tsx',
    'recovery/SeedRestoreInterstitial.tsx', 'recovery/SoulSeedReveal.tsx',
  ]);
  for (const path of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
    if (!/\.tsx?$/.test(path) || path.includes('.test.')) continue;
    const code = readFileSync(root + path, 'utf8');
    if (!/VerifySheet|IdentitySeal|formatFingerprintForVerify/.test(code)) continue;
    const file = ts.createSourceFile(path, code, ts.ScriptTarget.Latest);
    function visit(node: ts.Node) {
      if (ts.isCallExpression(node) && node.expression.getText(file) === 'formatFingerprintForVerify') {
        assert.doesNotMatch(node.arguments[0].getText(file), /\.(?:peer_)?fingerprint\b/, path);
      }
      if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        const tag = node.tagName.getText(file);
        if (tag === 'VerifySheet' || (tag === 'IdentitySeal' && !ownerSeals.has(path))) {
          if (tag === 'VerifySheet') sheets++;
          const attr = node.attributes.properties.find(a => ts.isJsxAttribute(a) && a.name.getText(file) === 'fingerprint');
          assert.ok(attr && ts.isJsxAttribute(attr) && attr.initializer, path);
          const value = attr.initializer.getText(file);
          assert.doesNotMatch(value, /\.(?:peer_)?fingerprint\b/, path);
          if (tag === 'IdentitySeal') seals++;
          assert.match(value, tag === 'IdentitySeal' ? /^\{\s*sealSourceOf\(/ : /^\{\s*currentFingerprintOf\(/, path);
        }
      }
      ts.forEachChild(node, visit);
    }
    visit(file);
  }
  assert.equal(sheets, 3);
  assert.equal(seals, 5);
  // Restrict every use, including indirect paths through scan and stamp helpers.
  for (const dir of ['src', 'app']) for (const path of readdirSync(dir, { recursive: true, encoding: 'utf8' })) {
    if (!/\.tsx?$/.test(path) || path.includes('.test.')) continue;
    const code = readFileSync(dir + '/' + path, 'utf8');
    if (!code.includes('sealSourceOf')) continue;
    const file = ts.createSourceFile(path, code, ts.ScriptTarget.Latest, true);
    function check(node: ts.Node) {
      if (ts.isIdentifier(node) && node.text === 'sealSourceOf') {
        const parent = node.parent;
        if (ts.isFunctionDeclaration(parent)) assert.equal(path, 'lib/trust/trust-recipe.ts');
        else if (ts.isImportSpecifier(parent)) assert.equal(parent.name.text, node.text, path);
        else {
          assert.ok(ts.isCallExpression(parent) && parent.expression === node, path);
          // The call supplies the picture directly or checks whether to render it.
          const use = parent.parent;
          if (ts.isJsxExpression(use)) {
            assert.ok(ts.isJsxAttribute(use.parent) && use.parent.name.getText(file) === 'fingerprint', path);
            const element = use.parent.parent.parent;
            assert.ok(ts.isJsxSelfClosingElement(element) && element.tagName.getText(file) === 'IdentitySeal', path);
          } else {
            assert.ok(ts.isConditionalExpression(use) || (ts.isBinaryExpression(use) && use.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken), path);
            const branch = ts.isConditionalExpression(use) ? use.whenTrue : ts.isConditionalExpression(use.parent) ? use.parent.whenTrue : use.right;
            assert.match(branch.getText(file), /<IdentitySeal fingerprint=\{sealSourceOf\(/, path);
          }
        }
      }
      ts.forEachChild(node, check);
    }
    check(file);
  }
});

test('each contact has a separate place when only one has a key', () => {
  const edges = [K2, 'c'.repeat(64), K1].map(id => contactRecordToEdge({
    id, name: id, fingerprint: id === K1 ? K1 : '',
  }));
  const { nodes } = computeTrustLayout(D, 'Owner', edges);
  const positions = nodes.map(n => [n.x, n.y]);
  assert.equal(new Set(positions.map(pair => JSON.stringify(pair))).size, 3);
  // With identical graph keys the layout must start from the same seeds.
  const keyed = edges.map(edge => ({ ...edge, peer_fingerprint: edge.id! }));
  const control = computeTrustLayout(D, 'Owner', keyed);
  assert.deepEqual(positions, control.nodes.map(n => [n.x, n.y]));
});

test('focusing a contact without keys shows only their shared groups', () => {
  const edges = [
    { id: 'first', tags: ['red'] },
    { id: 'second', tags: ['blue'] },
    { id: 'third', fingerprint: K1, tags: ['blue'] },
    { id: 'fourth', fingerprint: K2, tags: ['red'] },
  ].map(row => contactRecordToEdge(row));
  const { members } = focusConstellation('second', edges);
  assert.deepEqual([...members.values()], [{ id: K1, reasons: ['shared-group'], tags: ['blue'] }]);
});

test('a caller cannot make an old stamp count by supplying the previous key', () => {
  assert.equal(ownerStampNames(first, K1), true);
  assert.equal(ownerStampNames(next, K1), false);
});

test('the book list hands the seal the same identity as the card', () => {
  const code = readFileSync('src/components/ContactManagement.tsx', 'utf8');
  const start = code.indexOf('const masterRows = ');
  assert.ok(start > 0);
  const row = code.slice(start, code.indexOf('});', start));
  assert.match(row, /const edge = contactRecordToEdge\(c\);/);
  assert.match(row, /\.\.\.contactKeyFields\(edge\),/);
});
