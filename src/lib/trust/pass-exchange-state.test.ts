// src/lib/trust/pass-exchange-state.test.ts
// R5 by derivation. The state is read from the SAME mirror and the SAME function
// (trustOfferedIn) the Trust offer uses; every doubt reads 'none'; 'mutual' opens nothing.
// Run: npx tsx --test src/lib/trust/pass-exchange-state.test.ts

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { passExchangeState, type PassExchangeStateDeps } from './pass-exchange-state';
import { loadTrustMirror, clearTrustMirror, trustOffered, effectiveTrusted, type TrustEvidenceReaders } from './effective-trust';

const OWNER = 'ee'.repeat(32);
const P = '11'.repeat(32);
const Q = '22'.repeat(32);

function readers(lists: { grants?: string[]; outbound?: string[]; issued?: string[] }): TrustEvidenceReaders {
  return {
    grants: async () => lists.grants ?? [],
    outbound: async () => lists.outbound ?? [],
    issued: async () => lists.issued ?? [],
    latched: async () => [],
  };
}
const deps = (waiting: (o: string, p: string) => Promise<boolean>): PassExchangeStateDeps => ({ offered: trustOffered, waiting });
const noWaiting = async (): Promise<boolean> => false;
const waitsFor = (who: string) => async (_o: string, p: string): Promise<boolean> => p === who;

beforeEach(() => clearTrustMirror());

test('P1 mutual = a pass from them AND one issued to them, through the real mirror and trustOfferedIn; it OPENS NOTHING: with no grant the pair gate still says no', async () => {
  assert.equal(await loadTrustMirror(OWNER, readers({ outbound: [P], issued: [P] })), true);
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'mutual');
  assert.equal(effectiveTrusted(OWNER, P), false, 'mutual is not trusted: the grant is missing');
  // A restore can bring both pass lists back (restoreCarriedOutboundPasses): the reading may say mutual, the gate decides nothing from it.
  assert.equal(await passExchangeState(OWNER, Q, deps(noWaiting)), 'none', 'control: another person');
});

test('P2 a finished pair, a second Grow, the giver never admits: STILL MUTUAL (v8 :38, last sentence): a waiting set never turns mutual into waiting', async () => {
  await loadTrustMirror(OWNER, readers({ outbound: [P], issued: [P] }));
  assert.equal(await passExchangeState(OWNER, P, deps(waitsFor(P))), 'mutual');
});

test('P3 the joiner after M1j: a set waits, no pass from the giver yet = waiting-for-their-pass; one list alone is never mutual', async () => {
  await loadTrustMirror(OWNER, readers({ issued: [P] }));
  assert.equal(await passExchangeState(OWNER, P, deps(waitsFor(P))), 'waiting-for-their-pass');
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', 'issued alone, no waiting set: none');
  clearTrustMirror();
  await loadTrustMirror(OWNER, readers({ outbound: [P] }));
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', 'outbound alone: none');
});

test('P4 every road without passes reads none (v8 :38): the set lost before Admit, an old version answered, added by another road, an import, a restore without the second sets', async () => {
  await loadTrustMirror(OWNER, readers({}));
  for (const road of ['lost set', 'old version', 'another road', 'import', 'restore']) {
    assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', road);
  }
});

test('P5 every doubt is none, never a throw: mirror not loaded, a pass list that fails to load, a waiting read that throws, an offer read that throws', async () => {
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', 'mirror not loaded');
  assert.equal(await loadTrustMirror(OWNER, { ...readers({ outbound: [P], issued: [P] }), issued: async () => { throw new Error('unreadable'); } }), false);
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', 'the issued list could not be read: not mutual');
  assert.equal(await loadTrustMirror(OWNER, { ...readers({ outbound: [P], issued: [P] }), outbound: async () => { throw new Error('unreadable'); } }), false);
  assert.equal(await passExchangeState(OWNER, P, deps(noWaiting)), 'none', 'the outbound list could not be read: not mutual');
  assert.equal(await passExchangeState(OWNER, P, deps(async () => { throw new Error('the second sets are unreadable'); })), 'none', 'the second-set record could not be read');
  assert.equal(await passExchangeState(OWNER, P, { offered: () => { throw new Error('x'); }, waiting: noWaiting }), 'none');
});

test('P6 ONE reader: the module decides mutual only through trustOffered, the function the Trust offer uses, and reads no pass list of its own', () => {
  const src = readFileSync(join(__dirname, 'pass-exchange-state.ts'), 'utf8').replace(/\/\/.*$/gm, '');
  assert.match(src, /offered: trustOffered/);
  assert.doesNotMatch(src, /readIssuedGatePasses|getOutboundGatePass|readOutbound|listLiveGatePasses|readTrustGrants/, 'no second copy of the list reads');
});

const walk = (dir: string, out: string[]): string[] => {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out); else out.push(full);
  }
  return out;
};

test('P7 NOT AN AUTHORISATION: the one shipped caller is display code, the joiner\'s sheet choosing which lead to show; any new caller must change this list', () => {
  const repo = join(__dirname, '..', '..', '..');
  const files = [...walk(join(repo, 'src'), []), ...walk(join(repo, 'app'), [])]
    .filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) && !f.endsWith('pass-exchange-state.ts'));
  const callers = files.filter((f) => /\bpassExchangeState\b/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(repo.length + 1));
  assert.deepEqual(callers, ['src/components/JoinerCeremony.tsx']);
  // Display only: its answer picks the row (which sentence leads the sheet) and nothing else; no write, no send and no gate reads it.
  const screen = readFileSync(join(repo, 'src/components/JoinerCeremony.tsx'), 'utf8');
  assert.equal((screen.match(/\bpassExchangeState\(/g) ?? []).length, 1);
  assert.match(screen, /const passes = existing \? await passExchangeState\(ownerFp, peer\.fingerprint\) : 'none';[\s\S]*?setRow\(sheetRow\(\{ unlocked: true, existing: existing !== null, giver, passes \}\)\);/);
  assert.equal((screen.match(/\bpasses\b/g) ?? []).length, 2, 'the value is read once, into the row');
});
