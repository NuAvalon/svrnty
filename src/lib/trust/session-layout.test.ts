// src/lib/trust/session-layout.test.ts
// With trust lines live, the trust map writes nothing of its layout to this device, deletes the saved layouts, and
// re-places both ends of any bond that went. With them dark, the saved layout works as before.
// Run: npx tsx --test src/lib/trust/session-layout.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { lockSession, setActiveFingerprint } from '@/lib/identity/client-store';
import './layout-memory-lock';
import {
  applyLayoutMemory,
  clearSessionLayouts,
  bondPartners,
  forgetChangedNodes,
  loadLayoutMemory,
  mutualTopologySignature,
  purgeStoredLayouts,
  recallLayout,
  rememberLayout,
  sessionLayoutEpoch,
  type StoredNodePos,
} from './layout-memory';
import { TRUST_MAP_LAYOUT_PREFIX } from './layout-purge';

class MemStorage implements Storage {
  private m = new Map<string, string>();
  get length() { return this.m.size; }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  getItem(k: string) { return this.m.has(k) ? this.m.get(k)! : null; }
  setItem(k: string, v: string) { this.m.set(k, String(v)); }
  removeItem(k: string) { this.m.delete(k); }
  clear() { this.m.clear(); }
  dump() { return [...this.m].map(([k, v]) => `${k}=${v}`).join('\n'); }
}

const OWNER = 'a'.repeat(64);
const OTHER_OWNER = 'b'.repeat(64);
const A = 'c'.repeat(64);
const B = 'd'.repeat(64);
const C = 'e'.repeat(64);
const D = 'f'.repeat(64);
let store: MemStorage;

beforeEach(() => {
  store = new MemStorage();
  (globalThis as { localStorage?: Storage }).localStorage = store;
  clearSessionLayouts();
});

const pos = (id: string, x: number, y: number): StoredNodePos => ({ id, x, y });
const drawn = [pos(A, 10, 10), pos(B, 12, 11), pos(C, 90, 40), pos(D, 50, 90)];
const fresh = [pos(A, 300, 5), pos(B, 7, 300), pos(C, 150, 150), pos(D, 60, 60)];
const pairHits = (text: string, x: string, y: string) => (text.includes(`${x}|${y}`) ? 1 : 0) + (text.includes(`${y}|${x}`) ? 1 : 0);

// An older version's saved copy, in its on-device format (positions + the bond signature + glass).
const legacySave = (owner: string, bonds: { a: string; b: string }[]) =>
  store.setItem(`${TRUST_MAP_LAYOUT_PREFIX}${owner}`, JSON.stringify({ nodes: drawn, topology: mutualTopologySignature(bonds), glass: 'g' }));

test('dark: the layout is remembered for this session (bond signature included) and nothing is written to this device', () => {
  const bonds = [{ a: A, b: B }];
  rememberLayout(OWNER, drawn, bonds, 'g1', false);
  const saved = loadLayoutMemory(OWNER);
  assert.equal(saved.topology, mutualTopologySignature(bonds));
  assert.equal(saved.nodes.size, 4);
  const same = recallLayout(OWNER, bonds, 'g1', false);
  assert.equal(same.memory.size, 4);
  assert.deepEqual([same.topologyChanged, same.stateChanged], [false, false]);
  const changed = recallLayout(OWNER, [], 'g2', false);
  assert.deepEqual([changed.topologyChanged, changed.stateChanged], [true, true]);
  assert.equal(store.length, 0, 'session memory only, on the dark path too');
  legacySave(OWNER, bonds);
  assert.equal(pairHits(store.dump(), A, B), 1, 'control: a saved copy does hold the pair, so the searches here can find one');
});

test('live: nothing is written to this device, and no lit pair can be found in it, in either order', () => {
  const bonds = [{ a: A, b: B }, { a: A, b: C }];
  rememberLayout(OWNER, drawn, bonds, 'g1', true);
  recallLayout(OWNER, bonds, 'g1', true);
  rememberLayout(OWNER, drawn, bonds, 'g1', true);
  assert.equal(store.length, 0, 'no key at all');
  for (const [x, y] of [[A, B], [A, C]]) assert.equal(pairHits(store.dump(), x, y), 0);
});

test('live: every saved layout on this device is deleted (they hold bond pairs from before); other keys stay', () => {
  legacySave(OWNER, [{ a: A, b: B }]);
  legacySave(OTHER_OWNER, [{ a: C, b: D }]);
  store.setItem('svrnty.other-setting', 'keep');
  assert.equal(store.length, 3);
  recallLayout(OWNER, [], '', true);
  assert.deepEqual([store.length, store.getItem('svrnty.other-setting')], [1, 'keep']);
  assert.equal(pairHits(store.dump(), A, B) + pairHits(store.dump(), C, D), 0);
  assert.equal(purgeStoredLayouts(store), 0, 'nothing left to delete');
  assert.equal(purgeStoredLayouts(undefined), 0, 'no storage: nothing to do');
});

test('live: a bond that went re-places BOTH its ends, even one that keeps another bond; seeded equals fresh for that pair', () => {
  rememberLayout(OWNER, drawn, [{ a: A, b: B }, { a: A, b: C }], 'g', true);
  // A-B withdrawn this roll. A keeps its bond with C.
  const r = recallLayout(OWNER, [{ a: A, b: C }], 'g', true);
  assert.equal(r.memory.has(A), false, 'A lost a partner: forgotten');
  assert.equal(r.memory.has(B), false, 'B lost its partner: forgotten');
  assert.equal(r.memory.has(C), true, 'C still has exactly A: remembered');
  assert.equal(r.memory.has(D), true, 'D never had a bond: remembered');
  assert.equal(r.topologyChanged, true);
  // The pair's next positions don't depend on where they were: they equal a layout with no memory at all.
  const seeded = applyLayoutMemory(fresh, r.memory, 0.55, r.topologyChanged, r.stateChanged);
  const noMemory = applyLayoutMemory(fresh, new Map(), 0.55, r.topologyChanged, r.stateChanged);
  for (const id of [A, B]) assert.deepEqual(seeded.find((n) => n.id === id), noMemory.find((n) => n.id === id));
  assert.notDeepEqual(seeded.find((n) => n.id === C), noMemory.find((n) => n.id === C), 'control: a remembered node does move toward memory');
});

test('live: a gained bond re-places its ends too; an unchanged map remembers everything; the glass change is seen', () => {
  rememberLayout(OWNER, drawn, [{ a: A, b: B }], 'g', true);
  const same = recallLayout(OWNER, [{ b: B, a: A }], 'g', true);
  assert.deepEqual([same.memory.size, same.topologyChanged, same.stateChanged], [4, false, false]);
  const gained = recallLayout(OWNER, [{ a: A, b: B }, { a: C, b: D }], 'g2', true);
  assert.deepEqual([...gained.memory.keys()].sort(), [A, B].sort());
  assert.deepEqual([gained.topologyChanged, gained.stateChanged], [true, true]);
  // A first open in this session remembers nothing.
  const none = recallLayout(OTHER_OWNER, [{ a: A, b: B }], 'g', true);
  assert.deepEqual([none.memory.size, none.topologyChanged], [0, true]);
});

test('live: the session layout is forgotten on lock and logout (lockSession) and on an identity switch, before the switch writes', async () => {
  const bonds = [{ a: A, b: B }];
  rememberLayout(OWNER, drawn, bonds, 'g', true);
  rememberLayout(OTHER_OWNER, drawn, bonds, 'g', true);
  assert.equal(recallLayout(OWNER, bonds, 'g', true).memory.size, 4, 'control: remembered before the lock');
  lockSession();
  assert.equal(recallLayout(OWNER, bonds, 'g', true).memory.size, 0, 'locked: nothing remembered');
  assert.equal(recallLayout(OTHER_OWNER, bonds, 'g', true).memory.size, 0, 'for every owner');
  rememberLayout(OWNER, drawn, bonds, 'g', true);
  try { await setActiveFingerprint(OTHER_OWNER); } catch { /* the write needs IndexedDB; the hook fires first */ }
  assert.equal(recallLayout(OWNER, bonds, 'g', true).memory.size, 0, 'switched: the old owner\'s layout is gone');
  const root = process.cwd();
  const lock = readFileSync(join(root, 'src/lib/trust/layout-memory-lock.ts'), 'utf8');
  assert.equal((lock.match(/^onSessionLock\(clearSessionLayouts\);$/gm) ?? []).length, 1, 'registered once, at module load');
  assert.match(readFileSync(join(root, 'src/components/TrustMap.tsx'), 'utf8'), /^import '@\/lib\/trust\/layout-memory-lock';/m, 'the trust map loads it');
  assert.doesNotMatch(readFileSync(join(root, 'src/lib/trust/layout-memory.ts'), 'utf8'), /client-store|onSessionLock\(/, 'layout-memory stays pure');
});

test('[tripwire] the trust map\'s bare import of the lock module survives bundling: package.json never declares it side-effect free', () => {
  // Tests import layout-memory-lock directly, so they would still pass if a bundler dropped the trust map's bare import;
  // the shipped app would then stop forgetting the layout on lock. Bundlers keep a bare import unless the package says
  // its modules have no side effects. Allowed: no "sideEffects" field, true, or a list naming the lock module.
  const pkg = JSON.parse(readFileSync(join(process.cwd(), 'package.json'), 'utf8')) as { sideEffects?: unknown };
  const se = pkg.sideEffects;
  const ok = se === undefined || se === true || (Array.isArray(se) && se.some((x) => typeof x === 'string' && x.includes('layout-memory-lock')));
  assert.ok(ok, `package.json sideEffects=${JSON.stringify(se)} would let the bundler drop the layout lock clear`);
});

test('bondPartners and forgetChangedNodes: order- and case-independent; a self bond is ignored', () => {
  const p = bondPartners([{ a: A.toUpperCase(), b: B }, { a: C, b: A }, { a: D, b: D }]);
  assert.deepEqual(Object.fromEntries(p), { [A]: [B, C].sort().join(','), [B]: A, [C]: A });
  assert.deepEqual(bondPartners([{ a: C, b: A }, { a: B, b: A }]), bondPartners([{ a: A, b: B }, { a: A, b: C }]));
  const mem = new Map([[A.toUpperCase(), pos(A.toUpperCase(), 1, 1)], [D, pos(D, 2, 2)]]);
  assert.deepEqual([...forgetChangedNodes(mem, p, p).keys()], [A.toUpperCase(), D]);
  assert.deepEqual([...forgetChangedNodes(mem, p, new Map()).keys()], [D]);
});

test('[static] the trust map reaches layout memory only through recallLayout / rememberLayout with the live flag', () => {
  const src = readFileSync(join(process.cwd(), 'src/components/TrustMap.tsx'), 'utf8');
  assert.doesNotMatch(src, /loadLayoutMemory|saveLayoutMemory|mutualTopologySignature|localStorage/);
  assert.match(src, /recallLayout\(ownerFingerprint, mutualBonds, glass, isTrustLinesLive\(\) \|\| isKnowLinesLive\(\)\)/);
  assert.match(src, /rememberLayout\(\s*ownerFingerprint,[\s\S]{0,120}layout\.bonds,\s*layout\.glass,\s*isTrustLinesLive\(\) \|\| isKnowLinesLive\(\),\s*epoch,\s*\)/);
});

test('a save scheduled before a lock is dropped, on both paths (the session epoch)', () => {
  for (const live of [false, true]) {
    clearSessionLayouts();
    const epoch = sessionLayoutEpoch();
    lockSession();                                            // the lock lands while the 400 ms save timer is pending
    rememberLayout(OWNER, drawn, [{ a: A, b: B }], 'g', live, epoch);
    assert.equal(recallLayout(OWNER, [{ a: A, b: B }], 'g', live).memory.size, 0, `live=${live}: the stale save is dropped`);
    rememberLayout(OWNER, drawn, [{ a: A, b: B }], 'g', live, sessionLayoutEpoch());
    assert.equal(recallLayout(OWNER, [{ a: A, b: B }], 'g', live).memory.size, 4, `live=${live}: control, a current save is kept`);
  }
  assert.equal(store.length, 0);
});
