// src/lib/trust/layout-memory-session.test.ts
// #1080: the trust map keeps its layout (and its ignited stars) in session memory only. Nothing of it is written to this
// device, any copy an older version saved is deleted when the layout is read, and it is all forgotten on lock, logout and
// identity switch. Trust lines dark or live makes no difference here: there is one path.
// Run: npx tsx --test src/lib/trust/layout-memory-session.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { lockSession, setActiveFingerprint } from '@/lib/identity/client-store';
import './layout-memory-lock';
import {
  clearSessionLayouts,
  loadIgnited,
  loadLayoutMemory,
  mutualTopologySignature,
  saveIgnited,
  saveLayoutMemory,
  sessionLayoutEpoch,
  type StoredNodePos,
} from './layout-memory';
import { TRUST_MAP_LAYOUT_PREFIX } from './layout-purge';

class MemStorage implements Storage {
  private m = new Map<string, string>();
  writes = 0;
  get length() { return this.m.size; }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  getItem(k: string) { return this.m.has(k) ? this.m.get(k)! : null; }
  setItem(k: string, v: string) { this.writes++; this.m.set(k, String(v)); }
  removeItem(k: string) { this.m.delete(k); }
  clear() { this.m.clear(); }
  dump() { return [...this.m].map(([k, v]) => `${k}=${v}`).join('\n'); }
}

const OWNER = 'a'.repeat(64);
const OTHER_OWNER = 'b'.repeat(64);
const A = 'c'.repeat(64);
const B = 'd'.repeat(64);
let local: MemStorage;
let session: MemStorage;

beforeEach(() => {
  local = new MemStorage();
  session = new MemStorage();
  (globalThis as { localStorage?: Storage }).localStorage = local;
  (globalThis as { sessionStorage?: Storage }).sessionStorage = session;
  clearSessionLayouts();
});

const pos = (id: string, x: number, y: number): StoredNodePos => ({ id, x, y });
const drawn = [pos(A, 10, 10), pos(B, 12, 11)];
const topo = mutualTopologySignature([{ a: A, b: B }]);

test('NEG: a saved layout writes nothing to this device, in either storage, and no contact or pair can be found there', () => {
  saveLayoutMemory(OWNER, drawn, topo, `${A}:trustedv`);
  loadLayoutMemory(OWNER);
  saveLayoutMemory(OWNER, drawn, topo, `${A}:trustedv`);
  saveIgnited(OWNER, [A, B]);
  assert.deepEqual([local.length, local.writes, session.length, session.writes], [0, 0, 0, 0]);
  for (const fp of [A, B]) assert.equal(local.dump().includes(fp) || session.dump().includes(fp), false);
});

test('the layout round-trips within the session, per owner, case-insensitive on the owner', () => {
  saveLayoutMemory(OWNER, [...drawn, pos('', 1, 1), pos(A, NaN, 1)], topo, 'g1');
  const got = loadLayoutMemory(OWNER.toUpperCase());
  assert.deepEqual([...got.nodes.keys()], [A, B], 'bad entries dropped; the NaN one replaced nothing');
  assert.deepEqual(got.nodes.get(A), pos(A, 10, 10));
  assert.deepEqual([got.topology, got.glass], [topo, 'g1']);
  assert.equal(loadLayoutMemory(OTHER_OWNER).nodes.size, 0, 'another owner sees nothing');
  assert.equal(loadLayoutMemory('').nodes.size, 0);
  got.nodes.clear();
  assert.equal(loadLayoutMemory(OWNER).nodes.size, 2, 'a caller cannot mutate the session copy');
});

test('a layout an older version saved to this device is deleted when the layout is read, and is never used', () => {
  local.setItem(`${TRUST_MAP_LAYOUT_PREFIX}${OWNER}`, JSON.stringify({ nodes: [pos(A, 99, 99)], topology: topo, glass: 'old' }));
  local.setItem(`${TRUST_MAP_LAYOUT_PREFIX}${OTHER_OWNER}`, JSON.stringify([pos(B, 5, 5)]));
  local.setItem('svrnty.other-setting', 'keep');
  const got = loadLayoutMemory(OWNER);
  assert.deepEqual([got.nodes.size, got.topology, got.glass], [0, '', ''], 'the saved copy is not read');
  assert.deepEqual([local.length, local.getItem('svrnty.other-setting')], [1, 'keep'], 'every owner\'s copy is gone; other keys stay');
});

test('ignited stars: session memory only, per owner, a copy each time', () => {
  saveIgnited(OWNER, [A]);
  const s = loadIgnited(OWNER);
  s.add(B);
  assert.deepEqual([...loadIgnited(OWNER)], [A]);
  assert.equal(loadIgnited(OTHER_OWNER).size, 0);
  assert.equal(loadIgnited('').size, 0);
});

test('lock and logout (lockSession) and an identity switch forget every layout and ignited set, for every owner', async () => {
  saveLayoutMemory(OWNER, drawn, topo, 'g');
  saveLayoutMemory(OTHER_OWNER, drawn, topo, 'g');
  saveIgnited(OWNER, [A]);
  assert.equal(loadLayoutMemory(OWNER).nodes.size, 2, 'control: remembered before the lock');
  lockSession();
  assert.deepEqual([loadLayoutMemory(OWNER).nodes.size, loadLayoutMemory(OTHER_OWNER).nodes.size, loadIgnited(OWNER).size], [0, 0, 0]);
  saveLayoutMemory(OWNER, drawn, topo, 'g');
  saveIgnited(OWNER, [A]);
  try { await setActiveFingerprint(OTHER_OWNER); } catch { /* the write needs IndexedDB; the hook fires first */ }
  assert.deepEqual([loadLayoutMemory(OWNER).nodes.size, loadIgnited(OWNER).size], [0, 0], 'switched: the old owner\'s memory is gone');
});

test('NEG: a save scheduled before a lock and run after it is dropped (layout and ignited); a save in the same session lands', () => {
  // The map saves on timers (+400 ms layout, +IGNITE_MS stars). If the map stays mounted across a lock, a timer that fires
  // after the clear must not write the layout back. Each timer carries the epoch it was scheduled in.
  const before = sessionLayoutEpoch();
  lockSession();
  saveLayoutMemory(OWNER, drawn, topo, 'g', before);
  saveIgnited(OWNER, [A], before);
  assert.deepEqual([loadLayoutMemory(OWNER).nodes.size, loadIgnited(OWNER).size], [0, 0], 'stale epoch: dropped');
  const now = sessionLayoutEpoch();
  assert.notEqual(now, before, 'the lock moved the epoch');
  saveLayoutMemory(OWNER, drawn, topo, 'g', now);
  saveIgnited(OWNER, [A], now);
  assert.deepEqual([loadLayoutMemory(OWNER).nodes.size, loadIgnited(OWNER).size], [2, 1], 'control: current epoch lands');
  clearSessionLayouts();
  assert.deepEqual([loadLayoutMemory(OWNER).nodes.size, loadIgnited(OWNER).size], [0, 0]);
  saveLayoutMemory(OWNER, drawn, topo, 'g', now);
  assert.equal(loadLayoutMemory(OWNER).nodes.size, 0, 'clearSessionLayouts itself moves the epoch');
});

test('[static] both timer saves in the trust map capture the epoch when scheduled and pass it', () => {
  const src = readFileSync(join(process.cwd(), 'src/components/TrustMap.tsx'), 'utf8');
  // the layout save goes through rememberLayout (it takes the trust-lines flag, then the epoch)
  const calls = src.match(/(?:save(?:LayoutMemory|Ignited)|rememberLayout)\([^;]*?\);/g) ?? [];
  const timed = calls.filter((c) => !/^saveIgnited\(owner, s\)/.test(c));
  assert.equal(timed.length, 2, timed.join('\n'));
  for (const c of timed) assert.match(c, /,\s*epoch,?\s*\);$/, c);
  assert.equal((src.match(/const epoch = sessionLayoutEpoch\(\);/g) ?? []).length, 2, 'captured once per effect, outside the timer');
  assert.doesNotMatch(src, /setTimeout\(\(\) => \{\s*const epoch/, 'never captured inside the timer');
});

test('[static] the lock module registers once; the trust map loads it; layout-memory stays pure and touches no storage but the purge', () => {
  const root = process.cwd();
  const lock = readFileSync(join(root, 'src/lib/trust/layout-memory-lock.ts'), 'utf8');
  assert.equal((lock.match(/^onSessionLock\(clearSessionLayouts\);$/gm) ?? []).length, 1, 'registered once, at module load');
  const map = readFileSync(join(root, 'src/components/TrustMap.tsx'), 'utf8');
  assert.match(map, /^import '@\/lib\/trust\/layout-memory-lock';/m, 'the trust map loads it');
  assert.doesNotMatch(map, /localStorage|sessionStorage|svrnty\.galaxy\.ignited/, 'the trust map writes nothing to the device');
  const mem = readFileSync(join(root, 'src/lib/trust/layout-memory.ts'), 'utf8');
  assert.doesNotMatch(mem, /client-store|onSessionLock\(/, 'layout-memory stays pure');
  assert.doesNotMatch(mem, /localStorage|sessionStorage|setItem/, 'layout-memory names no storage');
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
