// The trust map's old plaintext layout items are removed on every page load, and nothing else is. The boot tests run the real
// script text that the root layout ships, against fake storages, so a typo in the shipped string is caught and not only the helper.
//
// Run: npx tsx --test src/lib/trust/layout-purge.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import vm from 'node:vm';
import {
  purgeByPrefix,
  purgeStoredLayouts,
  TRUST_MAP_IGNITED_PREFIX,
  TRUST_MAP_LAYOUT_PREFIX,
  TRUST_MAP_LAYOUT_PURGE_BOOT_SCRIPT,
} from './layout-purge';
import { UI_PREFS_KEY } from '@/components/recovery/solar-ember';

class FakeStorage {
  private m = new Map<string, string>();
  removed: string[] = [];
  cleared = 0;
  constructor(init: Record<string, string> = {}) { for (const [k, v] of Object.entries(init)) this.m.set(k, v); }
  get length() { return this.m.size; }
  key(i: number) { return [...this.m.keys()][i] ?? null; }
  getItem(k: string) { return this.m.has(k) ? this.m.get(k)! : null; }
  setItem(k: string, v: string) { this.m.set(k, v); }
  removeItem(k: string) { this.removed.push(k); this.m.delete(k); }
  clear() { this.cleared++; this.m.clear(); }
  snapshot() { return JSON.stringify([...this.m.entries()].sort()); }
}

const OWNER_A = 'a'.repeat(64);
const OWNER_B = 'b'.repeat(64);
const PEER = 'c'.repeat(64);
const OLD_LAYOUT = JSON.stringify({ nodes: [{ id: PEER, x: 1, y: 2 }], topology: `${OWNER_A}|${PEER}`, glass: `${PEER}:trustedv` });

// Items the app keeps, and near-miss names the purge must not touch.
const LOCAL_OTHERS: Record<string, string> = {
  [UI_PREFS_KEY]: '{"appearance":"light"}',
  'svrnty.trust-map.layout.v1': 'keep (no colon)',
  'svrnty.trust-map.layout.v2:x': 'keep (other version)',
  'x.svrnty.trust-map.layout.v1:y': 'keep (not a prefix)',
  'SVRNTY.TRUST-MAP.LAYOUT.V1:Z': 'keep (other case)',
  [`${TRUST_MAP_IGNITED_PREFIX}${OWNER_A}`]: 'keep (this prefix is purged from sessionStorage only)',
  relay_pref: 'keep',
};
const SESSION_OTHERS: Record<string, string> = {
  'svrnty.galaxy.ignited.v1': 'keep (no colon)',
  'svrnty.galaxy.ignited.v2:x': 'keep (other version)',
  [`${TRUST_MAP_LAYOUT_PREFIX}${OWNER_A}`]: 'keep (this prefix is purged from localStorage only)',
  tab_state: 'keep',
};
const plantedLocal = () => ({
  ...LOCAL_OTHERS,
  [`${TRUST_MAP_LAYOUT_PREFIX}${OWNER_A}`]: OLD_LAYOUT,
  [`${TRUST_MAP_LAYOUT_PREFIX}${OWNER_B}`]: OLD_LAYOUT,
  [`${TRUST_MAP_LAYOUT_PREFIX}`]: OLD_LAYOUT,
});
const plantedSession = () => ({
  ...SESSION_OTHERS,
  [`${TRUST_MAP_IGNITED_PREFIX}${OWNER_A}`]: JSON.stringify([PEER]),
  [`${TRUST_MAP_IGNITED_PREFIX}${OWNER_B}`]: JSON.stringify([PEER]),
});

const runBoot = (ctx: Record<string, unknown>) => vm.runInNewContext(TRUST_MAP_LAYOUT_PURGE_BOOT_SCRIPT, ctx);

test('the prefixes are the ones the old trust map wrote', () => {
  assert.equal(TRUST_MAP_LAYOUT_PREFIX, 'svrnty.trust-map.layout.v1:');
  assert.equal(TRUST_MAP_IGNITED_PREFIX, 'svrnty.galaxy.ignited.v1:');
});

test('boot script: every planted layout item (every owner) and every ignited item is removed', () => {
  const local = new FakeStorage(plantedLocal());
  const session = new FakeStorage(plantedSession());
  runBoot({ localStorage: local, sessionStorage: session });
  for (const o of [OWNER_A, OWNER_B, '']) assert.equal(local.getItem(`${TRUST_MAP_LAYOUT_PREFIX}${o}`), null);
  for (const o of [OWNER_A, OWNER_B]) assert.equal(session.getItem(`${TRUST_MAP_IGNITED_PREFIX}${o}`), null);
  assert.equal(local.snapshot().includes(PEER), false, 'no contact fingerprint left in localStorage');
});

test('boot script: every other item is byte-identical before and after, and nothing is cleared', () => {
  const local = new FakeStorage(plantedLocal());
  const session = new FakeStorage(plantedSession());
  runBoot({ localStorage: local, sessionStorage: session });
  assert.equal(local.snapshot(), new FakeStorage(LOCAL_OTHERS).snapshot());
  assert.equal(session.snapshot(), new FakeStorage(SESSION_OTHERS).snapshot());
  assert.equal(local.removed.length, 3);
  assert.equal(session.removed.length, 2);
  assert.deepEqual([local.cleared, session.cleared], [0, 0]);
});

test('boot script: nothing to remove is a no-op that changes nothing', () => {
  const local = new FakeStorage(LOCAL_OTHERS);
  const session = new FakeStorage(SESSION_OTHERS);
  runBoot({ localStorage: local, sessionStorage: session });
  assert.equal(local.snapshot(), new FakeStorage(LOCAL_OTHERS).snapshot());
  assert.deepEqual([local.removed, session.removed], [[], []]);
});

test('boot script: a throwing or missing storage never throws out of the script, and one failing storage does not stop the other', () => {
  const thrower = { get length(): number { throw new Error('blocked'); }, key() { throw new Error('blocked'); }, removeItem() { throw new Error('blocked'); } };
  assert.doesNotThrow(() => runBoot({ localStorage: thrower, sessionStorage: thrower }));
  assert.doesNotThrow(() => runBoot({}));
  const session = new FakeStorage(plantedSession());
  runBoot({ localStorage: thrower, sessionStorage: session });
  assert.equal(session.getItem(`${TRUST_MAP_IGNITED_PREFIX}${OWNER_A}`), null, 'sessionStorage still purged');
  const local = new FakeStorage(plantedLocal());
  runBoot({ localStorage: local });
  assert.equal(local.getItem(`${TRUST_MAP_LAYOUT_PREFIX}${OWNER_A}`), null, 'no sessionStorage: localStorage still purged');
});

test('helper: removes exactly the prefixed items and counts them; a missing or throwing storage is 0, never thrown', () => {
  const s = new FakeStorage(plantedLocal());
  assert.equal(purgeStoredLayouts(s), 3);
  assert.equal(s.snapshot(), new FakeStorage(LOCAL_OTHERS).snapshot());
  assert.equal(purgeStoredLayouts(s), 0, 'nothing left');
  assert.equal(purgeStoredLayouts(null), 0);
  assert.equal(purgeByPrefix({ length: 1, key() { throw new Error('x'); }, removeItem() {} }, TRUST_MAP_LAYOUT_PREFIX), 0);
});

test('GUARD: the root layout ships the purge script in the head, next to the scripts already there', () => {
  const layout = readFileSync(join(process.cwd(), 'app/layout.tsx'), 'utf8');
  const head = layout.slice(layout.indexOf('<head>'), layout.indexOf('</head>'));
  assert.match(head, /<script nonce=\{nonce\} suppressHydrationWarning dangerouslySetInnerHTML=\{\{ __html: TRUST_MAP_LAYOUT_PURGE_BOOT_SCRIPT \}\} \/>/);
  assert.match(head, /__html: LEGACY_CHAT_KEYS_BOOT_SCRIPT/, 'the legacy-keys script is still shipped');
  assert.match(head, /__html: appearanceBoot/, 'the appearance script is still shipped');
  assert.match(layout, /^import \{ TRUST_MAP_LAYOUT_PURGE_BOOT_SCRIPT \} from '@\/lib\/trust\/layout-purge'$/m);
});
