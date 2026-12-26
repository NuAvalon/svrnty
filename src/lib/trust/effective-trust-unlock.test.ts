// src/lib/trust/effective-trust-unlock.test.ts
// Trust only for mutual contacts, the wiring half: nothing ever LOADED the mirror, so every reader read "untrusted" for everyone. This file pins that an unlock (and an
// identity switch) loads the mirror for the owner who was just unlocked, with no call from the screens, and that the hook that does it can never break an unlock.
// Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/trust/effective-trust-unlock.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  initSessionKey,
  isSessionUnlocked,
  lockSession,
  setActiveFingerprint,
  getActiveFingerprint,
  grantTrust,
  issueGatePass,
  removeGatePassesOfPeer,
  setOutboundGatePass,
  onSessionUnlock,
  type OutboundGatePass,
} from '@/lib/identity/client-store';
import { effectiveTrusted } from '@/lib/trust/effective-trust';
import '@/lib/trust/effective-trust-store'; // what the app does at start: it registers the refresh

const REPO = join(__dirname, '..', '..', '..');
const PASS = 'effective-trust-unlock-test-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const NOT_LATCHED = async (): Promise<boolean | null> => false;
const outboundOf = (i: number): OutboundGatePass => ({
  peer: peerOf(i),
  passId: (i.toString(16).padStart(2, '0') + '00').repeat(8),
  pass: ('00' + i.toString(16).padStart(2, '0')).repeat(16),
  peerMailboxId: 'mbx2_' + i.toString(16).padStart(2, '0').repeat(32),
  seq: 1,
});
/** Both passes held and the owner's own grant written: the one state in which the mirror must read trusted. */
const mutualAndGranted = async (o: string, i: number): Promise<void> => {
  await setOutboundGatePass(o, outboundOf(i), NOT_LATCHED);
  await issueGatePass(o, peerOf(i));
  assert.deepEqual(await grantTrust(o, peerOf(i)), { ok: true, changed: true });
};
/** Wait for something the code reaches by itself (the refresh runs after the unlock returned). It returns at once when it happened; the minute is only a hang guard. */
const settle = async (cond: () => boolean): Promise<void> => {
  const end = Date.now() + 60_000;
  while (!cond() && Date.now() < end) await new Promise((r) => setTimeout(r, 5));
};
/** Real time for a late notice that must NOT come. A slow machine cannot turn this red. Event-loop turns are over in a moment and would miss a late one. */
const drain = (): Promise<void> => new Promise((r) => setTimeout(r, 300));
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const read = (p: string): string => readFileSync(join(REPO, p), 'utf8');

// A recorder that is armed per test: the hook list is append-only, so a spy stays registered for the rest of the file.
let armed: ((owner: string | null) => unknown) | null = null;
onSessionUnlock((o) => (armed ? armed(o) : undefined));
// Four more, registered one by one, for U5: each is its own hook, so the store's isolation between hooks is what is under test (not a loop of mine).
let slots: Array<(owner: string | null) => unknown> | null = null;
for (let i = 0; i < 4; i++) onSessionUnlock((o) => (slots ? slots[i](o) : undefined));

test('U1 an unlock alone brings the mirror back: a mutual, granted pair reads trusted with NO call to refreshTrustMirror from here, and a locked book reads untrusted', async () => {
  const o = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(o);
  await mutualAndGranted(o, 1);
  lockSession();
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'locked: untrusted');
  await initSessionKey(PASS);
  await settle(() => effectiveTrusted(o, peerOf(1)));
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'unlocked: the refresh ran by itself');
  assert.equal(effectiveTrusted(o, peerOf(2)), false, 'a person with no passes and no grant is still untrusted');
  lockSession();
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'locked again: untrusted');
});

test('U2 an identity switch: owner A reads untrusted under B, B is loaded for B, and A is not loaded again by B\'s switch', async () => {
  const a = owner();
  const b = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(a, 1);
  await setActiveFingerprint(b);
  await mutualAndGranted(b, 2);
  await setActiveFingerprint(a);
  await settle(() => effectiveTrusted(a, peerOf(1)));
  assert.equal(effectiveTrusted(a, peerOf(1)), true, 'A active: A\'s peer is trusted');
  assert.equal(effectiveTrusted(b, peerOf(2)), false, 'A active: B\'s peer is not loaded');
  await setActiveFingerprint(b);
  assert.equal(effectiveTrusted(a, peerOf(1)), false, 'the switch cleared A at once: nothing of A is readable under B');
  await settle(() => effectiveTrusted(b, peerOf(2)));
  assert.equal(effectiveTrusted(b, peerOf(2)), true, 'B active: B\'s peer is trusted');
  assert.equal(effectiveTrusted(a, peerOf(1)), false, 'and A\'s peer is still not');
  assert.equal(effectiveTrusted(b, peerOf(1)), false, 'a peer of A is not B\'s');
});

test('U3 the hook runs only AFTER the session key is set, and is told the owner that was just unlocked', async () => {
  const o = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(o);
  lockSession();
  const seen: Array<{ owner: string | null; unlocked: boolean }> = [];
  armed = (who) => { seen.push({ owner: who, unlocked: isSessionUnlocked() }); };
  try {
    await initSessionKey(PASS);
    await settle(() => seen.length > 0);
  } finally {
    armed = null;
  }
  assert.equal(seen.length, 1, 'one unlock, one call');
  assert.deepEqual(seen[0], { owner: o, unlocked: true });
});

test('U4 a failed unlock fires nothing and loads nothing', async () => {
  const o = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(o);
  await mutualAndGranted(o, 1);
  lockSession();
  let calls = 0;
  armed = () => { calls += 1; };
  const subtle = crypto.subtle as unknown as { importKey: unknown };
  const real = subtle.importKey;
  subtle.importKey = async () => { throw new Error('injected: the key cannot be derived'); };
  try {
    await assert.rejects(() => initSessionKey(PASS), /injected/);
  } finally {
    subtle.importKey = real;
    armed = null;
  }
  await drain();
  assert.equal(calls, 0, 'no hook after a failed unlock');
  assert.equal(isSessionUnlocked(), false);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'nothing loaded');
});

test('U5 a hook that throws, rejects or never answers cannot fail or delay an unlock, and the hooks after it still run', { timeout: 120_000 }, async () => {
  const o = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(o);
  lockSession();
  const order: string[] = [];
  let hangingEnded = false;
  let hangingEndedWhenUnlockFinished: boolean | null = null;
  let hangingStarted!: () => void;
  let endHanging!: () => void;
  let lastRan!: () => void;
  const hangingBegan = new Promise<void>((r) => { hangingStarted = r; });
  const hangingGate = new Promise<void>((r) => { endHanging = r; });
  const lastHookRan = new Promise<void>((r) => { lastRan = r; });
  slots = [
    () => { order.push('throws'); throw new Error('a hook that throws'); },
    () => { order.push('rejects'); return Promise.reject(new Error('a hook that rejects')); },
    () => {
      order.push('hangs');
      hangingStarted();
      return hangingGate.then(() => { hangingEnded = true; order.push('hangs-ended'); });
    },
    () => { order.push('last'); lastRan(); },
  ];
  try {
    await initSessionKey(PASS).then(() => {
      hangingEndedWhenUnlockFinished = hangingEnded;
      order.push('unlock-finished');
    });
    await hangingBegan;
    assert.equal(hangingEndedWhenUnlockFinished, false, 'the unlock finished while the hanging hook was still unresolved');
    await lastHookRan;
    endHanging();
    await hangingGate;
  } finally {
    slots = null;
  }
  assert.deepEqual(order.filter((x) => x !== 'unlock-finished' && x !== 'hangs-ended'), ['throws', 'rejects', 'hangs', 'last'], 'every hook was reached, in order');
  assert.ok(order.includes('unlock-finished'));
  assert.equal(isSessionUnlocked(), true);
});

test('U6 source pins: the hook is fired from exactly two places (the end of initSessionKey, after its last step, and an identity switch while unlocked), is never awaited, and the app imports the store that registers the refresh', () => {
  const store = strip(read('src/lib/identity/client-store.ts'));
  const calls = store.match(/\bfireSessionUnlockHooks\(/g) ?? [];
  assert.equal(calls.length, 3, 'the definition and two calls, no more');
  const init = store.slice(store.indexOf('export async function initSessionKey'), store.indexOf('export function isSessionUnlocked'));
  assert.ok(init.indexOf('await repairBlocksOnUnlock();') > 0 && init.indexOf('fireSessionUnlockHooks(') > init.indexOf('await repairBlocksOnUnlock();'), 'fired after the last unlock step');
  assert.doesNotMatch(store, /await\s+fireSessionUnlockHooks\(/, 'never awaited: a slow hook cannot delay an unlock');
  const sw = store.slice(store.indexOf('export async function setActiveFingerprint'), store.indexOf('// ── Piece-2 mutual-block'));
  assert.match(sw, /if \(_sessionKey && epoch === _notifyEpoch\) fireSessionUnlockHooks\(fingerprint\)/, 'a switch loads the new owner only while unlocked, and only if it is still the latest');
  const reg = strip(read('src/lib/trust/effective-trust-store.ts'));
  assert.match(reg, /onSessionUnlock\(\(owner\) => \{\s*notifiedOwner = owner;\s*if \(owner\) void refreshTrustMirror\(owner\);\s*\}\);/, 'the store registers the refresh for the owner it is told, and remembers who that was');
  const importers: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(join(REPO, dir))) {
      const rel = `${dir}/${name}`;
      if (statSync(join(REPO, rel)).isDirectory()) { if (name !== 'node_modules') walk(rel); continue; }
      if (!/\.(ts|tsx)$/.test(name) || /\.test\.|\.spec\./.test(name) || rel.endsWith('src/lib/trust/effective-trust-store.ts')) continue;
      if (/from\s+['"]@\/lib\/trust\/effective-trust-store['"]|import\s+['"]@\/lib\/trust\/effective-trust-store['"]/.test(read(rel))) importers.push(rel);
    }
  };
  walk('src');
  walk('app');
  assert.ok(importers.some((f) => f.startsWith('app/') || f.startsWith('src/components/')), `the app loads effective-trust-store (importers: ${importers.join(', ') || 'none'})`);
});

// ── the notice can arrive late: nothing of an owner who is no longer active may be readable ─────────────────────────────────────────

test('U7 (P0, control) a lock right after an unlock leaves nothing loaded', async () => {
  const a = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(a, 11);
  await settle(() => effectiveTrusted(a, peerOf(11)));
  assert.equal(effectiveTrusted(a, peerOf(11)), true, 'control: A is loaded while A is active');
  lockSession();
  await initSessionKey(PASS);
  lockSession(); // at once, before the notice has read who is active
  await drain();
  assert.equal(effectiveTrusted(a, peerOf(11)), false, 'locked: nothing of A is readable');
});

test('U8 (P1) an unlock whose notice is still reading the active owner, then a switch at once: the owner active BEFORE the switch is not loaded under the new one', async () => {
  const a = owner();
  const b = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(a, 12);
  await settle(() => effectiveTrusted(a, peerOf(12)));
  lockSession();
  await initSessionKey(PASS); // A is still the stored active owner
  await setActiveFingerprint(b); // the create/restore shape: a switch at once
  assert.equal(await getActiveFingerprint(), b);
  await drain(); // time for any late notice to land
  assert.equal(effectiveTrusted(a, peerOf(12)), false, 'A must not be readable while B is active');
});

test('U9 (P2) two switches that overlap: the owner of the first is not loaded under the owner of the second', async () => {
  const a = owner();
  const b = owner();
  const c = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(a, 13);
  await setActiveFingerprint(c);
  await drain();
  assert.equal(effectiveTrusted(a, peerOf(13)), false, 'control: C active, A cleared');
  await Promise.all([setActiveFingerprint(a), setActiveFingerprint(b)]);
  assert.equal(await getActiveFingerprint(), b);
  await drain();
  assert.equal(effectiveTrusted(a, peerOf(13)), false, 'A must not be readable while B is active');
});

test('U10 (P3) a write for the previous owner that commits after a switch invalidates that owner but does not load it again', async () => {
  const a = owner();
  const b = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(a, 14);
  await settle(() => effectiveTrusted(a, peerOf(14)));
  assert.equal(effectiveTrusted(a, peerOf(14)), true, 'control: A is loaded while A is active');
  const write = issueGatePass(a, peerOf(15)); // a write to A's lists, still in flight
  await setActiveFingerprint(b);
  await write;
  assert.equal(await getActiveFingerprint(), b);
  await drain();
  assert.equal(effectiveTrusted(a, peerOf(14)), false, 'A must not be readable while B is active');
});

test('U11 a switch while the session is LOCKED fires nothing (held by behaviour, not only by the source pin), and a later unlock loads the new owner', async () => {
  const a = owner();
  const b = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(a);
  await mutualAndGranted(b, 16);
  lockSession();
  const told: Array<string | null> = [];
  armed = (who) => { told.push(who); };
  try {
    await setActiveFingerprint(b); // locked: there is nothing to load and nobody to tell
    await drain();
    assert.deepEqual(told, [], 'no notice from a switch while locked');
    await initSessionKey(PASS);
    await settle(() => effectiveTrusted(b, peerOf(16)));
  } finally {
    armed = null;
  }
  assert.deepEqual(told, [b], 'one notice, from the unlock, naming the owner who is active now');
  assert.equal(effectiveTrusted(b, peerOf(16)), true, 'and the unlock loaded B');
});

test('U13 the owner the last notice named still reloads by itself when their evidence changes: a pass taken away reads untrusted at once, a pass given again reads trusted with no call from here', async () => {
  const o = owner();
  await initSessionKey(PASS);
  await setActiveFingerprint(o);
  await mutualAndGranted(o, 17);
  await settle(() => effectiveTrusted(o, peerOf(17)));
  assert.equal(effectiveTrusted(o, peerOf(17)), true, 'control: loaded');
  await removeGatePassesOfPeer(o, peerOf(17));
  assert.equal(effectiveTrusted(o, peerOf(17)), false, 'the write dropped the mirror at once');
  await issueGatePass(o, peerOf(17)); // their pass is still held; mine is given again
  await settle(() => effectiveTrusted(o, peerOf(17)));
  assert.equal(effectiveTrusted(o, peerOf(17)), true, 'and the reload ran by itself for the owner the notice named');
});

test('U12 source pins for the recut: every lock and switch moves one counter, a notice is dropped when it moved, a switch fires only if it is still the latest, and the store loads only the owner its last notice named', () => {
  const store = strip(read('src/lib/identity/client-store.ts'));
  const lockFn = store.slice(store.indexOf('function fireSessionLockHooks'), store.indexOf('const _sessionUnlockHooks'));
  assert.match(lockFn, /_notifyEpoch \+= 1/, 'a lock or a switch moves the counter');
  assert.match(store, /const epoch = _notifyEpoch;[\s\S]*?if \(epoch !== _notifyEpoch \|\| !_sessionKey\) return;/, 'the notice is checked against the counter after its await');
  const sw = store.slice(store.indexOf('export async function setActiveFingerprint'), store.indexOf('// ── Piece-2 mutual-block'));
  assert.match(sw, /fireSessionLockHooks\(\);\s*const epoch = _notifyEpoch;[\s\S]*?if \(_sessionKey && epoch === _notifyEpoch\) fireSessionUnlockHooks\(fingerprint\)/, 'a switch fires only if no later lock or switch came in while it wrote');
  const reg = strip(read('src/lib/trust/effective-trust-store.ts'));
  assert.match(reg, /let notifiedOwner: string \| null = null;/, 'the store keeps the owner its last notice named');
  assert.match(reg, /onSessionLock\(\(\) => \{\s*notifiedOwner = null;\s*clearTrustMirror\(\);\s*\}\);/, 'a lock forgets who was named and clears the mirror');
  assert.match(reg, /onTrustEvidenceChange\(\(ownerFingerprint\) => \{\s*invalidateTrustMirror\(ownerFingerprint\);\s*if \(ownerFingerprint === notifiedOwner\) void refreshTrustMirror\(ownerFingerprint\);\s*\}\);/, 'an evidence write loads only the owner the last notice named');
});
