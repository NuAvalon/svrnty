// CUR-2 — method-history unit tests. #1081: the log is sealed at rest, so these run the real client-store against fake-indexeddb (a test double), with an unlocked
// session and an owner whose key record that session opens. The sealing, migration and lock rules themselves are pinned in src/lib/identity/owner-data.test.ts.
// Run: npx tsx --test src/components/identity/method-history.test.ts

import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { initSessionKey, lockSession, storeKey } from '@/lib/identity/client-store';
import { __resetOwnerDataForTests, loadOwnerRow } from '@/lib/identity/owner-data';
import {
  METHOD_HISTORY_ROW,
  appendMethodRevision,
  latestRevision,
  loadMethodHistory,
  requestRestorePrevious,
  revisionsForPeer,
  summarizeRevision,
} from './method-history';

const PASS = 'method-history-test-passphrase';
const PEER = 'bb'.repeat(20);
let n = 0;

function memStorage() {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: string) => {
      map.set(k, v);
    },
    removeItem: (k: string) => {
      map.delete(k);
    },
    clear: () => map.clear(),
  };
}

/** A fresh owner with a key record the session opens, its (empty) log loaded. */
async function owner(): Promise<string> {
  await initSessionKey(PASS);
  const o = `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
  await storeKey(o, `pk-${o}`, PASS);
  await loadOwnerRow(METHOD_HISTORY_ROW, o);
  return o;
}

beforeEach(() => {
  lockSession();
  __resetOwnerDataForTests();
  (globalThis as unknown as { localStorage: ReturnType<typeof memStorage> }).localStorage = memStorage();
});

test('append + load method history', async () => {
  const OWNER = await owner();
  const a = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'old@x.co',
    recipientFingerprints: [PEER],
  });
  const b = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'new@x.co',
    previousValue: 'old@x.co',
    recipientFingerprints: [PEER],
  });
  assert.ok(a && b, 'both appends accepted');
  const list = loadMethodHistory(OWNER);
  assert.equal(list.length, 2);
  assert.equal(a.localVersion, 1);
  assert.equal(b.localVersion, 2);
  assert.equal(latestRevision(list)?.value, 'new@x.co');
  assert.match(summarizeRevision(b), /email/);
});

test('revisionsForPeer falls back to full log when none tagged', async () => {
  const OWNER = await owner();
  appendMethodRevision(OWNER, { kind: 'site', value: 'https://a.example' });
  const all = loadMethodHistory(OWNER);
  assert.equal(revisionsForPeer(all, PEER).length, 1);
});

test('restore-previous appends draft and honestly reports signing-not-live', async () => {
  const OWNER = await owner();
  appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'one@x.co',
    recipientFingerprints: [PEER],
  });
  const second = appendMethodRevision(OWNER, {
    kind: 'email',
    value: 'two@x.co',
    previousValue: 'one@x.co',
    recipientFingerprints: [PEER],
  });
  assert.ok(second);
  const result = await requestRestorePrevious({
    ownerFingerprint: OWNER,
    revisionId: second.id,
  });
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, 'signing-not-live');
  const list = loadMethodHistory(OWNER);
  assert.equal(list.length, 3);
  assert.equal(list[2].value, 'one@x.co');
  assert.equal(list[2].status, 'local-only');
});

test('restore with no previous fails honestly', async () => {
  const OWNER = await owner();
  const only = appendMethodRevision(OWNER, { kind: 'phone', value: '+1' });
  assert.ok(only);
  const result = await requestRestorePrevious({
    ownerFingerprint: OWNER,
    revisionId: only.id,
  });
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.reason, 'no-previous');
});
