// What has to happen around one change of the switch: the lock, the write, the read-back, and the server's allowed list.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setContactVisibility, storedContactVisibility, type SetContactVisibilityDeps } from './set-contact-visibility';

const OWNER = 'a'.repeat(64);
const PEER = 'b'.repeat(64);

type Meta = { share_settings?: Record<string, unknown> };
type Row = { id: string; metadata?: Meta; blocked?: boolean };
type Sent = { ownerFp: string; senderFp: string; consent: { openVisibility: boolean; perContactPrivate: boolean; blocked: boolean } };

function world(start: Row | null, over: Record<string, unknown> = {}) {
  const log: string[] = [];
  const sent: Sent[] = [];
  const state: { row: Row | null } = { row: start };
  const deps = {
    read: async () => { log.push('read'); return state.row; },
    setVisible: async (_o: string, _c: string, visible: boolean) => {
      log.push('write');
      if (state.row) state.row = { ...state.row, metadata: { ...state.row.metadata, share_settings: { ...state.row.metadata?.share_settings, per_contact_private: !visible } } };
    },
    lock: async (id: string, run: () => Promise<void>) => { log.push(`lock ${id}`); await run(); log.push('unlock'); },
    reconcile: async (args: Sent) => { sent.push(args); },
    ...over,
  } as unknown as SetContactVisibilityDeps;
  return { deps, log, sent, state };
}
const settle = () => new Promise((r) => setImmediate(r));
// A contact the owner chose to show: the answer 'shown' (a stored per_contact_private:false alone means nothing).
const open = (): Row => ({ id: 'row-1', metadata: { share_settings: { open_visibility: true, per_contact_private: false, know_choice: 'shown' } } });
const readFailsAfterTheWrite = () => {
  let reads = 0;
  return async () => { if (++reads === 2) throw new Error('read failed'); return open(); };
};

test('V1 going private: the write runs inside the contact lock, the record is read back, and the server list is told "private"', async () => {
  const w = world(open());
  assert.equal(await setContactVisibility(OWNER, PEER, false, w.deps), 'hidden');
  await settle();
  assert.deepEqual(w.log, ['read', 'lock row-1', 'write', 'unlock', 'read']);
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].ownerFp, OWNER);
  assert.equal(w.sent[0].senderFp, PEER);
  assert.equal(w.sent[0].consent.perContactPrivate, true);
});

test('V2 the answer is the STORED value, not the one asked for', async () => {
  const w = world(open(), { setVisible: async () => undefined }); // the write did nothing
  assert.equal(await setContactVisibility(OWNER, PEER, false, w.deps), 'visible');
  await settle();
  assert.equal(w.sent[0].consent.perContactPrivate, false);
});

test('V3 a write that fails rejects, and nothing is sent', async () => {
  const w = world(open(), { setVisible: async () => { throw new Error('locked'); } });
  await assert.rejects(setContactVisibility(OWNER, PEER, false, w.deps), /locked/);
  await settle();
  assert.equal(w.sent.length, 0);
});

test('V4 no such contact: rejects before any lock or write', async () => {
  const w = world(null);
  await assert.rejects(setContactVisibility(OWNER, PEER, false, w.deps), /no such contact/);
  assert.deepEqual(w.log, ['read']);
});

test('V5 private, saved, but not readable afterwards: not a failed save, and the row on the server is still taken down', async () => {
  const w = world(open(), { read: readFailsAfterTheWrite() });
  assert.equal(await setContactVisibility(OWNER, PEER, false, w.deps), 'unreadable');
  await settle();
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].consent.openVisibility, false);
});

test('V6 "show", saved, but not readable afterwards: not a failed save, and nothing is opened on the server', async () => {
  const w = world(open(), { read: readFailsAfterTheWrite() });
  assert.equal(await setContactVisibility(OWNER, PEER, true, w.deps), 'unreadable');
  await settle();
  assert.equal(w.sent.length, 0);
});

test('V7 the contact disappeared during the write: its row is taken down, and no setting is claimed', async () => {
  const w = world(open());
  w.deps.setVisible = async () => { w.state.row = null; };
  assert.equal(await setContactVisibility(OWNER, PEER, false, w.deps), 'unreadable');
  await settle();
  assert.equal(w.sent.length, 1);
  assert.equal(w.sent[0].consent.openVisibility, false);
});

test('V8 a server that fails, or never answers, does not change or delay the answer', async () => {
  const failing = world(open(), { reconcile: () => { throw new Error('offline'); } });
  assert.equal(await setContactVisibility(OWNER, PEER, false, failing.deps), 'hidden');
  const silent = world(open(), { reconcile: () => new Promise(() => undefined) });
  assert.equal(await setContactVisibility(OWNER, PEER, false, silent.deps), 'hidden');
  await settle();
});

test('V9 a stored value that makes no sense is "unreadable", and opens nothing on the server', async () => {
  const w = world({ id: 'row-1', metadata: { share_settings: { open_visibility: true, per_contact_private: 'no' } } }, { setVisible: async () => undefined });
  assert.equal(await setContactVisibility(OWNER, PEER, true, w.deps), 'unreadable');
  await settle();
  assert.equal(w.sent[0].consent.openVisibility, false);
});

test('V10 a contact that is blocked stays blocked in what the server list is told', async () => {
  const w = world({ ...open(), blocked: true });
  assert.equal(await setContactVisibility(OWNER, PEER, true, w.deps), 'visible');
  await settle();
  assert.equal(w.sent[0].consent.blocked, true);
});

test('V11 reading for a screen: "hidden" is never said about a contact that could not be read', async () => {
  const read = (fn: () => Promise<unknown>) => storedContactVisibility(OWNER, PEER, { read: fn } as never);
  assert.equal(await read(async () => ({ metadata: { share_settings: { per_contact_private: true } } })), 'hidden');
  assert.equal(await read(async () => open()), 'visible');
  assert.equal(await read(async () => { throw new Error('locked'); }), 'unreadable');
  assert.equal(await read(async () => null), 'unreadable');
  assert.equal(await read(async () => ({ metadata: { share_settings: { per_contact_private: 1 } } })), 'unreadable');
});
