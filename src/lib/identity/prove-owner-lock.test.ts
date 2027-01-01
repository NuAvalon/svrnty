// The proof of an owner (client-store.ts proveOwnerInSession) while the session changes under it. A lock and an unlock with a mistyped
// passphrase in the middle of the proof must end in "no", with nobody marked as verified. Two checks stop it, each enough alone
// (sessionVerifiesOwner's "is this still the open key" and proveOwnerInSession's assertLive); this test is red only without both.
import test from 'node:test';
import assert from 'node:assert/strict';
import { IDBFactory, IDBKeyRange } from 'fake-indexeddb';

const mem = () => {
  const s = new Map<string, string>();
  return { getItem: (k: string) => s.get(k) ?? null, setItem: (k: string, v: string) => { s.set(k, v); }, removeItem: (k: string) => { s.delete(k); }, clear: () => s.clear() };
};
const freshDevice = () => Object.assign(globalThis, { IDBKeyRange, indexedDB: new IDBFactory(), localStorage: mem(), sessionStorage: mem() });
freshDevice();

/** Runs the proof, holds it after its first decryption, calls `between`, then lets it finish. */
async function heldProof(store: typeof import('./client-store'), me: string, between: () => Promise<void>) {
  const real = crypto.subtle.decrypt.bind(crypto.subtle);
  const restore = () => Object.defineProperty(crypto.subtle, 'decrypt', { configurable: true, value: real });
  let release = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  let hits = 0;
  Object.defineProperty(crypto.subtle, 'decrypt', {
    configurable: true,
    value: async (...a: Parameters<typeof real>) => { const out = await real(...a); hits += 1; await gate; return out; },
  });
  try {
    const answer = store.proveOwnerInSession(me);
    const end = Date.now() + 10_000;
    while (hits === 0) {
      if (Date.now() > end) assert.fail('the proof never reached a decryption');
      await new Promise((r) => setTimeout(r, 5));
    }
    restore();
    await between();
    release();
    return { answer: await answer, marked: store.isOwnerVerifiedBySession(me) };
  } finally {
    restore();
    release();
  }
}

test('LP1 a lock and an unlock under a typo while the proof is read: no, and nobody is marked', async () => {
  freshDevice();
  const store = await import('./client-store');
  const { BrowserIdentity } = await import('./browser-identity');
  const pass = 'Cat phone passphrase for this test';
  const me = (await new BrowserIdentity().generateIdentity({ name: 'Cat', email: 'cat@example.test' }, { unlockPassphrase: pass })).fingerprint;
  assert.equal(store.isOwnerVerifiedBySession(me), false, 'control: a new identity is not proved yet');
  const got = await heldProof(store, me, async () => {
    store.lockSession();
    await store.initSessionKey('a typo of the passphrase').catch(() => {});
  });
  assert.equal(store.isSessionUnlocked(), true, 'control: the session of the typo is open');
  assert.deepEqual(got, { answer: false, marked: false });
  store.lockSession();
  await store.initSessionKey(pass);
  assert.equal(store.isOwnerVerifiedBySession(me), true, 'control: the right passphrase afterwards proves at the unlock');
});

test('LP2 control: the same held proof with nothing in between is a yes', async () => {
  const store = await import('./client-store');
  const { BrowserIdentity } = await import('./browser-identity');
  store.lockSession();
  freshDevice();
  const me = (await new BrowserIdentity().generateIdentity({ name: 'Dee', email: 'dee@example.test' }, { unlockPassphrase: 'Dee phone passphrase for this test' })).fingerprint;
  assert.deepEqual(await heldProof(store, me, async () => {}), { answer: true, marked: true });
});
