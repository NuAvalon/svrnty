// e2e/helpers/gate-claim-harness.ts
// Bundled by esbuild and injected into the page by e2e/gate-claim-idb.spec.ts. It runs the app's REAL replay store (getGateClaimStore) over the REAL client-store: real IndexedDB in a real
// browser, real AES-GCM under the real session key, real cross-tab transactions. Nothing here stands in for the thing under test; the only helpers are raw reads/writes of the settings rows
// (to look at what is stored and to plant a corrupt salt, the browser twin of unit test G7).
import { initSessionKey, lockSession, listIdentities, exportAll, getGateClaimStore, purgeGateClaims, GATE_CLAIM_SALT_RECORD_ID } from '@/lib/identity/client-store';
import { buildContactAAD, CONTACT_ENC_VERSION } from '@/lib/identity/contact-crypto';

type Answer = 'won' | 'duplicate' | 'busy' | 'pass-full';

declare global {
  interface Window {
    __gc: {
      init(passphrase: string): Promise<void>;
      lock(): void;
      ownerFp(): Promise<string>;
      /** One claim of (passId fixed, nonce = nonceSeed) as envelope `env`. */
      claim(owner: string, nonceSeed: number, env: string): Promise<Answer>;
      /** `n` claims of the SAME key at once, envelopes env-<tag>-<i>. */
      claimMany(owner: string, nonceSeed: number, n: number, tag: string): Promise<Answer[]>;
      settle(owner: string, nonceSeed: number, env: string): Promise<void>;
      /** The same, but waits until the wall-clock instant `startAt` (ms since epoch) first, so TWO pages start within a few ms of each other instead of one evaluate round-trip apart. */
      /** TEST-ONLY BARRIER, armed AFTER a damaged salt is planted. The FIRST crypto.subtle.decrypt on this page that REJECTS **and whose additionalData is the SALT's** (buildContactAAD(CONTACT_ENC_VERSION, GATE_CLAIM_SALT_RECORD_ID, owner), all imported: an unrelated rejecting decrypt never takes it, G-21b; a barrier armed for another owner never engages, G-21c) waits at
       * window.__gcBarrier() (the spec exposes it; it resolves only when BOTH pages are there) and then lets the rejection continue; it disarms itself after that ONE pass, so the CAS loser's reload of the
       * winner's salt (which decrypts fine) can never wait on a second barrier. A barrier that times out REJECTS, so the claim throws and the test fails: it is never skipped. */
      /** The app's own CONTACT_ENC_VERSION: the spec plants the damaged salt with it, so the plant and the barrier's AAD cannot drift apart. */
      encVersion(): number;
      armBarrier(owner: string): void;
      /** The barrier's own counters (the spec asserts an UNRELATED rejection leaves it armed with nothing passed). */
      barrierState(): { armed: boolean; passed: number };
      /** A decrypt that REJECTS and is NOT the salt's (a fresh key, a made-up AAD): it goes through the same patched decrypt as the app's. */
      unrelatedReject(): Promise<'rejected' | 'accepted'>;
      /** Restore decrypt; returns how many times THIS page passed the barrier (the spec asserts exactly 1). */
      disarmBarrier(): number;
      claimManyAt(owner: string, nonceSeed: number, n: number, tag: string, startAt: number): Promise<Answer[]>;
      claimOutcomeAt(owner: string, nonceSeed: number, env: string, startAt: number): Promise<{ answer: Answer } | { threw: string }>;
      /** Throws the claim's error, reported as { threw: message } instead of rejecting, so a spec can assert the fault. */
      claimOutcome(owner: string, nonceSeed: number, env: string): Promise<{ answer: Answer } | { threw: string }>;
      /** A claim at an explicit epoch (the row it makes expires at nowEpoch + 10), so a LATER epoch can expire it and a rotation can find the store empty. A throw is reported as { threw }. */
      claimAtEpoch(owner: string, nonceSeed: number, env: string, nowEpoch: number): Promise<{ answer: Answer } | { threw: string }>;
      /** A new salt, ONLY when the store holds no live row at `nowEpoch` (its prune runs first). Throws when it does not. */
      rotateSalt(owner: string, nowEpoch: number): Promise<void>;
      counts(owner: string): Record<string, number>;
      claimRows(owner: string): Promise<number>;
      saltRows(owner: string): Promise<string[]>;
      plantSalt(owner: string, value: string): Promise<void>;
      exportText(owner: string): Promise<string>;
      allRowKeys(): Promise<string[]>;
      purge(owner: string): Promise<void>;
    };
  }
}

const NOW = 100;
const bytes = (from: number, len: number): Uint8Array => Uint8Array.from({ length: len }, (_, i) => (from + i) & 0xff);
const PASS_ID = bytes(0x40, 16);
const args = (env: string, nonceSeed: number) => ({ passId: PASS_ID, nonce: bytes(nonceSeed, 16), env, nowEpoch: NOW, keepUntilEpoch: NOW + 10 });

let realDecrypt: SubtleCrypto['decrypt'] | null = null;
let barrierArmed = false;
let barrierPassed = 0;

/** Do these AES-GCM additionalData bytes equal `y`? (the decrypt's own argument may be an ArrayBuffer or a view) */
const sameBytes = (x: BufferSource | undefined, y: Uint8Array): boolean => {
  if (!x) return false;
  const v = ArrayBuffer.isView(x) ? new Uint8Array(x.buffer, x.byteOffset, x.byteLength) : new Uint8Array(x);
  return v.length === y.length && v.every((b, i) => b === y[i]);
};

/** Resolve at the wall-clock instant `startAt` (ms since epoch); at once if it has passed. */
const waitUntil = (startAt: number): Promise<void> => new Promise((res) => setTimeout(res, Math.max(0, startAt - Date.now())));

/** The settings store of the app's database (the real app holds more than one IndexedDB: pick the one with a `settings` store). */
async function withSettingsDb<T>(fn: (db: IDBDatabase) => Promise<T>): Promise<T> {
  for (const info of await indexedDB.databases()) {
    const db: IDBDatabase = await new Promise((res, rej) => { const r = indexedDB.open(info.name as string); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    try {
      if (!db.objectStoreNames.contains('settings')) continue;
      return await fn(db);
    } finally { db.close(); }
  }
  throw new Error('no database with a settings store');
}
const allKeys = (): Promise<string[]> => withSettingsDb((db) => new Promise<string[]>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAllKeys(); q.onsuccess = () => res(q.result as string[]); q.onerror = () => rej(q.error); }));

window.__gc = {
  init: (p) => initSessionKey(p) as unknown as Promise<void>,
  lock: () => lockSession(),
  ownerFp: async () => (await listIdentities())[0]?.fingerprint ?? '',
  claim: (owner, nonceSeed, env) => getGateClaimStore(owner).claim(args(env, nonceSeed)),
  claimMany: (owner, nonceSeed, n, tag) => Promise.all(Array.from({ length: n }, (_, i) => getGateClaimStore(owner).claim(args(`env-${tag}-${i}`, nonceSeed)))),
  armBarrier: (owner) => {
    if (realDecrypt) return;
    // The AAD the salt row is decrypted under, built from the app's OWN constants: the barrier engages on THIS decrypt and no other.
    const saltAad = buildContactAAD(CONTACT_ENC_VERSION, GATE_CLAIM_SALT_RECORD_ID, owner);
    const real = crypto.subtle.decrypt.bind(crypto.subtle);
    realDecrypt = real;
    barrierArmed = true;
    barrierPassed = 0;
    crypto.subtle.decrypt = (async (...a: Parameters<SubtleCrypto['decrypt']>) => {
      try {
        return await real(...a);
      } catch (e) {
        if (barrierArmed && sameBytes((a[0] as AesGcmParams).additionalData, saltAad)) {
          barrierArmed = false; // ONE pass only
          await (window as unknown as { __gcBarrier(): Promise<void> }).__gcBarrier();
          barrierPassed++;
        }
        throw e;
      }
    }) as SubtleCrypto['decrypt'];
  },
  encVersion: () => CONTACT_ENC_VERSION,
  barrierState: () => ({ armed: barrierArmed, passed: barrierPassed }),
  unrelatedReject: async () => {
    const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    try {
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12), additionalData: new Uint8Array([1, 2, 3]) }, k, new Uint8Array(32));
      return 'accepted';
    } catch { return 'rejected'; }
  },
  disarmBarrier: () => {
    const n = barrierPassed;
    if (realDecrypt) { crypto.subtle.decrypt = realDecrypt; realDecrypt = null; }
    barrierArmed = false;
    return n;
  },
  claimManyAt: async (owner, nonceSeed, n, tag, startAt) => { await waitUntil(startAt); return window.__gc.claimMany(owner, nonceSeed, n, tag); },
  claimOutcomeAt: async (owner, nonceSeed, env, startAt) => { await waitUntil(startAt); return window.__gc.claimOutcome(owner, nonceSeed, env); },
  settle: (owner, nonceSeed, env) => getGateClaimStore(owner).settle({ passId: PASS_ID, nonce: bytes(nonceSeed, 16), env, nowEpoch: NOW }),
  claimOutcome: async (owner, nonceSeed, env) => {
    try { return { answer: await getGateClaimStore(owner).claim(args(env, nonceSeed)) }; } catch (e) { return { threw: (e as Error).message }; }
  },
  claimAtEpoch: async (owner, nonceSeed, env, nowEpoch) => {
    try {
      return { answer: await getGateClaimStore(owner).claim({ ...args(env, nonceSeed), nowEpoch, keepUntilEpoch: nowEpoch + 10 }) };
    } catch (e) {
      return { threw: e instanceof Error ? e.message : String(e) };
    }
  },
  rotateSalt: (owner, nowEpoch) => getGateClaimStore(owner).rotateSalt(nowEpoch),
  counts: (owner) => getGateClaimStore(owner).takeCounts(),
  claimRows: async (owner) => (await allKeys()).filter((k) => k.startsWith(`gc:${owner}:`)).length,
  saltRows: async (owner) => withSettingsDb((db) => new Promise<string[]>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res((q.result as Array<{ key: string; value: string }>).filter((r) => r.key === `gc_salt:${owner}`).map((r) => r.value)); q.onerror = () => rej(q.error); })),
  plantSalt: (owner, value) => withSettingsDb((db) => new Promise<void>((res, rej) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put({ key: `gc_salt:${owner}`, value }); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); })),
  exportText: async (owner) => JSON.stringify(await exportAll(owner, true)),
  allRowKeys: allKeys,
  purge: (owner) => purgeGateClaims(owner),
};
