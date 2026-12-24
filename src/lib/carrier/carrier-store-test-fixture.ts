// src/lib/carrier/carrier-store-test-fixture.ts: TEST-ONLY. The sealed carrier store (carrier-store.ts) over an in-memory KV and an AES-GCM sealer of
// the same shape client-store builds (a JSON blob {iv, ciphertext}, the AAD binding the owner and the row's AAD), so the carrier's own suite can run over
// the sealed store as well as the in-memory one. The real client-store sealer is pinned in identity/carrier-store-ports.test.ts. Imported by tests only;
// nothing in the app imports it.
import { bytesToHex } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { createSealedCarrierStores, type CarrierKV, type CarrierSealer, type SealedCarrierStores } from './carrier-store';

export interface MemKV extends CarrierKV {
  map: Map<string, string>;
  /** Runs inside a swap or swapAll, after the caller read and before the compare (another tab's write lands here). */
  beforeSwap: (() => Promise<void>) | null;
}

export function memKV(map = new Map<string, string>()): MemKV {
  const kv: MemKV = {
    map,
    beforeSwap: null,
    async get(key) {
      return map.get(key);
    },
    async swap(key, expected, next) {
      return kv.swapAll([{ key, expected, next }]);
    },
    async swapAll(ops) {
      if (kv.beforeSwap) { const f = kv.beforeSwap; kv.beforeSwap = null; await f(); }
      if (ops.some((o) => map.get(o.key) !== o.expected)) return false;
      for (const o of ops) if (o.next === undefined) map.delete(o.key); else map.set(o.key, o.next);
      return true;
    },
    async keys(prefix) {
      return [...map.keys()].filter((k) => k.startsWith(prefix)).sort();
    },
  };
  return kv;
}

const aesKey = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

const b64 = (u: Uint8Array): string => Buffer.from(u).toString('base64');
const ad = (owner: string, aad: string): Uint8Array => new TextEncoder().encode(`${owner}\u0000${aad}`);

export function sealerFor(owner: string, locked = { v: false }, key: Promise<CryptoKey> = aesKey): CarrierSealer {
  return {
    async seal(aad, value) {
      if (locked.v) throw new Error('locked');
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad(owner, aad) }, await key, new TextEncoder().encode(JSON.stringify(value)));
      return JSON.stringify({ iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) });
    },
    async open(aad, blob) {
      if (locked.v) throw new Error('locked');
      const p = JSON.parse(blob) as { iv: string; ciphertext: string };
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(p.iv, 'base64'), additionalData: ad(owner, aad) }, await key, Buffer.from(p.ciphertext, 'base64'));
      return JSON.parse(new TextDecoder().decode(pt));
    },
  };
}

const hmacKeys = new Map<string, Promise<CryptoKey>>();
/** The owner's tag function: under its one fixture key per owner, or under `key` (another passphrase's tag key). */
export function peerTagFor(owner: string, key?: Promise<CryptoKey>): (peer: string) => Promise<string> {
  if (!hmacKeys.has(owner)) hmacKeys.set(owner, crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']));
  const k = key ?? hmacKeys.get(owner)!;
  return async (peer) => bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', await k, new TextEncoder().encode(peer))));
}

/** A fresh pair of keys, as another passphrase would derive: an AES key and a tag key. */
export function otherKeys(): { aes: Promise<CryptoKey>; tag: Promise<CryptoKey> } {
  return {
    aes: crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']),
    tag: crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
  };
}

/** A canonical 64-hex owner id for a test phone's name. */
export const ownerOf = (name: string): string => bytesToHex(sha256(new TextEncoder().encode(`fixture-owner:${name}`)));

export interface SealedSide extends SealedCarrierStores { kv: MemKV; locked: { v: boolean }; owner: string }

export function sealedSide(owner: string, kv: MemKV = memKV(), key?: Promise<CryptoKey>, tagKey?: Promise<CryptoKey>): SealedSide {
  const locked = { v: false };
  const s = createSealedCarrierStores({ kv, sealer: sealerFor(owner, locked, key), owner, peerTag: peerTagFor(owner, tagKey), unlocked: () => !locked.v });
  return { ...s, kv, locked, owner };
}

/**
 * Every method call of `obj` runs after the previous one finished, in call order: a caller that fires a write without awaiting it (as the carrier suite
 * seeds its rows) still has it land before its next call, as the in-memory store does by finishing synchronously.
 */
export function serialized<T extends object>(obj: T): T {
  let chain: Promise<unknown> = Promise.resolve();
  // Only the store's own methods queue: a stub a test assigns later wraps a queued original, and queueing the stub too would wait on itself.
  const own = new Map(Object.entries(obj).filter(([, v]) => typeof v === 'function'));
  return new Proxy(obj, {
    get(target, prop, receiver) {
      const v = Reflect.get(target, prop, receiver);
      if (typeof v !== 'function' || typeof prop !== 'string' || own.get(prop) !== v) return v;
      return (...args: unknown[]) => {
        const run = chain.then(() => (v as (...a: unknown[]) => unknown).apply(target, args));
        chain = run.catch(() => undefined);
        return run;
      };
    },
  });
}
