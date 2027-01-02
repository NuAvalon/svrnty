// src/lib/crypto/kdf-offthread.ts
// Argon2id for the page: the same derivation as kdf.ts deriveKeyArgon2id, run in a worker so the page does not freeze for the seconds it takes.
//
// Why not the library's own async variant: it "yields" with a microtask, which lets neither a paint nor a tap through. Measured here: 64 MiB, t=3,
// the longest gap between two timer ticks was 2,581 ms synchronous and 2,460 ms with the async variant; the keys were identical.
//
// Rules this file keeps:
//  - The parameter limits are checked BEFORE anything is spawned (and again inside the worker): a hostile file's numbers never start a derivation.
//  - The passphrase goes to the worker as TRANSFERRED bytes (the page's copy is detached) and the worker zeroes them; the string the caller passed
//    in cannot be wiped (strings are immutable), which is true of every caller of the synchronous path too.
//  - One worker per derivation, terminated when it answers or fails: nothing keeps key material or 64 MiB alive between uses.
//  - Where no worker can be had (no Worker global, as in node tests; or the browser refuses to start one) the SAME derivation runs on the calling
//    thread, and ONLY then (a worker that started and died is a failure, not a retry on the page). That keeps a backup possible; it also means a policy that blocks the worker shows up as a freeze, which the browser test for this
//    file measures, not as a failure.
//  - Nothing waits for ever for a worker to START: from before its module is loaded until it says "ready" there are START_TICKS ticks, then one new try, then
//    Argon2StartTimeout. There is no limit on the derivation itself: a slow phone needs minutes for it. Ticks, not one long timer: a page that slept or was
//    busy gets one tick for all that time, so it can't use them up; in the background a browser ticks slower, so the wait is longer there, never shorter.
//  - The passphrase goes out only AFTER "ready": a worker that never starts never holds it.
//  - A caller's signal ends it at any moment: while the worker's module loads, between the tries, and while it derives. The worker is ended with it, and the
//    answer is DeriveCancelled. Only a derivation on this thread can't be stopped: the page stands still, so nobody can press Cancel either.

import { assertParamsWithinLimits, deriveKeyArgon2id } from './kdf';
import { ARGON2_FAILED, type Argon2Request, type Argon2Response, type Argon2Ready } from './argon2-worker-core';

export interface Argon2WorkerLike {
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onmessageerror: ((ev: unknown) => void) | null;
  postMessage(msg: unknown, transfer?: Transferable[]): void;
  terminate(): void;
}
export type Argon2WorkerFactory = () => Argon2WorkerLike | null | Promise<Argon2WorkerLike | null>;

/**
 * The real worker: a same-origin script (the page's policy allows 'self' and refuses blob: workers). null where there is no Worker global. The module
 * that names the script is loaded on demand, so importing this file never touches `import.meta` (see kdf-worker-factory.ts).
 */
export const realWorkerFactory: Argon2WorkerFactory = async () => {
  if (typeof Worker === 'undefined') return null;
  return (await import('./kdf-worker-factory')).createArgon2Worker();
};

/** How long a worker may take to say it started: this many ticks, per try, and this many tries. Measured start on a production build: about 20 ms, at most 539 ms of 45 on a fully busy machine. */
export const START_TICKS = 20;
export const START_TICK_MS = 1000;
export const START_TRIES = 2;

/** No worker said "ready" in any try. Nothing was derived, and no worker was given the passphrase. */
export class Argon2StartTimeout extends Error {
  readonly code = 'argon2-start-timeout' as const;
  constructor() { super('argon2: the worker did not start'); this.name = 'Argon2StartTimeout'; }
}

/** The caller's signal ended it. Not a failure: whoever gave the signal knows, and nothing is shown for it. */
export class DeriveCancelled extends Error {
  readonly code = 'derive-cancelled' as const;
  constructor() { super('argon2: cancelled by the caller'); this.name = 'DeriveCancelled'; }
}

/** Calls `tick` again and again until the returned function is called. Tests pass their own. */
export type Argon2Ticker = (tick: () => void) => () => void;
const realTicker: Argon2Ticker = (tick) => { const t = setInterval(tick, START_TICK_MS); return () => clearInterval(t); };

function end(w: Argon2WorkerLike): void {
  w.onmessage = null; w.onerror = null; w.onmessageerror = null;
  try { w.terminate(); } catch { /* already gone */ }
}

/** One try: a worker that said it started; null when none can be had here (the caller derives on this thread); 'silent' when the ticks ran out. */
function startWorker(factory: Argon2WorkerFactory, every: Argon2Ticker, signal?: AbortSignal): Promise<Argon2WorkerLike | null | 'silent'> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new DeriveCancelled()); return; }
    let settled = false;
    let made: Argon2WorkerLike | null = null;
    let left = START_TICKS;
    const settle = (fn: () => void) => { if (settled) return; settled = true; stop(); signal?.removeEventListener('abort', cancel); fn(); };
    const giveUp = (fn: () => void) => settle(() => { if (made) end(made); fn(); });
    const cancel = () => giveUp(() => reject(new DeriveCancelled()));
    signal?.addEventListener('abort', cancel);
    const stop = every(() => { left -= 1; if (left <= 0) giveUp(() => resolve('silent')); }); // before the factory: loading its module can hang as well
    (async () => factory())().then((w) => {
      if (settled) { if (w) end(w); return; } // it came after the limit: it is given nothing
      if (!w) { settle(() => resolve(null)); return; }
      made = w;
      w.onmessage = (ev) => {
        // Whatever a worker sends is untrusted shape: property reads only (never `in`, which throws on a primitive). It was asked nothing yet, so anything but "ready" is a failure.
        const first = ev.data as Partial<Argon2Ready> | null | undefined;
        if (first && first.ready === true) settle(() => resolve(w));
        else giveUp(() => reject(new Error(ARGON2_FAILED)));
      };
      // An error BEFORE the worker said it started means it could not load or start (e.g. the page's policy refused it): the same derivation, on this thread.
      w.onerror = () => giveUp(() => resolve(null));
      w.onmessageerror = () => giveUp(() => reject(new Error(ARGON2_FAILED)));
    }, () => settle(() => resolve(null)));
  });
}

export async function deriveKeyArgon2idOffThread(
  passphrase: string,
  salt: Uint8Array,
  params: { time_cost: number; memory_cost: number; parallelism: number },
  factory: Argon2WorkerFactory = realWorkerFactory,
  every: Argon2Ticker = realTicker,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  assertParamsWithinLimits(params); // a rejected promise, before any worker exists

  let w: Argon2WorkerLike | null | 'silent' = 'silent';
  for (let i = 0; i < START_TRIES && w === 'silent'; i++) w = await startWorker(factory, every, signal);
  if (w === 'silent') throw new Argon2StartTimeout(); // not on this thread: a page frozen for minutes is worse than a sentence
  if (signal?.aborted) { if (w) end(w); throw new DeriveCancelled(); } // it came between "ready" and here
  if (w === null) return deriveKeyArgon2id(passphrase, salt, params);
  return askWorker(w, passphrase, salt, params, signal);
}

/** The worker said it started: hand it the request and wait for its answer, however long the derivation takes. */
function askWorker(
  w: Argon2WorkerLike,
  passphrase: string,
  salt: Uint8Array,
  params: { time_cost: number; memory_cost: number; parallelism: number },
  signal?: AbortSignal,
): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', cancel);
      end(w);
      fn();
    };
    const cancel = () => finish(() => reject(new DeriveCancelled()));
    signal?.addEventListener('abort', cancel);
    w.onmessage = (ev) => {
      const res = ev.data as Partial<Argon2Response> | null | undefined;
      if (res && res.ok === true && res.key instanceof ArrayBuffer) { const key = res.key; finish(() => resolve(new Uint8Array(key))); }
      else finish(() => reject(new Error(res && res.ok === false && typeof res.reason === 'string' ? res.reason : ARGON2_FAILED)));
    };
    // It ran and died (an out-of-memory worker, say): never re-run 64 MiB on the page, which could take the tab with it.
    w.onerror = () => finish(() => reject(new Error(ARGON2_FAILED)));
    w.onmessageerror = () => finish(() => reject(new Error(ARGON2_FAILED)));

    // Copies that are exactly the bytes (a view onto a larger buffer would send the whole buffer); the original passphrase bytes are wiped here, and the
    // caller's salt is never the thing that gets transferred.
    const pass = new TextEncoder().encode(passphrase);
    const passBuf = pass.slice().buffer as ArrayBuffer;
    pass.fill(0);
    const saltBuf = salt.slice().buffer as ArrayBuffer;
    const req: Argon2Request = { passphrase: passBuf, salt: saltBuf, params: { time_cost: params.time_cost, memory_cost: params.memory_cost, parallelism: params.parallelism } };
    // It can't be asked at all, so it has done nothing: the same derivation, on this thread.
    try { w.postMessage(req, [passBuf, saltBuf]); } catch { finish(() => { try { resolve(deriveKeyArgon2id(passphrase, salt, params)); } catch (e) { reject(e); } }); }
  });
}
