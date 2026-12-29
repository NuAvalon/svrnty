// src/lib/carrier/carrier-runtime.test.ts — when the update carrier runs: one carrier per owner per device through a lock, a
// verified unlock only, stop on lock or switch, the doorbell as "look now" only, and a look that throws never stops the next.
// The lock manager here is a fake with the Web Locks rules the runtime relies on (exclusive, first come first served, withdrawn by its
// signal); the browser's own is the e2e specs' job.
// Run: npx tsx --test src/lib/carrier/carrier-runtime.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DOORBELL_GAP_MS, TICK_MS, carrierLockName, createCarrierRuntime, listenCarrierDoorbell, type CarrierLocks } from './carrier-runtime';

const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const flush = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };

/** A clock with timers that run only when advanced. */
function clock() {
  let now = 1_000_000;
  let timers: { at: number; fn: () => void; id: number }[] = [];
  let ids = 0;
  return {
    now: () => now,
    schedule(fn: () => void, ms: number) {
      const id = ++ids;
      timers.push({ at: now + ms, fn, id });
      return () => { timers = timers.filter((t) => t.id !== id); };
    },
    async advance(ms: number) {
      const end = now + ms;
      for (;;) {
        await flush();
        timers.sort((x, y) => x.at - y.at);
        const t = timers[0];
        if (!t || t.at > end) break;
        timers.shift();
        now = t.at;
        t.fn();
      }
      now = end;
      await flush();
    },
  };
}

/** Exclusive locks, granted first come first served, withdrawn by the request's signal; one manager = one device. */
function lockManager() {
  const holders = new Map<string, true>();
  const queues = new Map<string, { cb: () => Promise<void>; signal: AbortSignal; done: (e?: unknown) => void }[]>();
  const requested: string[] = [];
  let grants = 0;
  const grant = (name: string) => {
    if (holders.has(name)) return;
    const q = queues.get(name) ?? [];
    const next = q.shift();
    if (!next) return;
    holders.set(name, true);
    grants += 1;
    void next.cb().finally(() => { holders.delete(name); next.done(); grant(name); });
  };
  const locks: CarrierLocks = {
    request(name, { signal }, cb) {
      requested.push(name);
      return new Promise<void>((resolve, reject) => {
        const entry = { cb, signal, done: (e?: unknown) => (e ? reject(e) : resolve()) };
        signal.addEventListener('abort', () => {
          const q = queues.get(name) ?? [];
          const i = q.indexOf(entry);
          if (i >= 0) { q.splice(i, 1); reject(new DOMException('aborted', 'AbortError')); }
        });
        queues.set(name, [...(queues.get(name) ?? []), entry]);
        grant(name);
      });
    },
  };
  return { locks, requested, held: (name: string) => holders.has(name), grants: () => grants };
}

/** One tab: a runtime over a fake carrier that records its ticks and repairs. */
function tab(lm: ReturnType<typeof lockManager>, c: ReturnType<typeof clock>, opts: { verified?: (o: string) => boolean; tick?: () => Promise<void>; repair?: () => Promise<'none'>; due?: (now: number) => Promise<void> } = {}) {
  const ticks: number[] = [];
  const repairs: string[][] = [];
  const built: string[] = [];
  const rt = createCarrierRuntime({
    verified: opts.verified ?? (() => true),
    build(owner) {
      built.push(owner);
      return {
        tick: opts.tick ?? (async (now: number) => { ticks.push(now); }),
        repair: opts.repair ?? (async (peers: string[]) => { repairs.push(peers); return 'none' as const; }),
        ...(opts.due ? { due: opts.due } : {}),
      };
    },
    knownPeers: async () => ['c3'.repeat(32), 'd4'.repeat(32)],
    locks: lm.locks,
    now: c.now,
    schedule: c.schedule,
  });
  return { rt, ticks, repairs, built };
}

test('R1 a WRONG passphrase (owner not verified) starts nothing: no lock asked for, no carrier built', async () => {
  const lm = lockManager(); const c = clock();
  const t = tab(lm, c, { verified: () => false });
  t.rt.onUnlock(A);
  await c.advance(3 * TICK_MS);
  assert.deepEqual([lm.requested, t.built, t.ticks.length, t.rt.running()], [[], [], 0, null]);
  t.rt.onUnlock(null);
  await c.advance(TICK_MS);
  assert.deepEqual(lm.requested, [], 'an unknown owner starts nothing either');
});

test('R2 a verified unlock asks for "svrnty-carrier:<owner>", repairs once over the known contacts, then looks every TICK_MS', async () => {
  const lm = lockManager(); const c = clock();
  const t = tab(lm, c);
  t.rt.onUnlock(A);
  await c.advance(0);
  assert.deepEqual(lm.requested, [carrierLockName(A)]);
  assert.equal(carrierLockName(A), `svrnty-carrier:${A}`);
  assert.deepEqual(t.repairs, [['c3'.repeat(32), 'd4'.repeat(32)]]);
  assert.equal(t.ticks.length, 1, 'the first look runs right after the repair');
  await c.advance(3 * TICK_MS);
  assert.equal(t.ticks.length, 4);
  assert.deepEqual(t.ticks.slice(1).map((x, i) => x - t.ticks[i]), [TICK_MS, TICK_MS, TICK_MS]);
  assert.equal(t.rt.running(), A);
  t.rt.onUnlock(A);
  await c.advance(0);
  assert.equal(lm.requested.length, 1, 'the same owner again changes nothing');
});

test('R3 LOCK stops it and RELEASES the lock: no look after, and the lock is free', async () => {
  const lm = lockManager(); const c = clock();
  const t = tab(lm, c);
  t.rt.onUnlock(A);
  await c.advance(TICK_MS);
  assert.ok(lm.held(carrierLockName(A)));
  const n = t.ticks.length;
  t.rt.onLock();
  await c.advance(5 * TICK_MS);
  assert.equal(t.ticks.length, n, 'no look after the lock');
  assert.equal(lm.held(carrierLockName(A)), false, 'released, not kept by an open tab');
  assert.equal(t.rt.running(), null);
});

test('R4 TWO TABS, one device: only the holder looks; when the holder locks, the waiting tab gets the lock and runs', async () => {
  const lm = lockManager(); const c = clock();
  const t1 = tab(lm, c); const t2 = tab(lm, c);
  t1.rt.onUnlock(A); t2.rt.onUnlock(A);
  await c.advance(3 * TICK_MS);
  assert.ok(t1.ticks.length >= 3);
  assert.deepEqual([t2.ticks.length, t2.built, t2.rt.running()], [0, [], null], 'the waiting tab sends nothing itself');
  t1.rt.onLock();
  await c.advance(2 * TICK_MS);
  assert.ok(t2.ticks.length >= 2, 'the waiting tab took over');
  assert.equal(t2.rt.running(), A);
});

test('R5 a lock request still WAITING is withdrawn by the lock: that tab never builds a carrier later', async () => {
  const lm = lockManager(); const c = clock();
  const t1 = tab(lm, c); const t2 = tab(lm, c);
  t1.rt.onUnlock(A); t2.rt.onUnlock(A);
  await c.advance(0);
  t2.rt.onLock();
  t1.rt.onLock();
  await c.advance(3 * TICK_MS);
  assert.deepEqual(t2.built, [], 'the withdrawn request never ran');
  assert.equal(lm.grants(), 1, 'and never held the lock, even for a moment (it would make the next tab wait)');
  assert.equal(lm.held(carrierLockName(A)), false);
});

test('R6 a SWITCH to another owner stops the first (its lock released) and asks for the second', async () => {
  const lm = lockManager(); const c = clock();
  const t = tab(lm, c);
  t.rt.onUnlock(A);
  await c.advance(TICK_MS);
  t.rt.onUnlock(B);
  await c.advance(TICK_MS);
  assert.equal(lm.held(carrierLockName(A)), false);
  assert.ok(lm.held(carrierLockName(B)));
  assert.deepEqual(t.built, [A, B]);
  assert.equal(t.rt.running(), B);
  t.rt.onUnlock(null);
  await c.advance(0);
  assert.equal(lm.held(carrierLockName(B)), false, 'a switch to an unknown owner stops it too');
});

test('R7 DOORBELL: a ring looks within DOORBELL_GAP_MS; 1,000 rings in a second give a handful of looks, never 1,000', async () => {
  const lm = lockManager(); const c = clock();
  const t = tab(lm, c);
  t.rt.onUnlock(A);
  await c.advance(TICK_MS + 1);
  const n = t.ticks.length;
  t.rt.ring();
  await c.advance(DOORBELL_GAP_MS);
  assert.equal(t.ticks.length, n + 1, 'looked at once, not at the next tick');
  const m = t.ticks.length;
  for (let i = 0; i < 1000; i++) { t.rt.ring(); await c.advance(1); }
  assert.ok(t.ticks.length - m <= Math.ceil(1000 / DOORBELL_GAP_MS) + 1, `looks ${t.ticks.length - m}`);
  assert.ok(t.ticks.length - m >= 2);
});

test('R8 a ring with no carrier running (locked, or waiting for the lock) does nothing', async () => {
  const lm = lockManager(); const c = clock();
  const t1 = tab(lm, c); const t2 = tab(lm, c);
  t2.rt.ring();
  t1.rt.onUnlock(A); t2.rt.onUnlock(A);
  await c.advance(0);
  for (let i = 0; i < 10; i++) t2.rt.ring();
  await c.advance(DOORBELL_GAP_MS * 4);
  assert.equal(t2.ticks.length, 0);
});

test('R9 a look that THROWS, and a repair that throws, never stop the next look', async () => {
  const lm = lockManager(); const c = clock();
  let n = 0;
  const t = tab(lm, c, { tick: async () => { n += 1; throw new Error('boom'); }, repair: async () => { throw new Error('repair boom'); } });
  t.rt.onUnlock(A);
  await c.advance(3 * TICK_MS);
  assert.equal(n, 4);
});

test('R10 a ring during a look gives ONE more look after it, DOORBELL_GAP_MS later (at most one in flight)', async () => {
  const lm = lockManager(); const c = clock();
  let release: (() => void) | null = null;
  let inFlight = 0; let maxInFlight = 0; let looks = 0;
  const t = tab(lm, c, { tick: async () => {
    looks += 1; inFlight += 1; maxInFlight = Math.max(maxInFlight, inFlight);
    if (looks === 2) await new Promise<void>((r) => { release = r; });
    inFlight -= 1;
  } });
  t.rt.onUnlock(A);
  await c.advance(TICK_MS);
  assert.equal(looks, 2, 'the second look is now held open');
  for (let i = 0; i < 5; i++) t.rt.ring();
  await c.advance(DOORBELL_GAP_MS * 4);
  assert.equal(looks, 2, 'no second look while one is in flight');
  release!();
  await c.advance(DOORBELL_GAP_MS);
  assert.equal(looks, 3, 'exactly one more after it');
  assert.equal(maxInFlight, 1);
});

test('R11 the doorbell listener never reads the message: any message, even one saying what to send, is only a ring', async () => {
  const rings: number[] = [];
  const close = listenCarrierDoorbell('svrnty-carrier-test', { ring: (...args: unknown[]) => { rings.push(args.length); } });
  const sender = new BroadcastChannel('svrnty-carrier-test');
  sender.postMessage({ send: 'X', to: 'everyone' });
  sender.postMessage('anything');
  for (let i = 0; i < 100 && rings.length < 2; i++) await new Promise((r) => setTimeout(r, 20)); // a busy machine delivers late
  await new Promise((r) => setTimeout(r, 50)); // and a third ring would still be seen
  sender.close(); close();
  assert.deepEqual(rings, [0, 0], 'rung twice, with nothing passed on');
});

test('R13 the doorbell listener reads NOTHING of the event: a message event whose every property read is counted is rung with zero reads', () => {
  const rings: number[] = [];
  let reads = 0;
  const saved = globalThis.BroadcastChannel;
  let handler: ((e: unknown) => void) | null = null;
  class FakeChannel {
    constructor(public name: string) {}
    set onmessage(fn: (e: unknown) => void) { handler = fn; }
    close() {}
  }
  (globalThis as { BroadcastChannel: unknown }).BroadcastChannel = FakeChannel;
  try {
    const close = listenCarrierDoorbell('svrnty-carrier-test', { ring: (...args: unknown[]) => { rings.push(args.length); } });
    const event = new Proxy({}, { get: () => { reads += 1; throw new Error('read'); }, has: () => { reads += 1; return false; } });
    handler!(event);
    handler!(event);
    close();
  } finally {
    (globalThis as { BroadcastChannel: unknown }).BroadcastChannel = saved;
  }
  assert.deepEqual([rings, reads], [[0, 0], 0], 'rung twice, nothing read from the event');
});

test('R12 LOCK during a pending look: running() is null at once, the lock is held until that look settles (never two carriers), then released, and no look follows', async () => {
  const lm = lockManager(); const c = clock();
  let release: (() => void) | null = null;
  let looks = 0;
  const t1 = tab(lm, c, { tick: async () => {
    looks += 1;
    if (looks === 2) await new Promise<void>((r) => { release = r; });
  } });
  const t2 = tab(lm, c);
  t1.rt.onUnlock(A); t2.rt.onUnlock(A);
  await c.advance(TICK_MS);
  assert.equal(looks, 2, 'the second look is held open');
  t1.rt.onLock();
  assert.equal(t1.rt.running(), null, 'not running from the moment of the lock');
  await c.advance(TICK_MS);
  assert.ok(lm.held(carrierLockName(A)), 'still held while the look is in flight');
  assert.deepEqual(t2.built, [], 'so the other tab has not started a second carrier');
  release!();
  await c.advance(3 * TICK_MS);
  assert.equal(looks, 2, 'no look after the lock, not even the one a ring or the timer would have run');
  assert.deepEqual(t2.built, [A], 'released once the look settled: the other tab took over');
});

test('R14 a lock granted LATE (after a lock, or after a switch away): the grant finds the run dead or the owner unverified, builds nothing, looks never', async () => {
  const c = clock();
  const pending: { name: string; cb: () => Promise<void>; signal: AbortSignal }[] = [];
  const locks: CarrierLocks = { request: (name, { signal }, cb) => { pending.push({ name, cb, signal }); return new Promise<void>(() => {}); } };
  let verified = true;
  const built: string[] = [];
  let looks = 0;
  const rt = createCarrierRuntime({
    verified: () => verified,
    build: (o) => { built.push(o); return { tick: async () => { looks += 1; }, repair: async () => 'none' as const }; },
    knownPeers: async () => [],
    locks,
    now: c.now,
    schedule: c.schedule,
  });
  rt.onUnlock(A);
  rt.onLock();
  await pending[0].cb(); // the grant lands after the stop (a manager that ignores the abort)
  rt.onUnlock(B);
  verified = false; // B's session lost its proof before B's grant
  await pending[1].cb();
  await c.advance(3 * TICK_MS);
  assert.deepEqual([pending.map((p) => p.name), built, looks, rt.running()], [[carrierLockName(A), carrierLockName(B)], [], 0, null]);
});

test('R15 a tick that throws SYNCHRONOUSLY (not a rejected promise) is dropped like any other: the next look still runs on time', async () => {
  const lm = lockManager(); const c = clock();
  let calls = 0;
  const syncThrowOnce = ((now: number) => { calls += 1; if (calls === 1) throw new Error('sync'); return Promise.resolve(void now); }) as unknown as () => Promise<void>;
  const t1 = tab(lm, c, { tick: syncThrowOnce });
  t1.rt.onUnlock(A);
  await c.advance(3 * TICK_MS);
  assert.ok(calls >= 3, `looks kept running after a synchronous throw (${calls})`);
  t1.rt.onLock();
});

test('R16 a ring DURING the start\'s repair looks nothing until the repair has ended; then exactly the start\'s one look, and rings work after it', async () => {
  const lm = lockManager(); const c = clock();
  let release: () => void = () => {};
  const repairDone = new Promise<void>((r) => { release = r; });
  let repairing = false;
  const looks: { at: number; repairing: boolean }[] = [];
  const t = tab(lm, c, {
    repair: async () => { repairing = true; await repairDone; repairing = false; return 'none'; },
    tick: async () => { looks.push({ at: c.now(), repairing }); },
  });
  t.rt.onUnlock(A);
  await c.advance(0);
  assert.equal(repairing, true, 'the start is in its repair');
  for (let i = 0; i < 5; i++) { t.rt.ring(); await c.advance(DOORBELL_GAP_MS); }
  assert.equal(looks.length, 0, 'no look runs while the start repairs, however often it rings');
  release();
  await c.advance(0);
  assert.equal(t.rt.running(), A);
  assert.deepEqual(looks.map((l) => l.repairing), [false], 'right after the repair: exactly the start\'s one look');
  await c.advance(DOORBELL_GAP_MS);
  const n = looks.length;
  t.rt.ring();
  await c.advance(DOORBELL_GAP_MS);
  assert.equal(looks.length, n + 1, 'a ring after the start looks at once');
  t.rt.onLock();
});

test('R16 DUE: asked at every look, after the tick, with the time; a tick that throws does not skip it', async () => {
  const lm = lockManager(); const c = clock();
  const order: string[] = [];
  const t = tab(lm, c, { tick: async () => { order.push('tick'); throw new Error('boom'); }, due: async (now) => { order.push(now === c.now() ? 'due' : 'wrong time'); } });
  t.rt.onUnlock(A);
  await c.advance(2 * TICK_MS);
  assert.deepEqual(order, ['tick', 'due', 'tick', 'due', 'tick', 'due']);
});

test('R17 a DUE that throws, at once or later, never stops the next look', async () => {
  for (const due of [async () => { throw new Error('late'); }, (() => { throw new Error('sync'); }) as unknown as () => Promise<void>]) {
    const lm = lockManager(); const c = clock();
    const t = tab(lm, c, { due });
    t.rt.onUnlock(A);
    await c.advance(3 * TICK_MS);
    assert.deepEqual([t.ticks.length, t.rt.dueDropped()], [4, 4], 'every look ran, and every failure is counted');
  }
});

test('R18 DUE in two tabs: only the lock holder asks; a lock during the tick means it is not asked any more', async () => {
  const lm = lockManager(); const c = clock();
  const asked = [0, 0];
  let release: (() => void) | null = null;
  let looks = 0;
  const t1 = tab(lm, c, { due: async () => { asked[0] += 1; }, tick: async () => { looks += 1; if (looks === 3) await new Promise<void>((r) => { release = r; }); } });
  const t2 = tab(lm, c, { due: async () => { asked[1] += 1; } });
  t1.rt.onUnlock(A); t2.rt.onUnlock(A);
  await c.advance(2 * TICK_MS);
  assert.deepEqual([looks, ...asked], [3, 2, 0], 'the third look is held open in its tick');
  t1.rt.onLock();
  release!();
  await c.advance(TICK_MS);
  assert.equal(asked[0], 2, 'locked: nothing more is asked');
  assert.ok(asked[1] >= 1, 'the other tab took over');
});
