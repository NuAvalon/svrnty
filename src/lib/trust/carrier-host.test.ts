// src/lib/trust/carrier-host.test.ts — the one place that builds the update carrier for the active owner and hands it to the Know fill:
// built only under a verified unlock and the owner's lock, current() only once the build finished, every lock and switch ends the run, and a
// carrier somebody kept after that throws and reaches nothing. The parts (carrier, Know fill) are stand-ins here; the lock manager and the clock
// are the runtime test's fakes.
// Run: npx tsx --test src/lib/trust/carrier-host.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { carrierLockName, type CarrierLocks } from '../carrier/carrier-runtime';
import { createCarrierHost, type CarrierHostDeps } from './carrier-host';
import { REPORT_RECHECK_MS, type RunReports } from './carrier-reports';
import type { CarrierTransport, UpdateCarrier } from '../carrier/update-carrier';

const A = 'a1'.repeat(32);
const B = 'b2'.repeat(32);
const PEERS = ['c3'.repeat(32), 'd4'.repeat(32)];
const flush = async () => { for (let i = 0; i < 30; i++) await Promise.resolve(); };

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

function lockManager() {
  const holders = new Map<string, true>();
  const queues = new Map<string, { cb: () => Promise<void>; signal: AbortSignal; done: (e?: unknown) => void }[]>();
  const grant = (name: string) => {
    if (holders.has(name)) return;
    const next = (queues.get(name) ?? []).shift();
    if (!next) return;
    holders.set(name, true);
    // like the browser: a callback that rejects rejects the request (the runtime catches it), it never escapes
    void next.cb().then(() => undefined, (e: unknown) => e ?? new Error('rejected')).then((e) => { holders.delete(name); next.done(e); grant(name); });
  };
  const locks: CarrierLocks = {
    request(name, { signal }, cb) {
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
  return { locks, held: (name: string) => holders.has(name) };
}

/** Session notices the test fires by hand, like the store's lock/unlock hooks. */
function sessions() {
  const unlock = new Set<(o: string | null) => void>();
  const lock = new Set<() => void>();
  return {
    deps: {
      onUnlock(tell: (o: string | null) => void) { unlock.add(tell); return () => { unlock.delete(tell); }; },
      onLock(tell: () => void) { lock.add(tell); return () => { lock.delete(tell); }; },
    },
    unlock: (o: string | null) => { for (const t of [...unlock]) t(o); },
    lock: () => { for (const t of [...lock]) t(); },
    count: () => unlock.size + lock.size,
  };
}

const TRANSPORT = {} as CarrierTransport;

/** One tab: a host over stand-in parts that record every call and every write, by owner. */
function tab(lm: ReturnType<typeof lockManager>, c: ReturnType<typeof clock>, s: ReturnType<typeof sessions>, o: {
  verified?: (owner: string) => boolean;
  transportFor?: (owner: string) => CarrierTransport | null;
  makeFails?: boolean;
  look?: () => Promise<void>;
  tick?: () => Promise<void>;
  relink?: (peer: string) => Promise<boolean>;
  pairs?: { read(): unknown; readingSince(): number | null; end(): void };
  onPairs?: (tell: () => void) => void;
} = {}) {
  const log: string[] = [];
  const writes: string[] = [];
  const built: string[] = [];
  const drops: string[] = [];
  let hold: Promise<void> | null = null;
  let bookFails = false;
  let waiting: string[] = [];
  let reports: RunReports | null = null;
  const deps: CarrierHostDeps = {
    transportFor: o.transportFor ?? (() => TRANSPORT),
    gOf: () => async () => 0,
    locks: lm.locks,
    now: c.now,
    schedule: c.schedule,
    verified: o.verified ?? (() => true),
    sessions: s.deps,
    make(owner, transport, guard, told, pairsChanged) {
      o.onPairs?.(pairsChanged);
      built.push(owner);
      reports = told;
      if (o.makeFails) throw new Error('build failed');
      assert.equal(transport, TRANSPORT);
      const raw = {
        tick: o.tick ?? (async () => { log.push(`tick:${owner}`); }),
        repair: async (peers: string[]) => { log.push(`repair:${owner}:${peers.length}`); return 'none' as const; },
        receive: async (peer: string) => { writes.push(`receive:${owner}:${peer}`); return 'applied'; },
        send: async () => { writes.push(`send:${owner}`); },
        relinkReading: o.relink ?? (async () => false),
        relayHealthNotice: async () => false,
      } as unknown as UpdateCarrier;
      const carrier = guard(raw);
      return {
        carrier,
        know: {
          filler: {
            look: o.look ?? (async () => { log.push(`look:${owner}`); }),
            repair: async () => { log.push(`kRepair:${owner}`); },
            marked: () => waiting,
          },
          drop: () => { drops.push(owner); },
          ...(o.pairs ? { pairs: o.pairs } : {}),
          book: async () => { if (hold) await hold; if (bookFails) throw new Error('a damaged list'); return PEERS.map((peer) => ({ peer })); },
        },
      } as never;
    },
  };
  const host = createCarrierHost(deps);
  return { host, log, writes, built, drops, holdBook(p: Promise<void>) { hold = p; }, breakBook(on: boolean) { bookFails = on; }, wait(who: string[]) { waiting = who; }, reports: () => reports! };
}

test('H1 no verified unlock: nothing is built and no lock is held', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s, { verified: () => false });
  s.unlock(A);
  await c.advance(30_000);
  assert.deepEqual(t.built, []);
  assert.equal(lm.held(carrierLockName(A)), false);
  assert.equal(t.host.current(), null);
});

test('H2 a verified unlock builds once, repairs once, then looks; the same owner again builds nothing new', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(1);
  s.unlock(A);
  await c.advance(12_000);
  assert.deepEqual(t.built, [A]);
  assert.equal(t.log.filter((l) => l.startsWith('repair:')).length, 1);
  assert.equal(t.log[0], `repair:${A}:2`);
  assert.equal(t.log[1], `kRepair:${A}`, 'the Know repair follows the carrier repair');
  assert.ok(t.log.includes(`tick:${A}`) && t.log.includes(`look:${A}`));
  assert.ok(t.log.indexOf(`look:${A}`) > t.log.indexOf(`tick:${A}`), 'the Know look follows the carrier tick');
  assert.equal(t.host.current()?.owner, A);
});

test('H3 a lock ends the run: current() is null, the Know fill is dropped, and the next unlock builds afresh', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(1);
  const first = t.host.current();
  assert.ok(first);
  s.lock();
  await c.advance(1);
  assert.equal(t.host.current(), null);
  assert.deepEqual(t.drops, [A]);
  assert.equal(lm.held(carrierLockName(A)), false);
  s.unlock(A);
  await c.advance(1);
  assert.deepEqual(t.built, [A, A]);
  assert.notEqual(t.host.current()?.carrier, first.carrier, 'nothing is kept across a lock');
});

test('H4 a switch from A to B ends A before B is built; B gets only its own parts', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(1);
  s.lock(); // the store fires the lock hooks on every identity switch
  s.unlock(B);
  await c.advance(12_000);
  assert.deepEqual(t.built, [A, B]);
  assert.deepEqual(t.drops, [A]);
  assert.equal(t.host.current()?.owner, B);
  const afterSwitch = t.log.slice(t.log.indexOf(`repair:${B}:2`));
  assert.ok(afterSwitch.length > 0 && afterSwitch.every((l) => l.endsWith(B) || l.includes(`:${B}:`)), 'after the switch only B is touched: ' + afterSwitch.join(','));
});

test('H4b an unlock notice for another owner, without a lock notice in between, ends A at once, even while B waits for its lock', async () => {
  const lm = lockManager(), c = clock(), s = sessions(), other = sessions();
  const busy = tab(lm, c, other);
  other.unlock(B); // another tab on this device holds B's lock, so B can't be built here yet
  await c.advance(1);
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(1);
  const a = t.host.current()!;
  s.unlock(B);
  await c.advance(1);
  assert.deepEqual(t.built, [A], 'B waits for its lock');
  assert.deepEqual(t.drops, [A], 'A ended at the notice, not at B\'s build');
  assert.equal(t.host.current(), null);
  await assert.rejects(Promise.resolve().then(() => a.carrier.receive(PEERS[0] as never, new Uint8Array(1) as never, 0 as never)), /stopped/);
  other.lock();
  await c.advance(1);
  assert.equal(t.host.current()?.owner, B, 'B starts once its lock is free');
  assert.ok(busy.built.includes(B));
});

test('H5 no transport bound: nothing starts; a transport bound later starts at the next unlock', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  let bound = false;
  const t = tab(lm, c, s, { transportFor: () => (bound ? TRANSPORT : null) });
  s.unlock(A);
  await c.advance(12_000);
  assert.deepEqual(t.built, []);
  assert.equal(lm.held(carrierLockName(A)), false);
  bound = true;
  s.lock();
  s.unlock(A);
  await c.advance(1);
  assert.deepEqual(t.built, [A]);
});

test('H6 a Know look that throws does not stop the next carrier tick, and a carrier tick that throws does not stop the Know look', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s, { look: async () => { throw new Error('look failed'); } });
  s.unlock(A);
  await c.advance(16_000);
  assert.ok(t.log.filter((l) => l === `tick:${A}`).length >= 3, 'ticks go on: ' + t.log.join(','));
  const lm2 = lockManager(), c2 = clock(), s2 = sessions();
  let looks = 0;
  const t2 = tab(lm2, c2, s2, { tick: async () => { throw new Error('tick failed'); }, look: async () => { looks += 1; } });
  s2.unlock(A);
  await c2.advance(16_000);
  assert.ok(looks >= 3, 'looks go on after a failed tick: ' + looks);
  assert.equal(t2.host.current()?.owner, A);
});

test('H7 two tabs on one device run exactly one carrier', async () => {
  const lm = lockManager(), c = clock(), s1 = sessions(), s2 = sessions();
  const t1 = tab(lm, c, s1), t2 = tab(lm, c, s2);
  s1.unlock(A);
  s2.unlock(A);
  await c.advance(12_000);
  assert.deepEqual([t1.built.length, t2.built.length].sort(), [0, 1]);
  assert.equal([t1.host.current(), t2.host.current()].filter(Boolean).length, 1);
  (t1.host.current() ? s1 : s2).lock();
  await c.advance(1);
  assert.equal([t1.host.current(), t2.host.current()].filter(Boolean).length, 1, 'the other tab takes over');
});

test('H9 current() is null while waiting for the lock, while the build is not finished, and after a build that threw', async () => {
  const lm = lockManager(), c = clock(), s1 = sessions(), s2 = sessions();
  const t1 = tab(lm, c, s1);
  s1.unlock(A);
  await c.advance(1);
  const t2 = tab(lm, c, s2);
  s2.unlock(A);
  await c.advance(1);
  assert.equal(t2.host.current(), null, 'waiting for the lock');
  const lm3 = lockManager(), c3 = clock(), s3 = sessions();
  const t3 = tab(lm3, c3, s3, { makeFails: true });
  s3.unlock(A);
  await c3.advance(12_000);
  assert.deepEqual(t3.built, [A]);
  assert.equal(t3.host.current(), null, 'a build that threw');
  const lm4 = lockManager(), c4 = clock(), s4 = sessions();
  const t4 = tab(lm4, c4, s4);
  let open!: () => void;
  t4.holdBook(new Promise<void>((r) => { open = r; }));
  s4.unlock(A);
  await c4.advance(1);
  assert.equal(t4.host.current(), null, 'the start (repair over the book) has not finished');
  open();
  await c4.advance(1);
  assert.equal(t4.host.current()?.owner, A);
  assert.ok(t1.host.current());
});

test('H10 a carrier kept after a lock, or after a switch, throws on every call and writes nothing', async () => {
  for (const end of ['lock', 'switch'] as const) {
    const lm = lockManager(), c = clock(), s = sessions();
    const t = tab(lm, c, s);
    s.unlock(A);
    await c.advance(1);
    const kept = t.host.current()!.carrier;
    await kept.receive(PEERS[0] as never, new Uint8Array(1) as never, 0 as never);
    const before = [...t.writes];
    if (end === 'lock') s.lock(); else { s.lock(); s.unlock(B); }
    await c.advance(1);
    await assert.rejects(Promise.resolve().then(() => kept.receive(PEERS[0] as never, new Uint8Array(1) as never, 0 as never)), /stopped/, end);
    await assert.rejects(Promise.resolve().then(() => kept.send({} as never)), /stopped/, end);
    assert.deepEqual(t.writes, before, `no write after the ${end}`);
  }
});

test('H11 dispose stops the run and leaves no session listener behind', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(1);
  assert.equal(s.count(), 2);
  t.host.dispose();
  await c.advance(1);
  assert.equal(s.count(), 0);
  assert.equal(t.host.current(), null);
  assert.equal(lm.held(carrierLockName(A)), false);
});

test('H14 a contact list that can\'t be read is told, ends when it reads again, and the end of the run is told too', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  const heard: (boolean | null)[] = [];
  const stop = t.host.onReport(() => { heard.push(t.host.report()?.bookUnreadable ?? null); });
  t.host.onReport(() => { throw new Error('a screen that fails'); });
  assert.equal(t.host.report(), null, 'no run yet');
  t.breakBook(true);
  s.unlock(A);
  await c.advance(1);
  assert.deepEqual(heard, [true], 'told at the start, from the read the start makes anyway');
  await c.advance(REPORT_RECHECK_MS / 2);
  assert.deepEqual(heard, [true]);
  t.breakBook(false);
  await c.advance(REPORT_RECHECK_MS + 10_000);
  assert.deepEqual(heard, [true, false]);
  t.breakBook(true);
  t.host.doubtBook();
  await c.advance(6_000);
  assert.deepEqual(heard, [true, false, true], 'a doubt is looked at after the next look');
  s.lock();
  assert.deepEqual([heard, t.host.report()], [[true, false, true, null], null]);
  const old = t.reports();
  old.onStuck('many');
  assert.equal(heard.length, 4, 'a run that ended tells nothing');
  stop();
  s.unlock(A);
  await c.advance(1);
  assert.equal(heard.length, 4, 'stopped');
});

test('H14b a table that waits to be sent: a contact list that can\'t be read is told within a minute, though nothing the owner did failed', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s);
  s.unlock(A);
  await c.advance(REPORT_RECHECK_MS);
  t.breakBook(true);
  await c.advance(2 * REPORT_RECHECK_MS);
  assert.equal(t.host.report()?.bookUnreadable, false, 'control: nobody waits, so nobody asked');
  t.wait(['b']);
  await c.advance(REPORT_RECHECK_MS + 6_000);
  assert.equal(t.host.report()?.bookUnreadable, true);
});

test('H15 link again: asked of the carrier for one person, so a new run knows it too; null without a run', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  const t = tab(lm, c, s, { relink: async (peer) => peer === PEERS[0] });
  let told = 0;
  t.host.onReport(() => { told++; });
  assert.equal(await t.host.linkAgain(PEERS[0]), null);
  for (let run = 0; run < 2; run++) {
    s.unlock(A);
    await c.advance(1);
    assert.deepEqual([await t.host.linkAgain(PEERS[0]), await t.host.linkAgain(PEERS[1])], [true, false], `run ${run}`);
    const before = told;
    t.reports().onLinkAgain();
    assert.equal(told, before + 1);
    s.lock();
    assert.equal(await t.host.linkAgain(PEERS[0]), null);
    await c.advance(1);
  }
});

test('H16 link again needs a real yes: a flag that can\'t be read, or a lock while the question is open, is no answer', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  let answer: () => Promise<boolean> = async () => true;
  const t = tab(lm, c, s, { relink: () => answer() });
  s.unlock(A);
  await c.advance(1);
  assert.equal(await t.host.linkAgain(PEERS[0]), true, 'control: a real flag');
  answer = async () => { throw new Error('a damaged row'); };
  assert.equal(await t.host.linkAgain(PEERS[0]), null);
  let say: (yes: boolean) => void = () => {};
  answer = () => new Promise<boolean>((resolve) => { say = resolve; });
  const open = t.host.linkAgain(PEERS[0]);
  s.lock();
  say(true);
  assert.equal(await open, null);
});

test('H17 the end of "link again" is told within about a minute, though the carrier says nothing; afterwards nobody is asked', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  let flag = true;
  let asked = 0;
  const t = tab(lm, c, s, { relink: async () => { asked++; return flag; } });
  s.unlock(A);
  await c.advance(1);
  const card: (boolean | null)[] = [];
  const ask = async () => { card.push(await t.host.linkAgain(PEERS[0])); };
  t.host.onReport(() => { void ask(); }); // as the card does
  await ask();
  await c.advance(2 * REPORT_RECHECK_MS);
  assert.deepEqual(card, [true], 'control: while it stands nothing is told');
  flag = false;
  await c.advance(REPORT_RECHECK_MS + 6_000);
  assert.deepEqual(card, [true, false]);
  asked = 0;
  await c.advance(5 * REPORT_RECHECK_MS);
  assert.equal(asked, 0);
});

test('H18 the lines: "unreadable" without a run; a lock and a switch end them and tell it in the same step; an old run is no longer heard', async () => {
  const lm = lockManager(), c = clock(), s = sessions();
  let tell: () => void = () => {};
  let ends = 0;
  const t = tab(lm, c, s, { pairs: { read: () => ({ state: 'ok', value: [] }), readingSince: () => 7, end: () => { ends += 1; } }, onPairs: (f) => { tell = f; } });
  const seen: string[] = [];
  t.host.onPairs(() => { seen.push(t.host.pairs().state); });
  assert.deepEqual([t.host.pairs().state, t.host.readingSince()], ['unreadable', null]);
  s.unlock(A);
  await c.advance(1);
  assert.deepEqual([t.host.pairs().state, t.host.readingSince()], ['ok', 7]);
  seen.length = 0;
  tell();
  assert.deepEqual(seen, ['ok']);
  const old = tell;
  s.lock();
  assert.deepEqual(seen, ['ok', 'unreadable'], 'nothing awaited: the lock itself told it');
  assert.equal(ends, 1);
  assert.equal(t.host.readingSince(), null);
  old();
  assert.equal(seen.length, 2);
});

test('H8 static: only the app\'s own start imports carrier-host (off until Know\'s switch)', () => {
  const walk = (dir: string): string[] => readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? (n === 'node_modules' ? [] : walk(p)) : /\.(ts|tsx)$/.test(n) ? [p] : [];
  });
  const importers = [...walk('src'), ...walk('app')]
    .filter((f) => !/\.test\.(ts|tsx)$/.test(f) && !f.endsWith('carrier-host.ts'))
    .filter((f) => /carrier-host['"]/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(importers, ['src/lib/trust/carrier-app.ts']);
});

test('H12 static: the Know fill hands its filler the periodic check\'s stored time, from this owner\'s clock row', () => {
  const fill = readFileSync('src/lib/trust/know-fill.ts', 'utf8');
  const filler = fill.slice(fill.indexOf('const filler = createKnowFiller({'));
  assert.match(filler.slice(0, filler.indexOf('\n  });') + 1), /\n    digest: \{ clock: createKnowClockPorts\(owner\), now, session: \(\) => lockEpoch \},\n/);
});

test('H13 static: the carrier\'s store ports go through the run\'s guard, and the guard reaches the methods of an object a port holds (the due index)', () => {
  const src = readFileSync('src/lib/trust/carrier-host.ts', 'utf8');
  const parts = src.slice(src.indexOf('function makeParts('), src.indexOf('const carrier = guard(createUpdateCarrier({'));
  assert.match(parts, /store: guard\(raw\.store\), device: guard\(raw\.device\), repairs: guard\(raw\.repairs\)/);
  const g = src.slice(src.indexOf('function guarded<'), src.indexOf('\n}\n', src.indexOf('function guarded<')));
  assert.match(g, /typeof value === 'object'[^\n]*return guarded\(value, run\)/);
});
