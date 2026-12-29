import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';
import { createCarrierTransport, type CarrierTransportDeps, type PreparedLetter } from './carrier-transport';

const box = (peer: string) => 'mbx2_' + peer.padStart(64, '0');
const cell = (peer: string, size = 1) => ({ peer, sealed: new Uint8Array(size) });
const batch = (n: number) => Array.from({ length: n }, (_, i) => cell((i + 1).toString(16)));
const envelope = '{"v":1,"ct":"opaque+/="}';
const bytes = (s: string) => new TextEncoder().encode(s);
const base = '/api/relay';

function rig(over: Partial<CarrierTransportDeps> = {}) {
  const clock = { now: 100 };
  const counters: string[] = [];
  const posts: { url: string; options: RequestInit; id: string; blob: string }[] = [];
  let seals = 0;
  const deps: CarrierTransportDeps = {
    maxPerWindow: 8, maxBytesPerWindow: 10 * 1024 * 1024, windowMs: 60_000, postTimeoutMs: 1000, callBudgetMs: 3000,
    restMs: 15 * 60_000, holdMs: RELAY_ENVELOPE_HOLD_MS,
    relayBase: base,
    now: () => clock.now,
    count: reason => counters.push(reason),
    routeFor: peer => ({ route: 'v2', mailboxId: box(peer) }),
    isLatched: async () => false,
    sealForBox: () => bytes(envelope),
    storedSize: (n) => n,
    smallSealedMax: 1180, smallBodyMaxBytes: 200, smallReserveCells: 1,
    ...over,
    async fetch(url, options) {
      const { mailbox_id, blob } = JSON.parse(String(options.body));
      posts.push({ url, options, id: mailbox_id, blob });
      return over.fetch ? over.fetch(url, options) : { status: 200 };
    },
  };
  const seal = deps.sealForBox;
  deps.sealForBox = (...args) => { seals++; return seal(...args); };
  return { ...createCarrierTransport(deps), posts, counters, clock, deps, seals: () => seals };
}

test('only the v2 validator and carrier types are imported', () => {
  const source = readFileSync(join(__dirname, 'carrier-transport.ts'), 'utf8');
  const imports = [...source.matchAll(/\b(?:from\s*|import\s*\(?\s*|require\s*\(\s*)['"]([^'"]+)/g)];
  assert.deepEqual(imports.map(m => m[1]).sort(), ['../relay/mailbox-auth-v2', './update-carrier']);
  assert.doesNotMatch(source, /\bderiveMailboxId\b/);
});

for (const route of ['v1', 'hold', 'blocked'] as const) {
  test(`the ${route} route never deposits even with a usable address`, async () => {
    const t = rig({ routeFor: peer => ({ route, mailboxId: box(peer) }) });
    const [r] = await t.depositBatch(batch(1));
    assert.equal(r.mailboxAck, false);
    assert.equal(t.posts.length, 0);
    assert.deepEqual(t.counters, [route]);
  });
}

test('missing, legacy and malformed v2 addresses never reach the relay', async () => {
  for (const mailboxId of [undefined, 'mbx_' + 'a'.repeat(64), box('a').slice(1), box('a').slice(0, -1), box('a') + 'a', box('G'), box('A'), box('/')]) {
    const t = rig({ routeFor: () => ({ route: 'v2', mailboxId }) });
    await t.depositBatch(batch(1));
    assert.equal(t.posts.length, 0);
    assert.deepEqual(t.counters, ['invalid-id']);
  }
});

test('a block during sealing stops just that recipient', async () => {
  let blocked = false;
  const t = rig({
    isLatched: async peer => peer === '1' && blocked,
    sealForBox: () => { blocked = true; return bytes(envelope); },
  });
  await t.depositBatch(batch(2));
  assert.deepEqual(t.posts.map(p => p.id), [box('2')]);
});

test('a block after a network error prevents the repeat', async () => {
  let blocked = false;
  const t = rig({
    isLatched: async () => blocked,
    fetch: async () => { blocked = true; throw new Error(); },
  });
  await t.depositBatch(batch(1));
  assert.equal(t.posts.length, 1);
  assert.ok(t.counters.includes('latched'));
});

test('a failed latch read stops the request and is counted', async () => {
  const t = rig({ isLatched: async () => { throw new Error(); } });
  await t.depositBatch(batch(1));
  assert.equal(t.posts.length, 0);
  assert.deepEqual(t.counters, ['latch-error']);
});

test('eight out of twenty leave and twelve wait for the window boundary', async () => {
  const t = rig();
  const replies = await t.depositBatch(batch(20));
  assert.equal(t.posts.length, 8);
  assert.equal(replies.length, 20);
  assert.equal(replies.filter(r => r.mailboxAck).length, 8);
  for (const r of replies.slice(8)) assert.deepEqual(r, { peer: r.peer, mailboxAck: false, deferred: true, holdUntil: 60100 });
});

test('a spent window returns immediately without waiting or planning', async () => {
  const t = rig();
  await t.depositBatch(batch(8));
  let planned = false;
  t.deps.routeFor = () => { planned = true; return { route: 'hold' }; };
  const result = await Promise.race([t.depositBatch(batch(1)), new Promise<null>(resolve => setTimeout(resolve, 50, null))]);
  assert.equal(result?.[0].deferred, true);
  assert.equal(planned, false);
});

test('concurrent batches share eight requests', async () => {
  const t = rig();
  const results = await Promise.all([t.depositBatch(batch(8)), t.depositBatch(batch(8))]);
  assert.equal(t.posts.length, 8);
  assert.equal(results.flat().filter(r => r.deferred).length, 8);
});

test('the next window admits requests again', async () => {
  const t = rig();
  await t.depositBatch(batch(8));
  t.clock.now += t.deps.windowMs;
  assert.ok((await t.depositBatch(batch(1)))[0].mailboxAck);
  assert.equal(t.posts.length, 9);
});

test('smallest available cell goes first with address ties and mailbox order preserved', async () => {
  const t = rig({ sealForBox: c => bytes(String(c.sealed.length)) });
  await t.depositBatch([cell('c', 9), cell('b', 4), cell('a', 4), cell('c', 1), cell('d', 2)]);
  assert.deepEqual(t.posts.map(p => [p.id, p.blob]), [
    [box('d'), '2'], [box('a'), '4'], [box('b'), '4'], [box('c'), '9'], [box('c'), '1'],
  ]);
});

test('replies match input positions even when posts change order', async () => {
  const t = rig({ fetch: async (_, o) => ({ status: String(o.body).includes(box('a')) ? 400 : 200 }) });
  const replies = await t.depositBatch([cell('b'), cell('a'), cell('b')]);
  assert.deepEqual(replies.map(r => [r.peer, r.mailboxAck]), [['b', true], ['a', false], ['b', true]]);
});

test('one rate refusal leaves the other four mailboxes moving', async () => {
  let n = 0;
  const t = rig({ fetch: async () => ({ status: ++n === 2 ? 429 : 200 }) });
  const replies = await t.depositBatch(batch(5));
  assert.equal(t.posts.length, 5);
  assert.deepEqual(replies.map(r => r.mailboxAck), [true, false, true, true, true]);
});

test('two consecutive rate refusals on distinct boxes stop the window', async () => {
  const t = rig({ fetch: async () => ({ status: 429 }) });
  const replies = await t.depositBatch(batch(5));
  assert.equal(t.posts.length, 2);
  assert.ok(replies.every(r => r.deferred && r.holdUntil === 60100));
  assert.deepEqual(t.counters, ['busy', 'busy', 'deferred', 'deferred', 'deferred']);
});

test('a refused box rests exactly until its deadline', async () => {
  const t = rig({ fetch: async () => ({ status: 500 }) });
  await t.depositBatch(batch(1));
  t.clock.now += t.deps.restMs - 1;
  assert.equal((await t.depositBatch(batch(1)))[0].deferred, true);
  assert.equal(t.posts.length, 1);
  t.clock.now++;
  await t.depositBatch(batch(1));
  assert.equal(t.posts.length, 2);
});

test('a busy box is asked again after one window, then after twice as long, up to the longest rest', async () => {
  let status = 429;
  const t = rig({ fetch: async () => ({ status }) });
  for (const minutes of [1, 2, 4, 8, 15, 15]) {
    const [r] = await t.depositBatch(batch(1));
    assert.equal(r.deferred, true);
    assert.equal(r.holdUntil, t.clock.now + minutes * 60_000);
    t.clock.now = r.holdUntil! - 1;
    const sent = t.posts.length;
    await t.depositBatch(batch(1));
    assert.equal(t.posts.length, sent);
    t.clock.now++;
  }
  status = 200;
  assert.equal((await t.depositBatch(batch(1)))[0].mailboxAck, true);
  status = 429;
  assert.equal((await t.depositBatch(batch(1)))[0].holdUntil, t.clock.now + 60_000);
});

test('busy boxes go last, so two full mailboxes do not keep everybody else waiting', async () => {
  const t = rig({ fetch: async (_, o) => ({ status: [box('1'), box('2')].includes(JSON.parse(String(o.body)).mailbox_id) ? 429 : 200 }) });
  assert.deepEqual((await t.depositBatch(batch(5))).map(r => r.mailboxAck), [false, false, false, false, false]);
  t.clock.now += 60_000;
  assert.deepEqual((await t.depositBatch(batch(5))).map(r => r.mailboxAck), [false, false, true, true, true]);
  assert.deepEqual(t.posts.slice(2).map(p => p.id), ['3', '4', '5', '1', '2'].map(box));
});

test('a clock set back a day does not hold a spent window for that day', async () => {
  const t = rig();
  t.clock.now += 86_400_000;
  await t.depositBatch(batch(8));
  assert.equal((await t.depositBatch(batch(1)))[0].deferred, true);
  t.clock.now -= 86_400_000;
  assert.equal((await t.depositBatch(batch(1)))[0].mailboxAck, true);
  assert.equal(t.posts.length, 9);
});

test('a clock set back a day does not keep a refused box resting for that day', async () => {
  let status = 500;
  const t = rig({ fetch: async () => ({ status }) });
  t.clock.now += 86_400_000;
  await t.depositBatch(batch(1));
  status = 200;
  assert.equal((await t.depositBatch(batch(1)))[0].deferred, true);
  t.clock.now -= 86_400_000;
  assert.equal((await t.depositBatch(batch(1)))[0].mailboxAck, true);
  assert.equal(t.posts.length, 2);
});

test('failure of a mailbox head holds both followers for this call', async () => {
  const t = rig({ restMs: 0, fetch: async () => ({ status: 500 }) });
  const replies = await t.depositBatch([cell('a'), cell('a'), cell('a')]);
  assert.equal(t.posts.length, 1);
  assert.deepEqual(replies.map(r => !!r.deferred), [false, true, true]);
});

test('a network repeat reuses one seal and consumes a second place', async () => {
  let first = true;
  const t = rig({ maxPerWindow: 2, fetch: async () => {
    if (first) { first = false; throw new Error(); }
    return { status: 200 };
  } });
  const replies = await t.depositBatch(batch(2));
  assert.equal(t.seals(), 1);
  assert.equal(t.posts.length, 2);
  assert.equal(t.posts[0].options.body, t.posts[1].options.body);
  assert.ok(replies[0].mailboxAck && replies[1].deferred);
});

test('only status 200 accepts and no response body is consulted', async () => {
  for (const status of [200, 201, 400, 413, 429, 500, null]) {
    let reads = 0;
    const t = rig({ fetch: async () => {
      if (status === null) throw new Error();
      return new Proxy({ status }, { get(target, key) {
        if (key !== 'status' && key !== 'then') reads++;
        return Reflect.get(target, key);
      } });
    } });
    const [r] = await t.depositBatch(batch(1));
    assert.equal(r.mailboxAck, status === 200);
    assert.equal(t.posts.length, status === null ? 2 : 1);
    assert.equal(reads, 0);
  }
});

test('the hold starts at answer time and uses the supplied duration', async () => {
  const t = rig({ holdMs: 72, fetch: async () => { t.clock.now += 15; return { status: 200 }; } });
  assert.equal((await t.depositBatch(batch(1)))[0].holdUntil, 187);
});

test('a silent relay is aborted at both the request and the call limit', async () => {
  for (const [postTimeoutMs, callBudgetMs] of [[20, 2000], [2000, 40]]) {
    const t = rig({ postTimeoutMs, callBudgetMs, fetch: () => new Promise(() => {}) });
    const result = await Promise.race([t.depositBatch(batch(1)), new Promise<null>(resolve => setTimeout(resolve, 500, null))]);
    assert.equal(result?.[0].mailboxAck, false);
    assert.equal(t.posts[0].options.signal?.aborted, true);
  }
});

test('the request matches the note URL, options, header and envelope exactly', async () => {
  const t = rig();
  await t.depositBatch(batch(1));
  const { url, options } = t.posts[0];
  assert.equal(url, '/api/relay/envelope');
  assert.ok(options.signal instanceof AbortSignal);
  assert.deepEqual(options, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mailbox_id: box('1'), blob: envelope }), signal: options.signal,
  });
});

test('each throwing dependency still leaves a reply for every input', async () => {
  for (const name of ['routeFor', 'isLatched', 'sealForBox', 'fetch', 'now', 'count'] as const) {
    const fail = () => { throw new Error('private'); };
    const t = rig({ fetch: async () => ({ status: 400 }), [name]: fail });
    const replies = await t.depositBatch(batch(2));
    assert.deepEqual(replies.map(r => r.peer), ['1', '2']);
    assert.ok(replies.every(r => !r.mailboxAck));
  }
});

test('deferred cells never count as refusals and refused cells are never deferred', async () => {
  // Two places (the reserve of one needs a request limit above it): both are spent on refusals, the third cell waits.
  const t = rig({ maxPerWindow: 2, fetch: async () => ({ status: 413 }) });
  const [first, second, third] = await t.depositBatch(batch(3));
  assert.equal('deferred' in first, false);
  assert.equal('deferred' in second, false);
  assert.equal(third.deferred, true);
  assert.deepEqual(t.counters, ['refused', 'refused', 'deferred']);
});

test('counts and failure details reveal no input or adapter text', async () => {
  const peer = 'abcdef'.repeat(10) + 'abcd';
  const t = rig({ fetch: async () => { throw new Error(peer + box(peer) + envelope); } });
  const [r] = await t.depositBatch([cell(peer)]);
  const { peer: recipient, ...details } = r;
  assert.equal(recipient, peer);
  assert.deepEqual(details, { mailboxAck: false });
  assert.deepEqual(t.counters, ['network', 'network']);
});

test('a spent last place prevents retry without relabelling the attempted cell', async () => {
  // Two places: the first is spent on an answered request, so the failing one has the last place and is not tried again.
  let calls = 0;
  const t = rig({ maxPerWindow: 2, fetch: async () => { if (calls++ === 0) return { status: 200 }; throw new Error(); } });
  assert.equal((await t.depositBatch(batch(1)))[0].mailboxAck, true);
  const [r] = await t.depositBatch([cell('2')]);
  assert.equal(t.posts.length, 2);
  assert.deepEqual(r, { peer: '2', mailboxAck: false });
});

test('a stalled route cannot outlive the call budget or start a late request', async () => {
  const t = rig({ callBudgetMs: 25, routeFor: () => new Promise(() => {}) });
  const [r] = await t.depositBatch(batch(1));
  assert.ok(r.deferred && Number.isFinite(r.holdUntil));
  assert.equal(t.posts.length, 0);
});

test('a successful answer breaks a sequence of rate refusals', async () => {
  const statuses = [429, 200, 429, 200];
  const t = rig({ fetch: async () => ({ status: statuses.shift()! }) });
  await t.depositBatch(batch(4));
  assert.equal(t.posts.length, 4);
});

// The second door: the last letter to somebody who was removed.
const letter = (peer: string, over: Partial<PreparedLetter> = {}): PreparedLetter => ({ mailboxId: box(peer), wrap: async () => envelope, isWaiting: async () => true, ...over });
/** Wraps as the real one does: a new text every time. */
const fresh = () => { let n = 0; return { wrap: async () => `${envelope}#${++n}`, wraps: () => n }; };

test('a prepared letter makes the same request as a cell, and nothing is sealed, routed or looked up for it', async () => {
  const a = rig();
  await a.depositBatch(batch(1));
  const never = () => { throw new Error('not for a prepared letter'); };
  const b = rig({ routeFor: never, isLatched: never, sealForBox: never });
  const [r] = await b.depositPrepared([letter('1')]);
  assert.deepEqual(r, { mailboxAck: true, holdUntil: 100 + RELAY_ENVELOPE_HOLD_MS });
  const shape = (p: typeof a.posts[number]) => ({ url: p.url, ...p.options, signal: p.options.signal instanceof AbortSignal });
  assert.deepEqual(b.posts.map(shape), a.posts.map(shape));
  assert.equal(b.seals(), 0);
});

test('prepared letters and cells share one window, in both directions', async () => {
  const t = rig();
  await t.depositBatch(batch(6));
  const r = await t.depositPrepared(['a', 'b', 'c'].map(p => letter(p)));
  assert.equal(t.posts.length, 8);
  assert.deepEqual(r.map(x => [x.mailboxAck, x.deferred]), [[true, undefined], [true, undefined], [false, true]]);
  assert.equal(r[2].holdUntil, 60_100);
  const u = rig();
  await u.depositPrepared(Array.from({ length: 8 }, (_, i) => letter((i + 1).toString(16))));
  const [c] = await u.depositBatch([cell('a')]);
  assert.equal(u.posts.length, 8);
  assert.equal(c.deferred, true);
});

test('a prepared letter leaves only while it is still stored', async () => {
  for (const isWaiting of [async () => false, async () => undefined as unknown as boolean, async () => { throw new Error('unreadable'); }]) {
    const t = rig();
    const [r] = await t.depositPrepared([letter('1', { isWaiting })]);
    assert.equal(t.posts.length, 0);
    assert.deepEqual(r, { mailboxAck: false });
    assert.deepEqual(t.counters, ['withdrawn']);
  }
});

test('a block after a network error stops the repeat of a prepared letter', async () => {
  let stored = true;
  const t = rig({ fetch: async () => { stored = false; throw new Error('offline'); } });
  await t.depositPrepared([letter('1', { isWaiting: async () => stored })]);
  assert.equal(t.posts.length, 1);
  assert.deepEqual(t.counters, ['network', 'withdrawn']);
});

test('a prepared letter goes only to a full v2 address', async () => {
  for (const mailboxId of ['mbx_' + 'a'.repeat(64), box('G'), '', undefined as unknown as string]) {
    const t = rig();
    await t.depositPrepared([letter('1', { mailboxId })]);
    assert.equal(t.posts.length, 0);
    assert.deepEqual(t.counters, ['invalid-id']);
  }
});

test('a prepared letter waits after "busy" and rests after a refusal, as a cell does, and goes out in a new wrap each time', async () => {
  for (const [status, wait, deferred] of [[429, 60_000, true], [500, 15 * 60_000, undefined]] as const) {
    let answer: number = status;
    const w = fresh();
    const last = () => letter('1', { wrap: w.wrap });
    const t = rig({ fetch: async () => ({ status: answer }) });
    const [r] = await t.depositPrepared([last()]);
    assert.deepEqual([r.mailboxAck, r.deferred, r.holdUntil], [false, deferred, 100 + wait]);
    t.clock.now = 100 + wait - 1;
    const [held] = await t.depositPrepared([last()]);
    assert.equal(held.deferred, true);
    assert.equal(t.posts.length, 1);
    answer = 200;
    t.clock.now = 100 + wait;
    assert.equal((await t.depositPrepared([last()]))[0].mailboxAck, true);
    assert.deepEqual(t.posts.map(p => p.blob), [`${envelope}#1`, `${envelope}#2`], 'the relay never sees the same text in two calls');
    assert.equal(w.wraps(), 2, 'nothing is wrapped while the mailbox rests');
  }
});

test('within one call a prepared letter is wrapped once, and the repeat after a network error is the same request, as for a cell', async () => {
  const offlineOnce = () => { let n = 0; return async () => { if (n++ === 0) throw new Error('offline'); return { status: 200 }; }; };
  const c = rig({ fetch: offlineOnce() });
  await c.depositBatch(batch(1));
  const w = fresh();
  const t = rig({ fetch: offlineOnce() });
  assert.equal((await t.depositPrepared([letter('1', { wrap: w.wrap })]))[0].mailboxAck, true);
  assert.equal(w.wraps(), 1);
  for (const x of [c, t]) {
    assert.equal(x.posts.length, 2);
    assert.equal(x.posts[1].options.body, x.posts[0].options.body);
  }
});

test('a prepared letter that is withdrawn is not wrapped, and one withdrawn during its wrap is not sent', async () => {
  const w = fresh();
  const t = rig();
  await t.depositPrepared([letter('1', { wrap: w.wrap, isWaiting: async () => false })]);
  assert.equal(w.wraps(), 0);
  let stored = true;
  await t.depositPrepared([letter('2', { wrap: async () => { stored = false; return envelope; }, isWaiting: async () => stored })]);
  assert.equal(t.posts.length, 0);
  assert.deepEqual(t.counters, ['withdrawn', 'withdrawn']);
});

test('a prepared letter that cannot be wrapped sends nothing and leaves the others alone', async () => {
  for (const wrap of [async () => { throw new Error('unreadable'); }, async () => undefined as unknown as string, async () => '']) {
    const t = rig();
    const r = await t.depositPrepared([letter('1', { wrap }), letter('2')]);
    assert.deepEqual(t.posts.map(p => p.id), [box('2')]);
    assert.deepEqual(r.map(x => x.mailboxAck), [false, true]);
    assert.deepEqual(t.counters, ['seal-error']);
  }
});

test('a wrap that never ends cannot hold the call past its limit', async () => {
  const t = rig({ callBudgetMs: 30 });
  const r = await t.depositPrepared([letter('1', { wrap: () => new Promise(() => {}) }), letter('2')]);
  assert.equal(t.posts.length, 0);
  assert.deepEqual(r.map(x => x.deferred), [true, true]);
  assert.deepEqual(t.counters.filter(x => x === 'budget'), ['budget']);
});

test('a silent relay cannot hold a prepared letter past the call limit, and letters not tried yet are deferred', async () => {
  const t = rig({ callBudgetMs: 30, fetch: () => new Promise(() => {}) });
  const r = await t.depositPrepared([letter('1'), letter('2')]);
  assert.equal(t.posts.length, 1);
  assert.deepEqual(r.map(x => [x.mailboxAck, x.deferred]), [[false, undefined], [false, true]]);
});

// ---- the relay's second limit: bytes per window, counted as posted ----
const bodyLen = (peer: string, env: string) => new TextEncoder().encode(JSON.stringify({ mailbox_id: box(peer), blob: env })).length;
const sized = (sizes: Record<string, number>) => (c: { peer: string }) => bytes(JSON.stringify({ v: 2, ct: 'x'.repeat(sizes[c.peer] ?? 10) }));

test('W1 a body that does not fit what is left of the window makes no request and waits for the window end; a smaller one after it still leaves', async () => {
  const sizes = { a: 300, b: 3000, c: 300 };
  const env = (p: string) => new TextDecoder().decode(sized(sizes)({ peer: p }));
  const room = bodyLen('a', env('a')) + bodyLen('b', env('b')) - 1; // the big one fits a whole window, but not what is left after the first small one; the second small one does
  const t = rig({ maxBytesPerWindow: room, sealForBox: sized(sizes) });
  assert.ok((await t.depositBatch([cell('a')]))[0].mailboxAck, 'the first small one leaves');
  const [big] = await t.depositBatch([cell('b')]);
  assert.deepEqual(big, { peer: 'b', mailboxAck: false, deferred: true, holdUntil: 60100 }, 'the big one waits for the window end');
  assert.equal(t.posts.length, 1, 'and made no request');
  assert.ok((await t.depositBatch([cell('c')]))[0].mailboxAck, 'a small one after it still leaves');
  assert.deepEqual(t.posts.map((p) => p.id), [box('a'), box('c')]);
});

test('W2 the bytes start again with the window: the big one leaves in the next window', async () => {
  const sizes = { a: 300, b: 3000 };
  const env = (p: string) => new TextDecoder().decode(sized(sizes)({ peer: p }));
  const t = rig({ maxBytesPerWindow: bodyLen('b', env('b')) + 10, sealForBox: sized(sizes) });
  await t.depositBatch([cell('a')]);
  assert.equal((await t.depositBatch([cell('b')]))[0].deferred, true, 'no room left in this window');
  t.clock.now += t.deps.windowMs;
  assert.ok((await t.depositBatch([cell('b')]))[0].mailboxAck, 'room again in the next window');
});

test('W2b the bytes really start again: in the next window two bodies leave that fit together only if the old window\'s bytes are gone', async () => {
  const sizes = { a: 1000, b: 1000, c: 1000, d: 1000 };
  const env = (p: string) => new TextDecoder().decode(sized(sizes)({ peer: p }));
  const t = rig({ maxBytesPerWindow: 2 * bodyLen('a', env('a')) + 10, sealForBox: sized(sizes) });
  await t.depositBatch([cell('a')]);
  await t.depositBatch([cell('b')]);
  assert.equal((await t.depositBatch([cell('c')]))[0].deferred, true, 'this window is full');
  t.clock.now += t.deps.windowMs;
  assert.ok((await t.depositBatch([cell('c')]))[0].mailboxAck, 'the next window: the first leaves');
  assert.ok((await t.depositBatch([cell('d')]))[0].mailboxAck, 'and a second one too: the old bytes were dropped');
});

test('W3 bytes are counted when the request goes out, not when it succeeds: a failed post still uses its room', async () => {
  const sizes = { a: 1000, b: 1000 };
  const env = (p: string) => new TextDecoder().decode(sized(sizes)({ peer: p }));
  const one = bodyLen('a', env('a'));
  let fail = true;
  const t = rig({ maxBytesPerWindow: 2 * one + 10, sealForBox: sized(sizes), fetch: async () => { if (fail) throw new Error('down'); return { status: 200 }; } });
  const [a] = await t.depositBatch([cell('a')]);
  assert.equal(a.mailboxAck, false);
  assert.equal(t.posts.length, 2, 'the network error and its one repeat: two requests');
  fail = false;
  assert.equal((await t.depositBatch([cell('b')]))[0].deferred, true, 'both failed requests used their room');
  assert.equal(t.posts.length, 2);
});

test('W4 a body larger than the whole window is never sent and never deferred: counted too-large, every time', async () => {
  const sizes = { a: 5000 };
  const t = rig({ maxBytesPerWindow: 1000, sealForBox: sized(sizes) });
  for (let i = 0; i < 2; i++) {
    const [r] = await t.depositBatch([cell('a')]);
    assert.equal(r.mailboxAck, false);
    assert.notEqual(r.deferred, true, 'not put off: it would never fit');
    t.clock.now += t.deps.windowMs;
  }
  assert.equal(t.posts.length, 0);
  assert.deepEqual(t.counters.filter((c) => c === 'too-large'), ['too-large', 'too-large']);
});

// ── R: room kept in every window for small cells (a Block must not wait behind bulk) ─────────────────────────────────────
const BULK = 8348;
const bulk = (peer: string) => cell(peer, BULK);

test('R1 the request reserve: bulk stops while room for the reserved small cells is left, and that many small cells for others leave in the same window', async () => {
  const t = rig({ maxPerWindow: 4, smallReserveCells: 2 });
  const out = await t.depositBatch(['1', '2', '3', '4'].map(bulk));
  assert.deepEqual(out.map((r) => r.mailboxAck), [true, true, false, false], 'two bulk cells leave, two keep the reserve free');
  assert.deepEqual(out.slice(2).map((r) => [r.deferred, r.holdUntil]), [[true, 60100], [true, 60100]], 'the held bulk cells wait for the window end, not a refusal');
  const blocks = await t.depositBatch([cell('b1'), cell('b2')]);
  assert.deepEqual(blocks.map((r) => r.mailboxAck), [true, true], 'the reserved small cells leave in the same window');
  assert.equal(t.posts.length, 4);
});

test('R2 the byte reserve: a bulk body leaves only if the reserved small bodies still fit after it', async () => {
  const sizes: Record<string, number> = { '1': 3000, '2': 3000, '3': 3000, '4': 3000, b1: 100, b2: 100 };
  const env = (p: string) => new TextDecoder().decode(sized(sizes)({ peer: p }));
  const B = bodyLen('1', env('1')), S = Math.max(bodyLen('b1', env('b1')), bodyLen('b2', env('b2')));
  // three bulk bodies and two small ones fit; a fourth bulk body fits too if the reserve is ignored, and then only one small one would
  const room = 3 * B + 2 * S + (B - 1);
  assert.ok(4 * B <= room && 4 * B + S <= room && 4 * B + 2 * S > room, 'the window is sized so that only the reserve tells the cases apart');
  // storedSize answers what the relay stores, the envelope: a lower bound of the posted body, as the real size table is
  const envLen = new TextEncoder().encode(env('1')).length;
  const t = rig({ maxPerWindow: 100, maxBytesPerWindow: room, smallReserveCells: 2, smallBodyMaxBytes: S, sealForBox: sized(sizes), storedSize: (n) => (n > 1180 ? envLen : n) });
  const out = await t.depositBatch(['1', '2', '3', '4'].map(bulk));
  assert.deepEqual(out.map((r) => r.mailboxAck), [true, true, true, false], 'the fourth bulk body would eat the reserve: it waits');
  assert.deepEqual([out[3].deferred, out[3].holdUntil], [true, 60100]);
  const blocks = await t.depositBatch([cell('b1'), cell('b2')]);
  assert.deepEqual(blocks.map((r) => r.mailboxAck), [true, true], 'both reserved small bodies leave in the same window');
});

test('R3 a small cell may use the whole window, the reserve included; a bulk cell held for the reserve does not stop small cells behind it in the same call', async () => {
  const t = rig({ maxPerWindow: 3, smallReserveCells: 2 });
  const out = await t.depositBatch([bulk('1'), bulk('2'), cell('a1'), cell('a2')]);
  // the small heads rank first and take two requests; the one left is within the reserve of two, so no bulk cell may take it
  assert.deepEqual(out.map((r) => r.mailboxAck), [false, false, true, true], 'the two small cells leave, the bulk ones wait');
  assert.ok(out.slice(0, 2).every((r) => r.deferred === true), 'held, not refused');
  assert.deepEqual((await t.depositBatch([cell('a3')])).map((r) => r.mailboxAck), [true], 'and a third small cell uses the last request');
});

test('R4 construction refuses a reserve that is not a whole number of at least one, a request limit not above it, and a reserve that fills the bytes', () => {
  for (const over of [{ smallReserveCells: 0 }, { smallReserveCells: 1.5 }, { smallReserveCells: Number.NaN }, { maxPerWindow: 2, smallReserveCells: 2 },
    { smallBodyMaxBytes: 0 }, { smallBodyMaxBytes: 2.5 }, { maxBytesPerWindow: 400, smallBodyMaxBytes: 200, smallReserveCells: 2 }, { smallSealedMax: -1 }]) {
    assert.throws(() => rig(over as Partial<CarrierTransportDeps>), `refused: ${JSON.stringify(over)}`);
  }
  assert.doesNotThrow(() => rig({ maxPerWindow: 3, smallReserveCells: 2, maxBytesPerWindow: 401, smallBodyMaxBytes: 200 }));
});

test('R5 a last letter counts as small: after a bulk burst that left only the reserve, it still leaves in the same window', async () => {
  const t = rig({ maxPerWindow: 3, smallReserveCells: 1 });
  const out = await t.depositBatch(['1', '2', '3'].map(bulk));
  assert.deepEqual(out.map((r) => r.mailboxAck), [true, true, false]);
  const [r] = await t.depositPrepared([letter('c0')]);
  assert.equal(r.mailboxAck, true, 'the last letter used the reserve');
});

// ── E: room asked before a large cell is sealed (a seal costs the phone time; a cell that can't fit is put off unsealed) ─────
const ENV_BIG = 24_000;
const bigEnv = new TextDecoder().decode(sized({})({ peer: '' })).replace(/x+/, 'x'.repeat(ENV_BIG));
const bigLen = new TextEncoder().encode(bigEnv).length;
const B_BIG = bodyLen('1', bigEnv);
const peers = (n: number) => Array.from({ length: n }, (_, i) => (i + 1).toString(16));
// The relay stores the envelope: a true lower bound of the posted body (which adds the mailbox id and the JSON around it).
const lowerBound = (n: number) => (n > 1180 ? bigLen : n);
const bigRig = (over: Partial<CarrierTransportDeps> = {}) => rig({ sealForBox: (c) => bytes(c.sealed.length > 1180 ? bigEnv : envelope), storedSize: lowerBound, ...over });
const postedBytes = (t: ReturnType<typeof rig>) => t.posts.reduce((s, p) => s + new TextEncoder().encode(String(p.options.body)).length, 0);

test('E1 bytes are the tight limit: 240 large cells, every one that can not fit is put off without a seal', async () => {
  const t = bigRig({ maxPerWindow: 96, maxBytesPerWindow: 524_288, smallReserveCells: 1 });
  const out = await t.depositBatch(peers(240).map(bulk));
  const posted = Math.floor((524_288 - 200) / B_BIG);
  assert.equal(t.posts.length, posted, 'as many leave as the bytes allow with the reserve kept');
  assert.ok(t.seals() <= t.posts.length + 1, `seals ${t.seals()} for ${t.posts.length} posts`);
  assert.ok(out.filter((r) => !r.mailboxAck).every((r) => r.deferred === true && r.holdUntil === 60_100), 'the rest wait for the window end');
  assert.equal(t.counters.includes('refused'), false);
});

test('E2 requests are the tight limit: seals stay with posts', async () => {
  const t = bigRig({ maxPerWindow: 96, smallReserveCells: 5 });
  await t.depositBatch(peers(240).map(bulk));
  assert.equal(t.posts.length, 91, '96 requests less a reserve of five');
  assert.ok(t.seals() <= t.posts.length + 1, `seals ${t.seals()} for ${t.posts.length} posts`);
});

test('E3 a large cell put off unsealed still keeps the same person\'s later cells waiting; another person\'s small cell leaves', async () => {
  const t = bigRig({ maxPerWindow: 3, smallReserveCells: 1 });
  assert.equal((await t.depositBatch([bulk('1')]))[0].mailboxAck, true);
  const sealsBefore = t.seals();
  const out = await t.depositBatch([bulk('2'), cell('2'), cell('3')]);
  assert.deepEqual(out.map((r) => r.mailboxAck), [false, false, true], 'the small cell for 3 leaves; 2 waits behind its own large cell');
  assert.deepEqual([out[0].deferred, out[1].deferred], [true, true]);
  assert.equal(t.seals() - sealsBefore, 1, 'only the cell that left was sealed');
});

test('E4 a lower bound far too low still keeps seals with posts (send() holds one, the rest are put off unsealed)', async () => {
  const t = bigRig({ maxPerWindow: 96, maxBytesPerWindow: 524_288, storedSize: (n: number) => (n > 1180 ? 1 : n) });
  await t.depositBatch(peers(240).map(bulk));
  assert.ok(t.seals() <= t.posts.length + 1, `seals ${t.seals()} for ${t.posts.length} posts`);
  assert.ok(postedBytes(t) <= 524_288, 'nothing over the byte limit');
});

test('E5 the free bytes lie between the lower bound and the real body: one cell is sealed and held, the rest are put off unsealed', async () => {
  // after twenty large bodies the free room is exactly the lower bound plus the reserve: the early question says yes, send() says no
  const max = 20 * B_BIG + 200 + bigLen;
  const t = bigRig({ maxPerWindow: 96, maxBytesPerWindow: max });
  await t.depositBatch(peers(240).map(bulk));
  assert.equal(t.posts.length, 20);
  assert.ok(t.seals() <= 21, `seals ${t.seals()} for 20 posts`);
});

test('E6 what was held is remembered for its own window only: after the clock goes back an hour, large cells leave again', async () => {
  const max = 1 * B_BIG + 200 + bigLen;
  const t = bigRig({ maxPerWindow: 96, maxBytesPerWindow: max });
  const first = await t.depositBatch(peers(3).map(bulk));
  assert.deepEqual(first.map((r) => r.mailboxAck), [true, false, false], 'one leaves, the second is held by send(), the third unsealed');
  t.clock.now -= 3_600_000;
  // the small cell goes first and opens the new window, so the large one meets the early question with the old memory still there
  const out = await t.depositBatch([bulk('a0'), cell('b0')]);
  assert.deepEqual(out.map((r) => r.mailboxAck), [true, true], 'a new window: the held length of the old one says nothing here');
});

test('E7 a storedSize that throws or is not a whole number gives no early answer: the cell goes on as today, and the rest of the call too', async () => {
  for (const storedSize of [(n: number) => { if (n > 1180) throw new Error('unknown'); return n; }, (n: number) => (n > 1180 ? 2.5 : n)]) {
    const t = bigRig({ storedSize });
    assert.equal((await t.depositBatch([cell('1')]))[0].mailboxAck, true, 'a window is open, so the early question is asked');
    const out = await t.depositBatch([bulk('2'), cell('3')]);
    assert.deepEqual(out.map((r) => r.mailboxAck), [true, true]);
    assert.equal(t.counters.includes('dependency-error'), false);
  }
});
