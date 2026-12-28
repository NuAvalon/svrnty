// src/lib/sync/poll-pace.test.ts
// "Open the app, then add a person": how many requests the mailbox poll makes, and how late the other person's answer shows. The real poll loop on a
// virtual clock. Before the short rounds, three letters that stay used up this app's own 90 requests a minute, and an answer could wait 47 s.
// Run: npx tsx --test src/lib/sync/poll-pace.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readKey } from 'openpgp';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { ConsumeDeps } from './consume-mailbox';
import { pollLiveBookOnce, startLiveBookPolling, _resetRequestSharesForTests, type PollTimers } from './live-book-poll';

let owner: ConsumeDeps['owner'];
before(async () => {
  const passphrase = 'pw';
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519' as never, userIDs: [{ name: 'a', email: 'a@x.test' }], passphrase, format: 'armored', config: { s2kIterationCountByte: 0 } }); // cheap to unlock: it is unlocked for every request
  owner = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});
const STAYS = JSON.stringify({ v: 1, alg: 'X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM', mailbox_fp: 'ab'.repeat(32), epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' });

async function run(o: { stay: number; latency: number; growAt: number; until: number }) {
  let now = 0;
  type E = { at: number; fn: () => void; live: boolean; poll: boolean };
  const q: E[] = [];
  const add = (ms: number, fn: () => void, poll: boolean) => { const e = { at: now + ms, fn, live: true, poll }; q.push(e); return e; };
  _resetRequestSharesForTests(() => now);
  const box = Array.from({ length: o.stay }, (_, i) => ({ envelope_id: `s${i}`, blob: STAYS }));
  const asked: number[] = [];
  let bytes = 0;
  const fetchImpl = ((url: string) => new Promise<Response>((done) => {
    asked.push(now);
    const after = new URL(url).searchParams.get('after');
    const page = box.slice(box.findIndex((e) => e.envelope_id === after) + 1);
    bytes += JSON.stringify(page).length;
    add(o.latency, () => done(new Response(JSON.stringify(page), { status: 200 })), true);
  })) as unknown as typeof fetch;
  let opening = false; // the first timer a burst sets is its window, not a poll
  const timers: PollTimers = { set: (fn, ms) => { const w = opening; opening = false; return add(ms, fn, !w); }, clear: (h) => { (h as E).live = false; } };
  const deps = async (): Promise<ConsumeDeps> => ({ owner, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', fetchImpl, hybridSecretMissing: true });
  const h = startLiveBookPolling({}, { timers, random: () => 0.5, buildDeps: deps as never });
  const burst = (ms: number) => { opening = true; h.burst(ms); };
  burst(12_000);
  add(o.growAt, () => burst(20_000), false);
  const nap = () => new Promise<void>((r) => setImmediate(r));
  while (now < o.until) {
    for (let i = 0; !q.some((e) => e.live && e.poll); i++) { assert.ok(i < 2_000_000, 'the loop stands still'); await nap(); } // signing is real work
    const e = q.filter((x) => x.live).sort((a, b) => a.at - b.at)[0];
    now = Math.max(now, e.at);
    e.live = false;
    e.fn();
    await nap();
  }
  h.stop();
  // An answer that reaches the relay at t shows with the next request sent after t, plus its way back. Asked for every 100 ms while the screen's 20 s run.
  const waits: number[] = [];
  for (let t = o.growAt; t < o.growAt + 20_000; t += 100) waits.push(asked.find((a) => a >= t)! - t + o.latency);
  waits.sort((a, b) => a - b);
  let most = 0;
  for (const a of asked) most = Math.max(most, asked.filter((x) => x > a - 60_000 && x <= a).length);
  return { stay: o.stay, latency: o.latency, growAt: o.growAt, first60: asked.filter((a) => a < 60_000).length, most, median: waits[waits.length >> 1], p90: waits[Math.floor(waits.length * 0.9)], max: waits.at(-1)!, kB: Math.round(bytes / 1000) };
}

for (const growAt of [2_000, 12_000, 20_000]) test(`the screen for adding a person opens ${growAt / 1000} s after the app: three letters that stay cost no more than an empty mailbox`, async () => {
  const [none, three] = [await run({ stay: 0, latency: 50, growAt, until: 70_000 }), await run({ stay: 3, latency: 50, growAt, until: 70_000 })];
  assert.ok(three.kB > 0, 'control: the letters were listed');
  assert.ok(three.first60 <= none.first60 + 2, `${three.first60} requests against ${none.first60}`);
  assert.ok(three.max <= 3_000, `an answer waited ${three.max} ms`);
  assert.ok(none.max <= 3_000);
});

for (const during of [false, true]) test(`a pull-to-refresh opens the message that was held${during ? ', while the ticking poller is in the middle of a look' : ''}: the poller does not go on telling the person about it`, async () => {
  _resetRequestSharesForTests(() => 0);
  const box = [{ envelope_id: 'm1', blob: 'm1' }];
  let broken = true;
  const told: number[] = [];
  let gate: Promise<void> | undefined;
  let reached = false;
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = new URL(url);
    if (!u.pathname.endsWith('/queue')) {
      const ids = (JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids;
      for (const id of ids) { const i = box.findIndex((e) => e.envelope_id === id); if (i !== -1) box.splice(i, 1); }
      return new Response('{}', { status: 200 });
    }
    const body = JSON.stringify(box.slice(box.findIndex((e) => e.envelope_id === u.searchParams.get('after')) + 1));
    return new Response(body, { status: 200 });
  }) as unknown as typeof fetch;
  const build = (slow: boolean) => async (): Promise<ConsumeDeps> => ({
    owner, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', fetchImpl,
    emitHeld: (n) => { told.push(n); },
    note: {
      verify: async (blob) => ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: 'ab'.repeat(20), sent_at: '2026-12-26T12:00:00.000Z', body: 'x', participant_kind: 'human' }) as never,
      accept: async (w) => {
        const no = broken;
        if (slow) { reached = true; await gate; }
        return (no ? { dropped: 'ratchet-local', fp: 'ab'.repeat(20) } : { note_id: w.note_id, thread_id: 't', from_fingerprint: 'ab'.repeat(20) }) as never;
      },
    },
  });
  let next: (() => void) | undefined;
  const timers: PollTimers = { set: (fn) => { next = fn; return fn; }, clear: () => {} };
  const waitFor = async (what: () => boolean) => { for (let i = 0; !what(); i++) { assert.ok(i < 2_000_000, 'the loop stands still'); await new Promise<void>((r) => setImmediate(r)); } };
  const tick = async () => { await waitFor(() => next !== undefined); const fn = next!; next = undefined; fn(); };
  let open = () => {};
  if (during) gate = new Promise<void>((r) => { open = r; });
  const h = startLiveBookPolling({}, { timers, random: () => 0.5, buildDeps: build(true) as never });
  try {
    if (!during) { await waitFor(() => next !== undefined); assert.equal(told.at(-1), 1, 'control: it is held, and the person is told'); }
    if (during) await waitFor(() => reached); // the look stands at the message, which it could not open
    broken = false;
    await pollLiveBookOnce({}, { buildDeps: build(false) as never });
    assert.equal(box.length, 0, 'control: the pull opened it');
    assert.equal(told.at(-1), 0);
    open();
    await tick();
    await waitFor(() => next !== undefined);
    assert.equal(told.at(-1), 0);
  } finally {
    open();
    h.stop();
  }
});

test('static wiring: pull-to-refresh is always a full round, and the v2 poll says which epoch it judges by', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('./live-book-poll.ts', import.meta.url), 'utf8');
  assert.match(src, /walk: \{ share: shares\.v1, memory: pullMemory, whole: true \}/);
  assert.match(src, /runV2Cycle\(identity, opts, \(pollOnceV2State \?\?= createV2PollerState\(\{ persisted: opts\.v2\.persisted \}\)\), true\)/);
  assert.match(src, /memory: state\.walk, whole \}/);
  assert.match(src, /epoch: \(\) => epochOf\(Date\.now\(\), opts\.v2!\.gate\.epochMs\)/);
});
