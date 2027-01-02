// src/lib/relay/live-streams.test.ts
// The open connection to a mailbox (live/route.ts, live-streams.ts): who may open one, what it may say, when, and how it ends.
// Time is mocked: no test here waits. A test that sends a letter mocks the clock BEFORE it: on the real clock the relay's look at the open
// connections, a moment after the deposit, would fall into a later test.
//
// Run: npx tsx --test src/lib/relay/live-streams.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import { test, before, beforeEach, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { resetMailboxStore } from './mailbox-store';
import { deriveMailboxId, signMailboxClaimRequest, signMailboxLiveRequest, signMailboxPollRequest } from './mailbox-auth';
import { deriveMailboxIdV2, generateMailboxAuthKeypair, signOwnerRequestV2, type MailboxAuthKeypair } from './mailbox-auth-v2';
import { resetOwnerRouteBudgets } from './owner-route-budget';
import { resetOwnerReplayCache } from './owner-replay-cache';
import { resetDeposit429Counts } from './deposit-429-log';
import { CLIENT_IP_HEADER } from './client-ip';
import { recordClaim } from './claim-registry';
import { LIVE_AFTER_DEPOSIT_MS, LIVE_BEAT_MS, LIVE_LIFE_MS, LIVE_PER_ADDRESS, LIVE_PER_MAILBOX, LIVE_PLACE_BACK_MS, LIVE_WAIT_BOUNDS_MS, endAllLive, endLiveOf, liveCount, openLive, resetLive } from './live-streams';
import * as live from '../../../app/api/relay/live/route';
import { POST as deposit } from '../../../app/api/relay/envelope/route';
import { GET as queue } from '../../../app/api/relay/queue/route';

const WAIT = [2_000, 5_000] as const;
const appDir = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
let V1: { fingerprint: string; publicKeyArmored: string; privateKeyArmored: string; passphrase: string; kemPublicKey: string; sigPublicKey: string };
let V2: MailboxAuthKeypair, V2B: MailboxAuthKeypair, ID1: string, ID2: string, ID2B: string;

before(async () => {
  const passphrase = 'pw';
  // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'o', email: 'o@x.test' }], passphrase, format: 'armored' });
  const pq = generatePQKeypairBundle();
  const k = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: k, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  V1 = { fingerprint, publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase, kemPublicKey: uint8ToBase64(pq.kem.publicKey), sigPublicKey: uint8ToBase64(pq.signing.publicKey) };
  V2 = generateMailboxAuthKeypair(); V2B = generateMailboxAuthKeypair();
  ID1 = deriveMailboxId(fingerprint); ID2 = deriveMailboxIdV2(V2); ID2B = deriveMailboxIdV2(V2B);
});
beforeEach(() => {
  resetLive(); resetMailboxStore(); resetOwnerRouteBudgets(); resetOwnerReplayCache(); resetDeposit429Counts();
  for (const k of ['RELAY_LIVE_MAX', 'INVITE_REQUIRED', 'RELAY_RATE_LIMIT_MAX', 'RELAY_OWNER_RATE_LIMIT_MAX']) delete process.env[k];
  process.env.RELAY_LIVE_ENABLED = 'true'; process.env.RELAY_OWNER_V2_ENABLED = 'true';
  process.env.RELAY_LIVE_WAIT_MIN_MS = String(WAIT[0]); process.env.RELAY_LIVE_WAIT_MAX_MS = String(WAIT[1]);
});

let n = 0;
const ip = () => `192.0.2.${(n++ % 250) + 1}`;
const req = (id: unknown, headers: Record<string, string>) => new Request('https://relay.test/api/relay/live', { method: 'POST', headers: { host: 'relay.test', [CLIENT_IP_HEADER]: ip(), ...headers }, body: JSON.stringify({ mailbox_id: id }) });
const proof2 = (op: 'live' | 'poll' | 'claim' = 'live', keypair = V2) => signOwnerRequestV2({ keypair, op, now: Date.now() }).headers;
const proof1 = () => signMailboxLiveRequest({ ...V1, mailboxId: ID1, now: Date.now() });
/** An open stream never ends by itself: name it instead of waiting, so a wrongly opened one fails its own test. */
const bodyOf = async (r: Response) => { if (r.headers.get('content-type') !== 'text/event-stream') return r.text(); await r.body?.cancel(); return '(an open stream)'; };
const snap = async (r: Response) => ({ status: r.status, body: await bodyOf(r), headers: [...r.headers].sort() });
const send = async (id: string, blob = 'x') => { const r = await deposit(new Request('https://relay.test/api/relay/envelope', { method: 'POST', headers: { [CLIENT_IP_HEADER]: '198.51.100.7' }, body: JSON.stringify({ mailbox_id: id, blob }) })); return snap(r); };
const settle = () => new Promise<void>((r) => setImmediate(r));
/** Reads in the background, as a browser does. */
function listen(s: ReadableStream<Uint8Array>) {
  const o = { frames: [] as string[], ended: false, cancel: () => r.cancel() }; const r = s.getReader(), d = new TextDecoder();
  void (async () => { for (;;) { const x = await r.read(); if (x.done) { o.ended = true; return; } o.frames.push(d.decode(x.value)); } })();
  return o;
}
async function open(keypair = V2, headers: Record<string, string> = {}) {
  const r = await live.POST(req(deriveMailboxIdV2(keypair), { ...proof2('live', keypair), ...headers }));
  assert.equal(r.status, 200); const l = listen(r.body!); await settle(); return l;
}
const clock = (t: TestContext) => { t.mock.timers.enable({ apis: ['setTimeout'] }); return async (ms: number) => { t.mock.timers.tick(ms); await settle(); }; };
const STAY = 'data: stay\n\n', LOOK = 'data: look\n\n';

test('the owner opens one, with a v1 and with a v2 mailbox: an event stream, never stored, "stay" at once', async () => {
  for (const r of [await live.POST(req(ID2, proof2())), await live.POST(req(ID1, await proof1()))]) {
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('content-type'), 'text/event-stream');
    assert.equal(r.headers.get('cache-control'), 'no-store, no-transform');
    const l = listen(r.body!); await settle();
    assert.deepEqual(l.frames, [STAY]);
  }
  assert.equal(liveCount().total, 2);
});

test('both frames have one length and hold nothing else', () => {
  assert.equal(STAY.length, LOOK.length);
  const src = readFileSync(join(appDir, 'src/lib/relay/live-streams.ts'), 'utf8');
  assert.deepEqual(src.match(/enc\.encode\([^)]*\)/g), ["enc.encode('data: look\\n\\n')", "enc.encode('data: stay\\n\\n')"]);
  assert.equal(src.match(/\.enqueue\(/g)?.length, 1);
});

test('a poll or claim proof opens nothing, a live proof polls nothing: v1 and v2', async () => {
  const no = await snap(await live.POST(req(ID2, {})));
  assert.equal(no.status, 401);
  for (const r of [
    await live.POST(req(ID2, proof2('poll'))), await live.POST(req(ID2, proof2('claim'))),
    await live.POST(req(ID1, await signMailboxPollRequest({ ...V1, mailboxId: ID1, now: Date.now() }))),
    await live.POST(req(ID1, await signMailboxClaimRequest({ ...V1, mailboxId: ID1, now: Date.now() }))),
  ]) assert.deepEqual(await snap(r), no);
  const poll = async (id: string, h: Record<string, string>) => (await queue(new Request(`https://relay.test/api/relay/queue?mailbox_id=${id}`, { headers: { [CLIENT_IP_HEADER]: ip(), ...h } }))).status;
  assert.equal(await poll(ID2, proof2()), 401);
  assert.equal(await poll(ID1, await proof1()), 401);
  assert.equal(await poll(ID2, proof2('poll')), 200, 'control: the poll itself works');
  assert.equal(liveCount().total, 0);
});

test('one refusal for everybody: no proof, another mailbox in the body, a used proof, a broken body, a full and an unknown mailbox', async (t) => {
  clock(t); await send(ID2B);
  const used = proof2(); assert.equal((await live.POST(req(ID2, used))).status, 200);
  const no = await snap(await live.POST(req(ID2, {})));
  for (const r of [
    await live.POST(req(ID2B, proof2())), await live.POST(req(ID2, used)), await live.POST(req(ID2B, {})), await live.POST(req(undefined, proof2())), await live.POST(req('mbx_zz', proof2())),
    await live.POST(new Request('https://relay.test/api/relay/live', { method: 'POST', headers: { [CLIENT_IP_HEADER]: ip(), ...proof2() }, body: '{' })),
    await live.POST(new Request('https://relay.test/api/relay/live', { method: 'POST', headers: { [CLIENT_IP_HEADER]: ip(), ...proof2() }, body: JSON.stringify({ mailbox_id: ID2, pad: 'x'.repeat(2_000) }) })),
  ]) assert.deepEqual(await snap(r), no);
  assert.equal(liveCount().total, 1);
});

test('off without the switch, and off without a chosen wait: 404, and a deposit wakes nobody', async (t) => {
  const l = await open();
  const tick = clock(t);
  for (const k of ['RELAY_LIVE_ENABLED', 'RELAY_LIVE_WAIT_MIN_MS', 'RELAY_LIVE_WAIT_MAX_MS']) {
    const was = process.env[k]; delete process.env[k];
    assert.equal((await live.POST(req(ID2, proof2()))).status, 404, k);
    await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
    assert.deepEqual(l.frames, [STAY], k);
    process.env[k] = was;
  }
  process.env.RELAY_LIVE_WAIT_MAX_MS = '1';
  assert.equal((await live.POST(req(ID2, proof2()))).status, 404, 'a longest wait below the shortest is no choice');
});

test('a wait that cannot be meant counts as not chosen: seconds written as milliseconds, or longer than ten minutes', async () => {
  const [min, max] = LIVE_WAIT_BOUNDS_MS;
  for (const [a, b, want] of [['2', '5', 404], ['2s', '5s', 404], [min - 1, WAIT[1], 404], [min, max + 1, 404], [min, 2 ** 31, 404], [min, max, 200]] as const) {
    process.env.RELAY_LIVE_WAIT_MIN_MS = String(a); process.env.RELAY_LIVE_WAIT_MAX_MS = String(b);
    const r = await live.POST(req(ID2, proof2())); assert.equal(r.status, want, `${a} to ${b}`); await bodyOf(r);
  }
});

test('a page of another site is refused like a stranger; our own page and a caller without a page pass', async () => {
  const no = await snap(await live.POST(req(ID2, {})));
  for (const origin of ['https://evil.test', 'null', 'https://relay.test.evil.test', 'https://relay.test:444']) assert.deepEqual(await snap(await live.POST(req(ID2, { ...proof2(), origin }))), no, origin);
  await open(V2, { origin: 'https://relay.test' });
  await open(V2);
});

test('a letter: nothing before the shortest wait, one "look" by the longest, letters in between share it, the other mailbox hears nothing', async (t) => {
  const a = await open(), b = await open(V2B);
  const tick = clock(t);
  assert.equal((await send(ID2)).status, 200);
  await tick(LIVE_AFTER_DEPOSIT_MS);
  await send(ID2); await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS); // well before the shortest wait, whatever was drawn
  await tick(WAIT[0] - LIVE_AFTER_DEPOSIT_MS - 1);
  assert.deepEqual(a.frames, [STAY]);
  await tick(WAIT[1] - WAIT[0] + 1);
  assert.deepEqual(a.frames, [STAY, LOOK]);
  await tick(WAIT[1]);
  assert.deepEqual(a.frames, [STAY, LOOK], 'three letters, one look');
  await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  assert.deepEqual(a.frames, [STAY, LOOK, LOOK], 'a later letter gets its own');
  assert.deepEqual(b.frames, [STAY]);
});

test('the wait is drawn for each connection', async (t) => {
  const seen = new Set<number>(), real = globalThis.setTimeout;
  const ls = []; for (let i = 0; i < 40; i++) { const k = generateMailboxAuthKeypair(); ls.push(k); listen(openLive(deriveMailboxIdV2(k), ip())!); }
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const mocked = globalThis.setTimeout; assert.notEqual(mocked, real);
  t.mock.method(globalThis, 'setTimeout', (f: () => void, ms: number) => { if (ms >= WAIT[0] && ms <= WAIT[1]) seen.add(ms); return mocked(f, ms); });
  for (const k of ls) await send(deriveMailboxIdV2(k)); t.mock.timers.tick(LIVE_AFTER_DEPOSIT_MS);
  assert.ok(seen.size > 20, `${seen.size} different waits of 40`);
});

test('a refused deposit wakes nobody', async (t) => {
  process.env.RELAY_RATE_LIMIT_MAX = '1';
  const tick = clock(t);
  await send(ID2B);
  const l = await open();
  assert.equal((await send(ID2)).status, 429);
  await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  assert.deepEqual(l.frames, [STAY]);
});

test('the sender gets the same answer with 0, 1 and 3 connections open, and at that moment nothing has been looked up', async (t) => {
  clock(t); const none = await send(ID2);
  for (const k of [1, 3]) {
    while (liveCount().total < k) await open();
    let asked = 0; const m = t.mock.method(globalThis.__relayLive!.byMailbox, 'get', function (this: Map<string, unknown>, id: string) { asked++; return Map.prototype.get.call(this, id); });
    assert.deepEqual(await send(ID2), none);
    assert.equal(asked, 0, 'the connections are looked up later, not before the answer'); m.mock.restore();
  }
});

test('an unclaimed mailbox opens like any other and gets no "look" until it is claimed', async (t) => {
  process.env.INVITE_REQUIRED = 'true';
  const r = await live.POST(req(ID1, await proof1())); assert.equal(r.status, 200);
  const l = listen(r.body!); const tick = clock(t);
  await send(ID1); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  assert.deepEqual(l.frames, [STAY]);
  recordClaim(ID1, 'jti');
  await send(ID1); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  assert.deepEqual(l.frames, [STAY, LOOK]);
});

test('a claim ends the connections of that mailbox only; the claim route does it after it recorded the claim', async () => {
  const a = await open(), b = await open(V2B);
  endLiveOf(ID2); await settle();
  assert.equal(a.ended, true); assert.equal(b.ended, false);
  const src = readFileSync(join(appDir, 'app/api/relay/claim/route.ts'), 'utf8');
  assert.ok(src.indexOf('endLiveOf(mailboxId)') > src.indexOf('recordClaim(mailboxId, token.jti)') && src.includes('recordClaim(mailboxId, token.jti)'));
});

test('the newest wins: one more than a mailbox may hold ends the oldest', async () => {
  const ls = []; for (let i = 0; i <= LIVE_PER_MAILBOX; i++) ls.push(await open());
  await settle();
  assert.deepEqual(ls.map((l) => l.ended), [true, ...Array(LIVE_PER_MAILBOX).fill(false)]);
  assert.deepEqual(liveCount(), { total: LIVE_PER_MAILBOX, mailboxes: 1, addresses: LIVE_PER_MAILBOX + 1 });
});

test('one address and the whole relay have a ceiling: the poll\'s own 429, before the proof is looked at; an ended one makes room, but only minutes later', async (t) => {
  const tick = clock(t), pass = async (ms: number) => { for (; ms > 0; ms -= 10_000) await tick(Math.min(ms, 10_000)); };
  const at = { [CLIENT_IP_HEADER]: '2001:db8::1' };
  const ls = []; for (let i = 0; i < LIVE_PER_ADDRESS; i++) ls.push(listen(openLive(`mbx2_${i}`, '2001:db8::2')!)); // the same /64
  const p = proof2(), full = await snap(await live.POST(req(ID2, { ...p, ...at })));
  assert.equal(full.status, 429); assert.equal(full.body, JSON.stringify({ error: 'Rate limit exceeded.' }));
  await ls[0].cancel();
  await pass(LIVE_PLACE_BACK_MS[0] - 1);
  assert.deepEqual(await snap(await live.POST(req(ID2, { ...p, ...at }))), full, 'a neighbour does not see when it ended');
  await pass(LIVE_PLACE_BACK_MS[1] - LIVE_PLACE_BACK_MS[0] + 1);
  assert.equal((await live.POST(req(ID2, { ...p, ...at }))).status, 200, 'the proof was not used up by the refusal');
  process.env.RELAY_LIVE_MAX = String(liveCount().total);
  assert.deepEqual(await snap(await live.POST(req(ID2B, proof2('live', V2B)))), full, 'another address, the relay is full');
  process.env.RELAY_OWNER_RATE_LIMIT_MAX = '1'; resetOwnerRouteBudgets();
  await live.POST(req(ID2, { ...at })); assert.deepEqual(await snap(await live.POST(req(ID2, { ...at }))), full, 'the budget of the poll says the same');
});

test('"stay" comes on a random rhythm inside its bounds, and the longest life ends it', async (t) => {
  const tick = clock(t); const l = await open();
  await tick(LIVE_BEAT_MS[0] - 1); assert.equal(l.frames.length, 1);
  await tick(LIVE_BEAT_MS[1] - LIVE_BEAT_MS[0] + 1); assert.deepEqual(l.frames, [STAY, STAY]);
  for (let at = LIVE_BEAT_MS[1]; at < LIVE_LIFE_MS[0] - 1_000; at += 1_000) await tick(1_000);
  assert.equal(l.ended, false); const beats = l.frames.length;
  assert.ok(beats >= 20 && beats <= 30, `${beats} in ten minutes`);
  for (let at = LIVE_LIFE_MS[0] - 1_000; at <= LIVE_LIFE_MS[1]; at += 1_000) await tick(1_000);
  assert.equal(l.ended, true); assert.equal(liveCount().total, 0);
});

test('who does not read gets no queue: the next frame ends the connection', async (t) => {
  const tick = clock(t);
  openLive(ID2, ip()); // nobody reads: "stay" from the opening lies there
  await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  assert.equal(liveCount().total, 0);
});

test('who leaves is forgotten at once, with a "look" on its way too; only the count of its network stays for minutes', async (t) => {
  const tick = clock(t); const l = await open();
  await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS);
  await l.cancel();
  assert.deepEqual(liveCount(), { total: 0, mailboxes: 0, addresses: 1 });
  await tick(WAIT[1]); await tick(LIVE_PLACE_BACK_MS[1]);
  assert.deepEqual(liveCount(), { total: 0, mailboxes: 0, addresses: 0 });
  await tick(LIVE_LIFE_MS[1]);
  assert.deepEqual(l.frames, [STAY]);
});

test('when the process is asked to stop, all end and no new one opens; the server asks for it at SIGTERM', async () => {
  const ls = [await open(), await open(V2B)];
  endAllLive(); await settle();
  assert.deepEqual(ls.map((l) => l.ended), [true, true]);
  assert.equal((await live.POST(req(ID2, proof2()))).status, 429);
  assert.match(readFileSync(join(appDir, 'instrumentation.ts'), 'utf8'), /process\.once\('SIGTERM', endAllLive\)/);
});

test('nothing is ever written to the log, and there is no GET', async (t) => {
  const said: unknown[] = []; for (const k of ['log', 'info', 'warn', 'error', 'debug'] as const) t.mock.method(console, k, (...a: unknown[]) => { said.push(a); });
  const tick = clock(t); const a = await open(); const b = await open();
  await live.POST(req(ID2, {})); await send(ID2); await tick(LIVE_AFTER_DEPOSIT_MS); await tick(WAIT[1]);
  await a.cancel(); endLiveOf(ID2); await tick(LIVE_LIFE_MS[1]); await settle();
  assert.equal(b.ended, true); assert.deepEqual(said, []);
  assert.deepEqual(Object.keys(live).sort(), ['POST', 'dynamic']);
});
