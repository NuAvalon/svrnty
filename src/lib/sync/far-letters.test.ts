// src/lib/sync/far-letters.test.ts
// Letters far ahead of the session, through the poll with the REAL ratchet: someone in the book can send letters that only LOOK far ahead, and each
// costs the reader a long walk before it can be known. What this pins: one such walk an hour per person, and no real letter lost by it.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKey, readKey } from 'openpgp';
import { generateKEMKeypair } from '@/lib/crypto/pq';
import { MAX_SKIP, TripleRatchet, type RatchetIdentity, type RatchetPacket, type RatchetPeer } from '@/lib/crypto/message-ratchet';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import { sealDirectNote, openDirectNoteStagedTyped, LONG_WALK_WAITS } from '@/lib/messaging/direct-session';
import { memIO } from '@/lib/messaging/ratchet-test-io';
import { signNoteWire } from '@/lib/messaging/note-auth';
import { acceptInboundNote } from '@/lib/messaging/transport';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { consumeInboundContactUpdates, type NoteResponseSeam } from './consume-mailbox';
import { createHoldBackoff, RETRY_FIRST_MS, SLOW_EVERY_MS } from './hold-backoff';

const T0 = Date.parse('2026-12-27T06:00:00.000Z');
let OWNER: { fingerprint: string; publicKeyArmored: string; privateKeyArmored: string; passphrase: string };
before(async () => {
  const passphrase = 'pw-far';
  // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'far', email: 'far@x.test' }], passphrase, format: 'armored' });
  OWNER = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});

const ident = (): RatchetIdentity => {
  const x25519Sec = x25519.utils.randomSecretKey();
  const kem = generateKEMKeypair();
  return { x25519Sec, x25519Pub: x25519.getPublicKey(x25519Sec), mlkem1024Sec: kem.secretKey, mlkem1024Pub: kem.publicKey };
};
const peerOf = (id: RatchetIdentity): RatchetPeer => ({ x25519Pub: id.x25519Pub, mlkem1024Pub: id.mlkem1024Pub });
const packetOf = (body: string) => (JSON.parse(body) as { packet: RatchetPacket }).packet;
const ahead = (body: string, by: number) => { const b = JSON.parse(body); b.packet.header.n += by; return JSON.stringify(b); };

/** Counts the long walks that are really done, whoever asked for them. */
async function countingWalks<T>(run: (walks: () => number) => Promise<T>): Promise<T> {
  const real = TripleRatchet.prototype.receive;
  let n = 0;
  TripleRatchet.prototype.receive = function (this: TripleRatchet, p: RatchetPacket) { if (this.walkOf(p) > MAX_SKIP) n++; return real.call(this, p); };
  try { return await run(() => n); } finally { TripleRatchet.prototype.receive = real; }
}

/** My phone, two people in my book who have both written once, and a relay that keeps what isn't acknowledged. */
async function phone() {
  const me = ident();
  const mine = memIO();
  const hb = createHoldBackoff();
  const people = Object.fromEntries(['a', 'b'].map((c) => [c, { fp: c.repeat(64), id: ident(), io: memIO() }])) as Record<'a' | 'b', { fp: string; id: RatchetIdentity; io: ReturnType<typeof memIO> }>;
  const box: Array<{ envelope_id: string; blob: string; expires_at: string }> = [];
  const letters = new Map<string, { fp: string; body: string }>();
  const clock = { ms: T0 };
  let seq = 0;
  const opened: string[] = [];
  const write = async (who: 'a' | 'b', text: string) => (await sealDirectNote('me', text, people[who].id, peerOf(me), people[who].io.io))!;
  const arrive = (who: 'a' | 'b', body: string) => {
    const id = `e${String(++seq).padStart(3, '0')}`;
    letters.set(id, { fp: people[who].fp, body });
    box.push({ envelope_id: id, blob: id, expires_at: new Date(T0 + 20 * 86_400_000).toISOString() });
    return id;
  };
  const gate = (fp: string) => ({ may: () => hb.mayWalkLong!(fp, clock.ms), failed: () => hb.longWalkFailed!(fp, clock.ms) });
  const note: NoteResponseSeam = {
    verify: async (blob) => ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: letters.get(blob)!.fp, sent_at: new Date(T0).toISOString(), body: 'x', participant_kind: 'human' }) as never,
    accept: async (w) => {
      const l = letters.get(w.note_id)!;
      const who = l.fp === people.a.fp ? people.a : people.b;
      const r = await openDirectNoteStagedTyped(l.fp, l.body, me, peerOf(who.id), mine.io, undefined, gate(l.fp));
      if ('failed' in r) return { dropped: r.kind === 'verdict' ? 'ratchet-unopenable' : 'ratchet-desync', fp: l.fp, cause: r.cause } as never;
      await r.commit();
      opened.push(r.plaintext);
      return { note_id: w.note_id, thread_id: 't', from_fingerprint: l.fp } as never;
    },
  };
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/ack')) {
      const ids = new Set(JSON.parse(String(init?.body ?? '{}')).envelope_ids as string[]);
      for (let i = box.length - 1; i >= 0; i--) if (ids.has(box[i]!.envelope_id)) box.splice(i, 1);
      return new Response(JSON.stringify({ deleted: ids.size }), { status: 200 });
    }
    return new Response(JSON.stringify(box), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
  const records: Array<{ cause?: string }> = [];
  const poll = () => consumeInboundContactUpdates({
    owner: OWNER, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay',
    now: () => new Date(clock.ms).toISOString(), note, fetchImpl, holdBackoff: hb,
    deadLetter: { record: async (row) => { records.push(row as never); return row; }, clear: async () => {} },
  });
  /** Polls every `step` until `until`, counted from the start. */
  const pollsUntil = async (until: number, step: number) => { for (; clock.ms <= T0 + until; clock.ms += step) await poll(); };
  for (const who of ['a', 'b'] as const) arrive(who, await write(who, `hello ${who}`));
  await poll();
  assert.deepEqual(opened.splice(0), ['hello a', 'hello b'], 'control: both chats work');
  return { me, mine, hb, people, box, clock, write, arrive, poll, pollsUntil, opened, records };
}

test('50 forged far letters from one person over 40 polls: ONE long walk, all held, recorded as any held letter, nothing acknowledged', async () => {
  const p = await phone();
  const real = await p.write('a', 'real');
  for (let i = 0; i < 50; i++) p.arrive('a', ahead(real, 100 + i));
  await countingWalks(async (walks) => {
    let last;
    for (let i = 0; i < 40; i++, p.clock.ms += RETRY_FIRST_MS) last = await p.poll();
    assert.equal(walks(), 1);
    assert.equal(last!.held, 50);
  });
  assert.equal(p.box.length, 50);
  assert.deepEqual([...new Set(p.records.map((r) => r.cause))], ['ratchet-receive-failed']);
  // and the real letter behind them opens at once: it is not far
  p.arrive('a', real);
  await p.poll();
  assert.deepEqual(p.opened, ['real']);
});

test('a second person\'s far letter in the same poll opens', async () => {
  const p = await phone();
  p.arrive('a', ahead(await p.write('a', 'x'), 200));
  for (let i = 0; i < 100; i++) await p.write('b', 'lost');
  p.arrive('b', await p.write('b', 'after a hundred'));
  await countingWalks(async (walks) => { await p.poll(); assert.equal(walks(), 2); });
  assert.deepEqual(p.opened, ['after a hundred']);
});

test('a real far letter held behind the hour opens in the SAME poll as a near letter from that person', async () => {
  const p = await phone();
  const near = await p.write('a', 'near');
  const bad = p.arrive('a', ahead(near, 300));
  await p.poll();
  for (let i = 0; i < 100; i++) await p.write('a', 'lost');
  p.arrive('a', await p.write('a', 'far'));
  p.clock.ms += RETRY_FIRST_MS;
  await p.poll();
  assert.deepEqual(p.opened, [], 'control: it waits, untried');
  p.box.splice(p.box.findIndex((e) => e.envelope_id === bad), 1);
  p.arrive('a', near);
  p.clock.ms += RETRY_FIRST_MS;
  await p.poll();
  assert.deepEqual(p.opened, ['near', 'far']);
});

test('a bad far letter in FRONT of a real one, and nothing else arrives: the real one has its turn at the next hour, and it opens', async () => {
  const p = await phone();
  p.arrive('a', ahead(await p.write('a', 'x'), 300));
  for (let i = 0; i < 100; i++) await p.write('a', 'lost');
  p.arrive('a', await p.write('a', 'far'));
  await p.pollsUntil(SLOW_EVERY_MS - 60_000, 60_000);
  assert.deepEqual(p.opened, [], 'control: its hour is not over');
  await p.pollsUntil(SLOW_EVERY_MS + 120_000, 60_000);
  assert.deepEqual(p.opened, ['far']);
});

test('the same with polls more than an hour apart, as on a phone that is seldom opened: the bad letter does not take every turn', async () => {
  const p = await phone();
  p.arrive('a', ahead(await p.write('a', 'x'), 300));
  for (let i = 0; i < 100; i++) await p.write('a', 'lost');
  p.arrive('a', await p.write('a', 'far'));
  await p.poll();
  assert.deepEqual(p.opened, [], 'control: the bad one had the first turn');
  p.clock.ms += SLOW_EVERY_MS + 60_000;
  await p.poll();
  assert.deepEqual(p.opened, ['far']);
});

test('a first letter that looks far ahead: one walk, then the others wait; an hour later a real first letter opens', async () => {
  const p = await phone();
  const c = ident(), io = memIO();
  const open = (body: string) => openDirectNoteStagedTyped('c', body, p.me, peerOf(c), p.mine.io, undefined, { may: () => p.hb.mayWalkLong!('c', p.clock.ms), failed: () => p.hb.longWalkFailed!('c', p.clock.ms) });
  const first = (await sealDirectNote('me', 'first', c, peerOf(p.me), io.io))!;
  assert.equal(packetOf(first).header.n, 0);
  for (let i = 0; i < 80; i++) await sealDirectNote('me', 'lost', c, peerOf(p.me), io.io);
  const far = (await sealDirectNote('me', 'far first', c, peerOf(p.me), io.io))!;
  await countingWalks(async (walks) => {
    assert.deepEqual(await open(ahead(first, 90)), { failed: true, kind: 'verdict', cause: 'first-frame-rejected' });
    assert.deepEqual(await open(far), { failed: true, kind: 'desync', cause: LONG_WALK_WAITS }, 'held, never a verdict: it was not tried');
    assert.equal(walks(), 1);
    p.clock.ms += SLOW_EVERY_MS;
    const r = await open(far);
    assert.ok(!('failed' in r) && r.plaintext === 'far first');
    r.release();
  });
});

test('the two ways to open one letter are ONE try: a new first letter far ahead still opens after our own session refused it', async () => {
  const p = await phone();
  const mine = memIO(), c = ident(), before = memIO(), after = memIO();
  const gate = { may: () => p.hb.mayWalkLong!('c', p.clock.ms), failed: () => p.hb.longWalkFailed!('c', p.clock.ms) };
  // a chat I began and they never answered; they start one of their own, and its first 80 letters are lost
  await sealDirectNote('c', 'mine', p.me, peerOf(c), mine.io);
  await sealDirectNote('me', 'unused', c, peerOf(p.me), before.io);
  for (let i = 0; i < 80; i++) await sealDirectNote('me', 'lost', c, peerOf(p.me), after.io);
  const r = await openDirectNoteStagedTyped('c', (await sealDirectNote('me', 'new start', c, peerOf(p.me), after.io))!, p.me, peerOf(c), mine.io, () => true, gate);
  assert.ok(!('failed' in r) && r.plaintext === 'new start' && r.replaced);
  r.release();
  assert.equal(gate.may(), true, 'it opened: no hour');
});

test('a FROZEN person\'s forged far letters go through the same gate', async () => {
  const me = ident(), them = ident(), mine = memIO(), theirs = memIO(), hb = createHoldBackoff();
  const sender = await mintHeadlessAgent({ throwaway: true });
  const id = sender.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  const first = await openDirectNoteStagedTyped(id.fingerprint, (await sealDirectNote('me', 'hi', them, peerOf(me), theirs.io))!, me, peerOf(them), mine.io);
  assert.ok(!('failed' in first));
  await first.commit();
  const real = (await sealDirectNote('me', 'x', them, peerOf(me), theirs.io))!;
  const drops: string[] = [];
  await countingWalks(async (walks) => {
    for (let i = 0; i < 3; i++) {
      const wire = await signNoteWire({ type: NOTE_WIRE_TYPE, note_id: `n${i}`, thread_id: 't', from_fingerprint: id.fingerprint, sent_at: new Date(T0).toISOString(), body: ahead(real, 100 + i), participant_kind: 'human' },
        id.public_key, sender.secret_material.classicalPrivateKey, sender.secret_material.classicalKpass, id.pq_kem_public_key, id.pq_sig_public_key);
      await acceptInboundNote({ wire, isAdmitted: async () => false, isFrozen: async () => true, onDrop: (r, c) => drops.push(`${r}:${c}`),
        io: { getNote: async () => null, listThreads: async () => [], countHeldFrom: async () => 0 } as never,
        openRatchet: (fp, body) => openDirectNoteStagedTyped(fp, body, me, peerOf(them), mine.io, undefined, { may: () => hb.mayWalkLong!(fp, T0), failed: () => hb.longWalkFailed!(fp, T0) }) });
    }
    assert.equal(walks(), 1);
  });
  assert.deepEqual(drops, ['ratchet-desync:ratchet-receive-failed', `ratchet-desync:${LONG_WALK_WAITS}`, `ratchet-desync:${LONG_WALK_WAITS}`]);
});

test('the live poll hands the opener the shared schedule (else the hour silently never runs)', async () => {
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('./live-book-poll.ts', import.meta.url), 'utf8').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
  assert.match(src, /\{ may: \(\) => holdBackoff\.mayWalkLong\?\.\(fromFp, Date\.now\(\)\) \?\? true, failed: \(\) => holdBackoff\.longWalkFailed\?\.\(fromFp, Date\.now\(\)\) \},\s*\),/);
});
