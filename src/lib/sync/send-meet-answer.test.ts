// Tests for the joiner's meeting-mailbox answer. Run: npx tsx --test src/lib/sync/send-meet-answer.test.ts
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { readFileSync } from 'node:fs';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import { buildMeetBlock, deriveMeetingKeys, newMeetingRoot, type MeetBlock } from '@/lib/invite/meeting';
import { buildMeetAnswer, type MeetAnswer } from '@/lib/invite/meeting-answer';
import { asV2EnvelopePackage } from '@/lib/sync/hybrid-dual-read';
import {
  attemptMeetAnswer,
  meetAnswerKeyDigest,
  pqSigningSecretForMeetAnswer,
  sealMeetAnswerV2,
  sendMeetAnswer,
  sendWaitingMeetAnswers,
  type MeetAnswerDeps,
  type MeetAnswerSender,
  type MeetAnswerWaitingStore,
} from '@/lib/sync/send-meet-answer';
import type { MeetAnswerWaitingRecord } from '@/lib/identity/client-store';

const CODE = 'M7aXyz';
const ORIGIN = 'https://relay.example';

async function mint() {
  const a = await mintHeadlessAgent({ throwaway: true });
  const id = a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  const s = a.secret_material;
  return {
    fp: id.fingerprint,
    pub: id.public_key,
    kem: id.pq_kem_public_key,
    sig: id.pq_sig_public_key,
    signer: { privateKeyArmored: s.classicalPrivateKey, passphrase: s.classicalKpass, pqSigningSecret: s.mldsa87Secret },
  };
}
type Person = Awaited<ReturnType<typeof mint>>;
let giver: Person, joiner: Person, otherGiver: Person, meet: MeetBlock, otherGiverMeet: MeetBlock, otherGiverSameKeysMeet: MeetBlock, sameGiverOtherKeysMeet: MeetBlock, answer: MeetAnswer, sender: MeetAnswerSender;

class MemoryStore implements MeetAnswerWaitingStore {
  rows = new Map<string, MeetAnswerWaitingRecord>();
  events: string[] = [];
  failList = false;
  key(owner: string, box: string) { return `${owner}:${box}`; }
  async putIfAbsent(owner: string, rec: MeetAnswerWaitingRecord) {
    this.events.push(`put:${rec.box}`);
    const key = this.key(owner, rec.box);
    if (!this.rows.has(key)) this.rows.set(key, { ...rec });
    return this.rows.get(key)!;
  }
  async read(owner: string, box: string) { return this.rows.get(this.key(owner, box)) ?? null; }
  async remove(owner: string, box: string) { this.events.push(`remove:${box}`); this.rows.delete(this.key(owner, box)); }
  async list(owner: string) {
    if (this.failList) throw new Error('list unreadable');
    return [...this.rows.entries()].filter(([k]) => k.startsWith(`${owner}:`)).map(([, v]) => v);
  }
}

function deps(store: MemoryStore, over: Partial<MeetAnswerDeps> = {}): MeetAnswerDeps {
  return {
    store,
    giverState: async () => 'sendable',
    fetchImpl: async () => new Response('{}', { status: 200 }),
    relayBase: '/test-relay',
    now: () => 1_700_000_000_000,
    ...over,
  };
}
const target = () => ({ meet, code: CODE, relayOrigin: ORIGIN, ts: '2026-12-25T05:00:00.000Z' });
const targetFor = (m: MeetBlock) => ({ ...target(), meet: m });
const bodies = (calls: RequestInit[]) => calls.map((c) => JSON.parse(String(c.body)).blob as string);

before(async () => {
  [giver, joiner, otherGiver] = await Promise.all([mint(), mint(), mint()]);
  const keys = deriveMeetingKeys(newMeetingRoot());
  meet = await buildMeetBlock({ giverFingerprint: giver.fp, keys, relayOrigin: ORIGIN, expires: 1_800_000_000_000 }, giver.signer);
  const otherKeys = deriveMeetingKeys(newMeetingRoot());
  otherGiverMeet = await buildMeetBlock({ giverFingerprint: otherGiver.fp, keys: { ...otherKeys, box: meet.box }, relayOrigin: ORIGIN, expires: meet.expires }, otherGiver.signer);
  otherGiverSameKeysMeet = await buildMeetBlock({ giverFingerprint: otherGiver.fp, keys, relayOrigin: ORIGIN, expires: meet.expires }, otherGiver.signer);
  const sameGiverOtherKeys = deriveMeetingKeys(newMeetingRoot());
  sameGiverOtherKeysMeet = await buildMeetBlock({ giverFingerprint: giver.fp, keys: { ...sameGiverOtherKeys, box: meet.box }, relayOrigin: ORIGIN, expires: meet.expires }, giver.signer);
  sender = {
    fingerprint: joiner.fp,
    epoch: 0,
    publicKeyArmored: joiner.pub,
    displayName: 'Ada',
    privateKeyArmored: joiner.signer.privateKeyArmored,
    passphrase: joiner.signer.passphrase,
    pqKemPublicKey: joiner.kem,
    pqSigPublicKey: joiner.sig,
    pqSigningSecret: joiner.signer.pqSigningSecret,
  };
  answer = await buildMeetAnswer({
    joinerFp: joiner.fp,
    joinerEpoch: 0,
    joinerPubKeyArmored: joiner.pub,
    joinerName: 'Ada',
    inviteNonce: CODE,
    ts: '2026-12-25T05:00:00.000Z',
    joinerPqKemPublicKey: joiner.kem,
    joinerPqSigPublicKey: joiner.sig,
    meet,
    relayOrigin: ORIGIN,
  }, joiner.signer);
});

test('the deposited text is a v2 package: no mailbox_fp and asV2EnvelopePackage accepts it', async () => {
  const text = await sealMeetAnswerV2(answer, meet);
  const parsed = JSON.parse(text) as Record<string, unknown>;
  assert.equal(parsed.v, 2);
  assert.equal('mailbox_fp' in parsed, false);
  assert.ok(asV2EnvelopePackage(text));
  assert.match(text, /"epk"/);
  assert.match(text, /"kem_ct"/);
});

test('success: the sealed waiting record exists before the first POST, the exact bytes are posted, and 2xx deletes it', async () => {
  const store = new MemoryStore();
  const order: string[] = [];
  const calls: RequestInit[] = [];
  const d = deps(store, {
    fetchImpl: async (_url, init) => {
      order.push(`fetch-has-record:${(await store.read(joiner.fp, meet.box)) !== null}`);
      calls.push(init ?? {});
      return new Response('{}', { status: 200 });
    },
  });
  const r = await sendMeetAnswer(sender, target(), d);
  assert.deepEqual(r, { state: 'sent', status: 200, recordKept: false });
  assert.equal(order[0], 'fetch-has-record:true');
  assert.equal(calls.length, 1);
  assert.equal(await store.read(joiner.fp, meet.box), null);
  const blob = JSON.parse(String(calls[0].body)).blob;
  assert.ok(asV2EnvelopePackage(blob));
  assert.equal('mailbox_fp' in JSON.parse(blob), false);
});

test('a foreign relay origin fails before any write or POST', async () => {
  const store = new MemoryStore();
  let posts = 0;
  const r = await sendMeetAnswer(sender, { ...target(), relayOrigin: 'https://other.example' }, deps(store, { fetchImpl: async () => { posts += 1; return new Response('{}', { status: 200 }); } }));
  assert.deepEqual(r, { state: 'failed', status: 'other-server', recordKept: false });
  assert.equal(posts, 0);
  assert.deepEqual(await store.list(joiner.fp), []);
});

test('network failure keeps the record; a later event posts the SAME bytes byte-for-byte and success deletes it', async () => {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  let n = 0;
  const d = deps(store, {
    fetchImpl: async (_url, init) => {
      calls.push(init ?? {});
      n += 1;
      if (n === 1) throw new Error('offline');
      return new Response('{}', { status: 200 });
    },
  });
  const first = await sendMeetAnswer(sender, target(), d);
  assert.equal(first.state, 'waiting');
  assert.equal(first.status, 'network-error');
  assert.equal(first.recordKept, true);
  const rec = await store.read(joiner.fp, meet.box);
  assert.ok(rec);
  const second = await sendWaitingMeetAnswers(joiner.fp, d);
  assert.equal(second.sent, 1);
  assert.equal(calls.length, 2);
  assert.equal(bodies(calls)[0], bodies(calls)[1]);
  assert.equal(bodies(calls)[0], rec.sealed);
  assert.equal(await store.read(joiner.fp, meet.box), null);
});

test('T23 two failed POSTs then a success are three posts of the same bytes, with none after', async () => {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  let n = 0;
  const d = deps(store, {
    fetchImpl: async (_url, init) => {
      calls.push(init ?? {});
      n += 1;
      if (n <= 2) throw new Error(`offline ${n}`);
      return new Response('{}', { status: 200 });
    },
  });
  assert.equal((await sendMeetAnswer(sender, target(), d)).state, 'waiting');
  const storedBytes = (await store.read(joiner.fp, meet.box))?.sealed;
  assert.equal((await sendWaitingMeetAnswers(joiner.fp, d)).waiting, 1);
  assert.equal((await sendWaitingMeetAnswers(joiner.fp, d)).sent, 1);
  assert.equal(calls.length, 3);
  assert.ok(storedBytes);
  for (const body of bodies(calls)) assert.equal(body, storedBytes, 'every POST is the stored bytes byte-for-byte');
  assert.equal((await sendWaitingMeetAnswers(joiner.fp, d)).sent, 0);
  assert.equal(calls.length, 3, 'no POST after the 2xx deleted the record');
});

test('T23 a giver blocked or removed in between gets no resend, and the record is gone', async () => {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  let blocked = false;
  const d = deps(store, {
    giverState: async () => blocked ? 'blocked-or-removed' : 'sendable',
    fetchImpl: async (_url, init) => { calls.push(init ?? {}); throw new Error('offline'); },
  });
  assert.equal((await sendMeetAnswer(sender, target(), d)).state, 'waiting');
  assert.equal(calls.length, 1);
  blocked = true;
  const r = await sendWaitingMeetAnswers(joiner.fp, d);
  assert.equal(r.withheld, 1);
  assert.equal(calls.length, 1, 'no POST after the fresh book read');
  assert.equal(await store.read(joiner.fp, meet.box), null);
});

test('opening the invite again reuses the waiting answer rather than making a second one', async () => {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  const fail = deps(store, { fetchImpl: async (_url, init) => { calls.push(init ?? {}); throw new Error('offline'); } });
  await sendMeetAnswer(sender, target(), fail);
  const held = bodies(calls)[0];
  const again = await sendMeetAnswer(sender, target(), deps(store, { fetchImpl: async (_url, init) => { calls.push(init ?? {}); return new Response('{}', { status: 200 }); } }));
  assert.equal(again.state, 'sent');
  assert.equal(calls.length, 2);
  assert.equal(bodies(calls)[1], held);
});

async function mismatchLeavesFirstRecord(firstMeet: MeetBlock, secondMeet: MeetBlock): Promise<void> {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  const offline = deps(store, { fetchImpl: async (_url, init) => { calls.push(init ?? {}); throw new Error('offline'); } });
  const first = await sendMeetAnswer(sender, targetFor(firstMeet), offline);
  assert.equal(first.state, 'waiting');
  assert.equal(calls.length, 1);
  const held = await store.read(joiner.fp, firstMeet.box);
  assert.ok(held);

  const online = deps(store, { fetchImpl: async (_url, init) => { calls.push(init ?? {}); return new Response('{}', { status: 200 }); } });
  const second = await sendMeetAnswer(sender, targetFor(secondMeet), online);
  assert.deepEqual(second, { state: 'failed', status: 'mailbox-invite-mismatch', recordKept: true });
  assert.equal(calls.length, 1, 'the mismatched invite makes no POST');
  assert.equal((await store.read(joiner.fp, firstMeet.box))?.sealed, held?.sealed, 'the first record is left byte-for-byte as it was');
}

test("R2-1-OTHER-FIRST another giver's waiting answer on one mailbox is not sent for the real giver's invite", async () => {
  await mismatchLeavesFirstRecord(otherGiverMeet, meet);
});

test("R2-1-REAL-FIRST the real giver's waiting answer on one mailbox is not sent for another giver's invite", async () => {
  await mismatchLeavesFirstRecord(meet, otherGiverMeet);
});

test("R2-1-SAME-GIVER one giver's second invite on one mailbox with different one-time keys is not sent from the first record", async () => {
  await mismatchLeavesFirstRecord(meet, sameGiverOtherKeysMeet);
});

test('R2-1-GIVER-BINDING the same one-time keys under another giver still do not authorize the waiting record', async () => {
  await mismatchLeavesFirstRecord(meet, otherGiverSameKeysMeet);
});

test('expiry deletes the waiting record before any resend POST', async () => {
  const store = new MemoryStore();
  const rec = { v: 1 as const, giver: giver.fp, box: meet.box, sealed: await sealMeetAnswerV2(answer, meet), key_digest: meetAnswerKeyDigest(meet), expires: 1_600_000_000_000 };
  await store.putIfAbsent(joiner.fp, rec);
  let posts = 0;
  const r = await attemptMeetAnswer(joiner.fp, rec, deps(store, { fetchImpl: async () => { posts += 1; return new Response('{}', { status: 200 }); } }));
  assert.equal(r.state, 'expired');
  assert.equal(posts, 0);
  assert.equal(await store.read(joiner.fp, meet.box), null);
});

for (const state of ['blocked-or-removed', 'unknown'] as const) test(`the fresh book read gates the POST: ${state}`, async () => {
  const store = new MemoryStore();
  const rec = { v: 1 as const, giver: giver.fp, box: meet.box, sealed: await sealMeetAnswerV2(answer, meet), key_digest: meetAnswerKeyDigest(meet), expires: meet.expires };
  await store.putIfAbsent(joiner.fp, rec);
  let posts = 0;
  const r = await attemptMeetAnswer(joiner.fp, rec, deps(store, {
    giverState: async () => state,
    fetchImpl: async () => { posts += 1; return new Response('{}', { status: 200 }); },
  }));
  assert.equal(posts, 0);
  if (state === 'blocked-or-removed') {
    assert.equal(r.state, 'withheld');
    assert.equal(await store.read(joiner.fp, meet.box), null);
  } else {
    assert.equal(r.state, 'waiting');
    assert.equal((await store.read(joiner.fp, meet.box))?.sealed, rec.sealed);
  }
});

test('non-2xx keeps the exact record; the event retry does not reseal', async () => {
  const store = new MemoryStore();
  const calls: RequestInit[] = [];
  const d = deps(store, { fetchImpl: async (_url, init) => { calls.push(init ?? {}); return new Response('no', { status: 500 }); } });
  const r = await sendMeetAnswer(sender, target(), d);
  assert.deepEqual(r, { state: 'waiting', status: 500, recordKept: true });
  await sendWaitingMeetAnswers(joiner.fp, d);
  assert.equal(calls.length, 2);
  assert.equal(bodies(calls)[0], bodies(calls)[1]);
});

test('the real ML-DSA secret is required; the ordinary send path is not accepted', async () => {
  assert.equal(pqSigningSecretForMeetAnswer({ signing: { secretKey: Buffer.from(joiner.signer.pqSigningSecret).toString('base64') } }).length, 4896);
  assert.throws(() => pqSigningSecretForMeetAnswer({ signing: {} }), /nothing was signed/);
  const store = new MemoryStore();
  const bad = { ...sender, pqSigningSecret: new Uint8Array(0) };
  const r = await sendMeetAnswer(bad, target(), deps(store));
  assert.equal(r.state, 'failed');
  assert.equal(r.status, 'encrypt-failed');
  assert.equal(await store.read(joiner.fp, meet.box), null);
});

test('the event is fail-soft when the waiting list cannot be read', async () => {
  const store = new MemoryStore();
  store.failList = true;
  assert.deepEqual(await sendWaitingMeetAnswers(joiner.fp, deps(store)), { sent: 0, waiting: 0, expired: 0, withheld: 0 });
});

test('production seams never fall back to the giver mailbox or reimplement the v2 frame', () => {
  const src = readFileSync(new URL('./send-meet-answer.ts', import.meta.url), 'utf8');
  assert.ok(src.includes('sealToMailbox'));
  assert.ok(src.includes('asV2EnvelopePackage'));
  assert.doesNotMatch(src, /pqSigningSecretForSend/);
  assert.doesNotMatch(src, /deviceMailbox|device_mailbox|mailboxFor|deriveMailbox/);
  assert.doesNotMatch(src, /sealForV2Box\(/);
});
