// The periodic check (the 14-day digest round) must run: the fill hands the filler its clock, its time and its session as one object,
// and a viewer's own key for the offset is read through its own port, never through the plan reader outside a plan. fake-indexeddb is a
// test double: real-browser behaviour is not measured here.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact,
  issueGatePass, setOutboundGatePass, setPairKey, createKnowClockPorts, createKnowOwedPorts, storeIdentity, isOwnerVerifiedBySession,
  createIdentityHoldPorts, recordFirstIdentity,
} from '@/lib/identity/client-store';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from './know-fill';
import { createKnowFiller, KNOW_DIGEST_ROUND_GAP_MS } from './know-filler';
import { generateKey, readPrivateKey } from 'openpgp';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { extractRawSign } from '@/lib/identity/raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { encodeFirst, readFirst } from '@/lib/identity/identity-chain';
import { planHoldWrite, readHold, readHoldIndex, type HoldRecord } from '@/lib/identity/identity-hold-store';
import { H2, start } from '@/lib/identity/identity-hold-test-kit';

let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const body = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' });
let passes = 0;
async function linkedShown(p: HybridRecipient, pairKey: boolean) {
  await addContact(A(), body(p, 'P') as never);
  await issueGatePass(A(), p.fingerprint);
  const n = (++passes).toString(16).padStart(2, '0');
  await setOutboundGatePass(A(), { peer: p.fingerprint, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
  const r = (await getContactByFingerprint(A(), p.fingerprint))!;
  await updateContact(r.id, { metadata: applyVisibility(r.metadata, true) } as never);
  if (pairKey) assert.equal(await setPairKey(A(), p.fingerprint, '11'.repeat(32)), 'stored');
}
function quietCarrier() {
  const sent: Array<{ peer: string }> = [];
  const carrier: KnowFillCarrier = {
    async send(out) { sent.push(out as { peer: string }); return { seq: BigInt(sent.length) }; },
    onDeliver() {}, onRowReset() {}, onPhoneAcked() {},
  };
  return { carrier, sent };
}
const DAY = 24 * 60 * 60 * 1000;

test('D1 the round runs on the real road: a stored time 15 days back and one viewer with a key: that viewer gets letters and the stored time moves to now', async () => {
  await linkedShown(bob, true);
  // The clock row opens only for an owner this unlock proved: their identity and key stored, then a fresh unlock (know-clock-ports.test).
  await storeIdentity(A(), { name: 'alice' } as never); lockSession(); await initSessionKey('session-pass');
  assert.equal(isOwnerVerifiedBySession(A()), true, 'CONTROL (setup): the session is proved for the owner');
  const T = 100 * DAY;
  const clock = createKnowClockPorts(A());
  assert.equal(await clock.read(), null);
  await clock.write(T - 15 * DAY);
  const { carrier, sent } = quietCarrier();
  const fill = createKnowFill(A(), carrier, { now: () => T, pause: async () => {} });
  assert.ok((await fill.keySets(bob.fingerprint))?.current, 'CONTROL: the viewer has a usable key, so a silence below is the round');
  assert.equal(sent.length, 0, 'CONTROL: nothing went before the look');
  await fill.filler.look();
  assert.ok(sent.some((s) => s.peer === bob.fingerprint), 'the due viewer got letters from the round');
  assert.equal(await createKnowClockPorts(A()).read(), T, 'the round ended and stored its begin');
});

test('D2 no usable key: digestDue THROWS, so the round keeps that window (a false would lose two weeks)', async () => {
  await linkedShown(carol, false);
  const fill = createKnowFill(A(), quietCarrier().carrier, { now: () => 100 * DAY, pause: async () => {} });
  assert.equal(await fill.keySets(carol.fingerprint), null, 'CONTROL: no pair key, so no usable key');
  await assert.rejects(fill.sender.digestDue(carol.fingerprint, { since: 85 * DAY, now: 100 * DAY }));
  await linkedShown(bob, true);
  assert.equal(typeof (await fill.sender.digestDue(bob.fingerprint, { since: 85 * DAY, now: 100 * DAY })), 'boolean', 'CONTROL: with a key it answers');
});

/** One person's keys as the identity chain wants them, and their card (as know-fill.test.ts KF5). */
async function chainKeys() {
  // @ts-expect-error OpenPGP accepts this curve at runtime
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored' });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({ decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey });
  return {
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]),
    secret: { sign: extractRawSign(key).seed, sig: signing.secretKey },
    pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey), pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'Erin', email: '', trust_level: 'unverified' as const },
  };
}
async function writeHold(...records: HoldRecord[]): Promise<void> {
  const ports = createIdentityHoldPorts(A());
  const index = await readHoldIndex(ports.deps);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(ports.deps, r.did, index), record: r });
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, reads)), true);
}

test('D2c an UNSETTLED viewer with a key: digestDue throws (the own-key port goes through the hold guard)', { timeout: 120_000 }, async () => {
  const [daily, root, authority] = await Promise.all([chainKeys(), chainKeys(), chainKeys()]);
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  const did = Buffer.from(parsed.value.did).toString('hex');
  const erin = daily.card.fingerprint;
  await addContact(A(), daily.card as never);
  assert.equal(await recordFirstIdentity(A(), made.value.first, made.value.firstKeys), 'recorded');
  await issueGatePass(A(), erin);
  assert.equal(await setPairKey(A(), erin, '11'.repeat(32)), 'stored');
  const fill = createKnowFill(A(), quietCarrier().carrier, { now: () => 100 * DAY, pause: async () => {} });
  assert.equal(typeof (await fill.sender.digestDue(erin, { since: 85 * DAY, now: 100 * DAY })), 'boolean', 'CONTROL: settled, with a key, it answers');
  await writeHold({ did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
  assert.equal(await fill.unsettled(erin), true, 'CONTROL: now unsettled');
  await assert.rejects(fill.sender.digestDue(erin, { since: 85 * DAY, now: 100 * DAY }), /no usable key/);
});

test('D4 GUARD: the plan reader still refuses outside a plan, for (viewer, viewer) too', async () => {
  await linkedShown(bob, true);
  const fill = createKnowFill(A(), quietCarrier().carrier, { pause: async () => {} });
  assert.ok((await fill.keySets(bob.fingerprint))?.current, 'CONTROL: the person has keys');
  assert.equal(await fill.planKeySets(bob.fingerprint, bob.fingerprint), null, 'no keys from the plan reader without a plan');
});

test('E1 one round is ONE event: with the clock held still, two due viewers cost one book read and no single-person rows read', async () => {
  await linkedShown(bob, true); await linkedShown(carol, true);
  await storeIdentity(A(), { name: 'alice' } as never); lockSession(); await initSessionKey('session-pass');
  assert.equal(isOwnerVerifiedBySession(A()), true, 'CONTROL (setup): the session is proved for the owner');
  { const p = createKnowOwedPorts(A()); const raw = await p.renew(await p.peek()); assert.ok(raw && await p.clear(raw), 'CONTROL (setup): nothing is owed'); }
  const T = 100 * DAY; // held still: the shared read never ages past KNOW_EVENT_READ_MAX_AGE_MS inside this round
  const clock = createKnowClockPorts(A());
  assert.equal(await clock.read(), null, 'CONTROL (setup): no stored time yet'); // a write needs a read before it on the same port
  await clock.write(T - 15 * DAY);
  const reads = { book: 0, rows: 0 };
  const { carrier, sent } = quietCarrier();
  const fill = createKnowFill(A(), carrier, { now: () => T, pause: async () => {}, onRead: (k: string) => { if (k === 'book' || k === 'rows') reads[k as 'book' | 'rows'] += 1; } });
  await fill.filler.look();
  assert.ok(sent.some((s) => s.peer === bob.fingerprint) && sent.some((s) => s.peer === carol.fingerprint), 'CONTROL: both viewers were due and got letters');
  assert.equal(await createKnowClockPorts(A()).read(), T, 'CONTROL: the round ended and stored its begin');
  assert.equal(reads.rows, 0, 'no single-person rows read: "unsettled" comes from the shared read');
  assert.equal(reads.book, 1, 'one book read for the whole round');
});

const B = 'b'.repeat(64); const C = 'c'.repeat(64);
function stubFiller(over: Record<string, unknown>) {
  return createKnowFiller({
    sender: { run: async () => ({ waiting: false }) as never, digestDue: async () => true },
    receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    unlocked: () => true, viewers: async () => [B], latched: async () => false, forgetRow: async () => {}, pause: async () => {},
    ...over,
  } as never);
}

test('D2b GUARD: a viewer whose check threw is asked again next round with the window they missed, and gets exactly one digest', async () => {
  let now = 10 * KNOW_DIGEST_ROUND_GAP_MS; let stored: number | null = now - KNOW_DIGEST_ROUND_GAP_MS; const first = stored;
  let throwing = true; const runs: Array<{ since: number }> = [];
  const f = stubFiller({
    sender: { run: async (_v: string, o?: { digest?: { since: number } }) => { if (o?.digest) runs.push(o.digest); return { waiting: false } as never; }, digestDue: async () => { if (throwing) throw new Error('no usable key'); return true; } },
    digest: { clock: { read: async () => stored, write: async (t: number) => { stored = t; } }, now: () => now, session: () => 1 },
  });
  await f.look();
  assert.deepEqual(runs, [], 'no usable key: no letter');
  throwing = false; now += KNOW_DIGEST_ROUND_GAP_MS;
  await f.look();
  assert.deepEqual(runs, [{ since: first, now }], 'exactly one digest, over the window they missed');
});

test('D3 the clock, the time and the session are one object: a filler given a digest without one of them is refused at build', () => {
  const clock = { read: async () => null, write: async () => {} };
  assert.throws(() => stubFiller({ digest: { clock, session: () => 1 } }), TypeError, 'no now');
  assert.throws(() => stubFiller({ digest: { now: () => 1, session: () => 1 } }), TypeError, 'no clock');
  assert.throws(() => stubFiller({ digest: { clock, now: () => 1 } }), TypeError, 'no session');
  stubFiller({ digest: { clock, now: () => 1, session: () => 1 } });
});

test('D5 a lock and an unlock in the middle of a round: the old round sends nothing more and does not move the stored time', async () => {
  const now = 10 * KNOW_DIGEST_ROUND_GAP_MS; let stored: number | null = now - KNOW_DIGEST_ROUND_GAP_MS; const first = stored;
  let session = 1; const ran: string[] = [];
  const f = stubFiller({
    viewers: async () => [B, C],
    sender: { run: async (v: string) => { ran.push(v); if (v === B) session += 1; return { waiting: false } as never; }, digestDue: async () => true },
    digest: { clock: { read: async () => stored, write: async (t: number) => { stored = t; } }, now: () => now, session: () => session },
  });
  await f.look();
  assert.deepEqual(ran, [B], 'the round stops after the session changed under it');
  assert.equal(stored, first, 'the stored time did not move');
});
