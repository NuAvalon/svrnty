// src/lib/sync/mailbox-v2-seal.test.ts
// The v2 seal with no stable field: a v2 letter is the v1 package minus mailbox_fp, labelled v: 2. It is read ONLY through the gate, and opened with the owner's OWN
// mailbox_fp put back; a letter that carries one is refused, never overwritten. Every v1 reader keeps refusing the v2 shape. Nothing here sends v2.
// Run: npx tsx --test src/lib/sync/mailbox-v2-seal.test.ts   (S0_MEASURE=1 adds the time per opening)

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { NoteWireV0 } from '@/lib/messaging/types';
import { sealForV2Box, sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { openMailboxEnvelope, type MailboxEnvelopePackage } from '@/lib/crypto/mailbox-envelope';
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { deriveMailboxIdV2, generateMailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { asMailboxEnvelopePackage, asV2EnvelopePackage, asGatedEnvelopePackage, restoreV1, type MailboxEnvelopePackageV2 } from './hybrid-dual-read';
import { _createGateSessionWithClockForTests, createGateReplayStore, type GateSession } from './mailbox-v2-transport';
import { openHybridForCycle, buildNoteSeam, toConsumeV2 } from './live-book-poll';
import { createAttributionBook } from './attribution-book';
import { consumeInboundContactUpdates, type ConsumeDeps, type ConsumeV2Verdict } from './consume-mailbox';

const MBX = deriveMailboxIdV2(generateMailboxAuthKeypair());
const CFG = { epochMs: 1000, envelopeTtlMs: 3000 };
const EPOCH = 100;
const CLOCK = () => EPOCH * 1000 + 500;
const enc = new TextEncoder();
const noteWire = (id: string): NoteWireV0 => ({ type: NOTE_WIRE_TYPE, note_id: id, thread_id: 't1', from_fingerprint: 'BOBFP', sent_at: '2026-12-26T00:00:00.000Z', body: 'hello', participant_kind: 'human' });

let alice: HybridRecipient;
let bob: HybridRecipient;
const pass = randomBytes(32);
const passId = randomBytes(16);
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
});
const ownerOf = (r: HybridRecipient) => ({ fingerprint: r.fingerprint, publicKeyArmored: r.publicKeyArmored, privateKeyArmored: r.privateKeyArmored, passphrase: r.passphrase });

/** A gate frame around a note body, as a sender holding the pass makes it. */
const framed = (id: string): Uint8Array => buildGatedPlaintext(pass, passId, MBX, EPOCH, randomBytes(16), enc.encode(JSON.stringify(noteWire(id))));
/** A REAL gate session at a fixed clock whose book holds the pass (or none). */
const session = (book = [{ passId: bytesToHex(passId), pass }]): GateSession =>
  _createGateSessionWithClockForTests({ mailboxId: MBX, config: CFG, book: async () => book, dedupe: createGateReplayStore() }, CLOCK);
const v2Letter = async (to: HybridRecipient, id: string): Promise<string> => sealForV2Box(framed(id), to.publicKeyArmored, to.pqKemPublicKey);
const withField = (blob: string, k: string, val: unknown): string => JSON.stringify({ ...JSON.parse(blob), [k]: val });

// ---- condition 1: v2 = v1 minus mailbox_fp, nothing else ----

test('S0-1 the v2 seal drops mailbox_fp and nothing else: its fields are v1\'s minus mailbox_fp, labelled 2; a v1 package minus the field, put back with the recipient\'s fp, is byte-equal to it and opens to the same plaintext', async () => {
  const body = enc.encode('the same bytes');
  const v1 = JSON.parse(await sealLivingBookHybrid(body, alice.publicKeyArmored, alice.pqKemPublicKey)) as MailboxEnvelopePackage;
  const v2 = JSON.parse(await sealForV2Box(body, alice.publicKeyArmored, alice.pqKemPublicKey)) as Record<string, unknown>;
  assert.equal(v2.v, 2);
  assert.equal('mailbox_fp' in v2, false, 'no mailbox_fp on a v2 wire');
  assert.deepEqual(Object.keys(v2).sort(), Object.keys(v1).filter((k) => k !== 'mailbox_fp').sort(), 'exactly v1\'s fields minus mailbox_fp');
  assert.equal(v2.alg, v1.alg);
  // the v1 package minus the field, labelled 2, comes back byte-equal when the recipient puts its own fp back
  const { mailbox_fp, ...rest } = v1;
  assert.equal(mailbox_fp, alice.hybrid.myFp, 'v1 carries the recipient mailbox fp');
  const stripped: MailboxEnvelopePackageV2 = { ...rest, v: 2 };
  const back = restoreV1(stripped, alice.hybrid.myFp)!;
  for (const k of Object.keys(v1) as (keyof MailboxEnvelopePackage)[]) assert.equal(back[k], v1[k], `field ${k} byte-equal`);
  assert.deepEqual(await openMailboxEnvelope(back, alice.hybrid.secrets, alice.hybrid.myFp), body);
  assert.deepEqual(await openMailboxEnvelope(restoreV1(v2 as unknown as MailboxEnvelopePackageV2, alice.hybrid.myFp)!, alice.hybrid.secrets, alice.hybrid.myFp), body, 'the v2 seal opens the same way');
});

// ---- the shape checks ----

test('S0-2 shape: every v1 reader (asMailboxEnvelopePackage) refuses a v2 letter; the v2 check takes it only WITHOUT mailbox_fp (any value, the right one too, is refused); the gated check takes v1 and v2', async () => {
  const v2 = await v2Letter(alice, 'n-shape');
  const v1 = await sealLivingBookHybrid(enc.encode('x'), alice.publicKeyArmored, alice.pqKemPublicKey);
  assert.equal(asMailboxEnvelopePackage(v2), null, 'a v1 reader refuses the v2 shape');
  assert.notEqual(asV2EnvelopePackage(v2), null);
  assert.notEqual(asGatedEnvelopePackage(v2), null);
  assert.notEqual(asGatedEnvelopePackage(v1), null, 'the gated check still takes v1');
  assert.equal(asV2EnvelopePackage(v1), null, 'a v1 package is not v2');
  for (const val of [alice.hybrid.myFp, bob.hybrid.myFp, '', null, 7]) {
    assert.equal(asV2EnvelopePackage(withField(v2, 'mailbox_fp', val)), null, `carried mailbox_fp ${JSON.stringify(val)}: refused`);
    assert.equal(asGatedEnvelopePackage(withField(v2, 'mailbox_fp', val)), null, `carried mailbox_fp ${JSON.stringify(val)}: refused by the gated check too`);
  }
  for (const v of ['2', 3, 0, null]) assert.equal(asGatedEnvelopePackage(withField(v2, 'v', v)), null, `v ${JSON.stringify(v)}: refused`);
  for (const k of ['epk', 'kem_ct', 'nonce', 'ct']) {
    const o = JSON.parse(v2) as Record<string, unknown>;
    delete o[k];
    assert.equal(asGatedEnvelopePackage(JSON.stringify(o)), null, `missing ${k}: refused`);
  }
});

test('S0-3 restoreV1 puts back v: 1 and the GIVEN fp; a package that carries mailbox_fp is refused (null), never overwritten', () => {
  const p: MailboxEnvelopePackageV2 = { v: 2, alg: 'a', epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' };
  assert.deepEqual(restoreV1(p, 'ff'.repeat(32)), { v: 1, alg: 'a', epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c', mailbox_fp: 'ff'.repeat(32) });
  const carried = { ...p, mailbox_fp: 'aa'.repeat(32) } as unknown as MailboxEnvelopePackageV2;
  assert.equal(restoreV1(carried, 'ff'.repeat(32)), null);
});

// ---- the opener: through the gate only, own fp put back ----

test('S0-4 a v2 letter through a REAL gate session and the REAL note seam: accepted (the owner\'s fp put back), the pass that cleared it is named; the SAME seam without a gate refuses it and derives no key', async () => {
  const blob = await v2Letter(alice, 'n-open');
  const s = session();
  const gated = buildNoteSeam(ownerOf(alice), undefined, alice.hybrid, undefined, undefined, undefined, s);
  assert.equal((await gated.verify(blob))?.note_id, 'n-open');
  assert.deepEqual(s.verdictOf(blob), { kind: 'accepted' });
  assert.equal(s.passOf(blob), bytesToHex(passId));
  let derived = 0;
  const plain = buildNoteSeam(ownerOf(alice), undefined, async () => { derived++; return alice.hybrid; });
  assert.equal(await plain.verify(blob), null, 'no gate: a v2 letter is not read');
  assert.equal(derived, 0, 'no gate: no key was even derived for it');
});

test('S0-5 openHybridForCycle itself: a v2 package with no gate opens nothing; a v2 package that carries mailbox_fp opens nothing even through a gate (not overwritten); control: the same letter without it opens', async () => {
  const pkg = JSON.parse(await v2Letter(alice, 'n-direct')) as MailboxEnvelopePackageV2;
  const through: GateSession = { ...session(), wrap: (open) => open }; // no policy, so only the opener decides
  assert.equal(await openHybridForCycle({}, alice.hybrid)(pkg), null, 'no gate');
  assert.notEqual(await openHybridForCycle({}, alice.hybrid, through)(pkg), null, 'control: through a gate it opens');
  const carried = { ...pkg, mailbox_fp: alice.hybrid.myFp } as unknown as MailboxEnvelopePackageV2;
  assert.equal(await openHybridForCycle({}, alice.hybrid, through)(carried), null, 'carried fp (even the right one): refused');
});

// ---- condition 2: another mailbox fails at the tag; relabelling both ways ----

test('S0-6 a v2 letter for another mailbox fails at the GCM tag, whichever fp is put back: alice cannot open bob\'s letter with her fp or with bob\'s; control: bob opens it', async () => {
  const pkg = JSON.parse(await v2Letter(bob, 'n-bob')) as MailboxEnvelopePackageV2;
  assert.equal(await openMailboxEnvelope(restoreV1(pkg, alice.hybrid.myFp)!, alice.hybrid.secrets, alice.hybrid.myFp), null, 'her own fp: the key and the AAD differ');
  assert.equal(await openMailboxEnvelope(restoreV1(pkg, bob.hybrid.myFp)!, alice.hybrid.secrets, bob.hybrid.myFp), null, 'bob\'s fp with her secrets: the tag fails');
  assert.notEqual(await openMailboxEnvelope(restoreV1(pkg, bob.hybrid.myFp)!, bob.hybrid.secrets, bob.hybrid.myFp), null, 'control');
  const s = session();
  const gated = buildNoteSeam(ownerOf(alice), undefined, alice.hybrid, undefined, undefined, undefined, s);
  assert.equal(await gated.verify(JSON.stringify(pkg)), null);
  assert.deepEqual(s.verdictOf(JSON.stringify(pkg)), { kind: 'policy', reason: 'not-opened' });
});

test('S0-7 RELABEL (a): a v2 letter given v: 1 and the right mailbox_fp, into the v2 mailbox, is decided by the GATE as any v1 letter is: cleared with the pass in the book, refused without it', async () => {
  const relabelled = withField(withField(await v2Letter(alice, 'n-rel-a'), 'v', 1), 'mailbox_fp', alice.hybrid.myFp);
  assert.equal(asV2EnvelopePackage(relabelled), null);
  const withPass = session();
  assert.equal((await buildNoteSeam(ownerOf(alice), undefined, alice.hybrid, undefined, undefined, undefined, withPass).verify(relabelled))?.note_id, 'n-rel-a');
  assert.deepEqual(withPass.verdictOf(relabelled), { kind: 'accepted' });
  const noPass = session([]);
  assert.equal(await buildNoteSeam(ownerOf(alice), undefined, alice.hybrid, undefined, undefined, undefined, noPass).verify(relabelled), null);
  const v = noPass.verdictOf(relabelled);
  assert.equal(v?.kind, 'policy', 'the gate refused it');
});

test('S0-8 RELABEL (b): the same relabelled letter put into the v1 mailbox opens as hybrid, but nothing is ACCEPTED from it: the body is a gate frame, which no v1 parser reads', async () => {
  const relabelled = withField(withField(await v2Letter(alice, 'n-rel-b'), 'v', 1), 'mailbox_fp', alice.hybrid.myFp);
  assert.notEqual(await openMailboxEnvelope(JSON.parse(relabelled), alice.hybrid.secrets, alice.hybrid.myFp), null, 'it does open: the refusal below is the parser, not the crypto');
  const v1Seam = buildNoteSeam(ownerOf(alice), undefined, alice.hybrid);
  assert.equal(await v1Seam.verify(relabelled), null);
  // control: the same note without the frame IS read by that seam
  const plainNote = await sealLivingBookHybrid(enc.encode(JSON.stringify(noteWire('n-rel-b'))), alice.publicKeyArmored, alice.pqKemPublicKey);
  assert.equal((await v1Seam.verify(plainNote))?.note_id, 'n-rel-b');
});

// ---- condition 3: exactly one key set ----

test('S0-9 ONE key set: alice\'s gated cycle with her letter, bob\'s letter and a second of hers derives her key once per opening (3 for 3 letters) and never anyone else\'s; bob\'s letter is not opened', async () => {
  const letters = [await v2Letter(alice, 'n-k1'), await v2Letter(bob, 'n-k2'), await v2Letter(alice, 'n-k3')];
  let resolved = 0;
  const s = session();
  const seam = buildNoteSeam(ownerOf(alice), undefined, async () => { resolved++; return alice.hybrid; }, undefined, undefined, undefined, s);
  const got = [];
  for (const b of letters) got.push((await seam.verify(b))?.note_id ?? null);
  assert.deepEqual(got, ['n-k1', null, 'n-k3']);
  assert.equal(resolved, 3, 'one key set resolved per opening, exactly');
  assert.deepEqual(letters.map((b) => s.verdictOf(b)?.kind), ['accepted', 'policy', 'accepted']);
});

// ---- the consume loop's own v2 shape checks ----

function consumeDeps(blob: string, verdict: ConsumeV2Verdict | null, extra: Partial<ConsumeDeps> = {}) {
  const acks: string[][] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/queue')) return new Response(JSON.stringify([{ envelope_id: 'id-s0', blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (String(url).includes('/ack')) { const ids = (JSON.parse(String(init?.body ?? '{}')) as { envelope_ids: string[] }).envelope_ids; acks.push(ids); return new Response(JSON.stringify({ deleted: ids.length }), { status: 200 }); }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const s = { ...session(), verdictOf: () => verdict };
  const v2 = toConsumeV2({ mailboxId: MBX, signPoll: async () => ({ 'x-owner-auth-v2': 'p' }), signAck: async () => ({ 'x-owner-auth-v2': 'a' }) }, s, createAttributionBook());
  const deps = { owner: { fingerprint: 'F'.repeat(40), publicKeyArmored: '', privateKeyArmored: 'not a key', passphrase: 'x' }, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', now: () => '2026-12-26T12:00:00.000Z', v2, fetchImpl, ...extra } as unknown as ConsumeDeps;
  return { deps, acks };
}

test('S0-10 consume, v2 cycle: a v2 letter the gate never saw is a LOCAL fault (held, not acked), not "not even a package"; control: a non-package is refused and acked', async () => {
  const blob = await v2Letter(alice, 'n-unseen');
  const a = consumeDeps(blob, null);
  const sa = await consumeInboundContactUpdates(a.deps);
  assert.deepEqual(a.acks, [], 'not acked');
  assert.deepEqual(sa.gateFaults, { unseen: 1 });
  const c = consumeDeps('-----BEGIN PGP MESSAGE-----\nnot a package', null);
  await consumeInboundContactUpdates(c.deps);
  assert.deepEqual(c.acks, [['id-s0']], 'control: a non-package is acked as refused');
});

test('S0-11 consume, v2 cycle, the owner\'s ML-KEM secret not derivable: a v2 letter WAITS (secret-missing, not acked) as a v1 one does', async () => {
  const blob = await v2Letter(alice, 'n-secret');
  const a = consumeDeps(blob, null, { hybridSecretMissing: true } as Partial<ConsumeDeps>);
  const sa = await consumeInboundContactUpdates(a.deps);
  assert.deepEqual(a.acks, []);
  assert.deepEqual(sa.gateFaults, { 'secret-missing': 1 });
});

// ---- cost: one full opening per letter for somebody else (v1 refused those before any crypto) ----

test('S0-12 MEASURE (S0_MEASURE=1 only): time per opening of a v2 letter for another mailbox, the cost every foreign letter now has', { skip: process.env.S0_MEASURE !== '1' }, async () => {
  const N = Number(process.env.S0_MEASURE_N ?? 200);
  const pkgs = await Promise.all(Array.from({ length: N }, async (_, i) => JSON.parse(await v2Letter(bob, `m${i}`)) as MailboxEnvelopePackageV2));
  const open = openHybridForCycle({}, alice.hybrid, { ...session(), wrap: (o) => o });
  for (const p of pkgs.slice(0, 10)) await open(p); // warm-up, not counted
  const ms: number[] = [];
  for (const p of pkgs) {
    const t = performance.now();
    assert.equal(await open(p), null);
    ms.push(performance.now() - t);
  }
  ms.sort((x, y) => x - y);
  const q = (f: number) => ms[Math.min(ms.length - 1, Math.floor(f * ms.length))].toFixed(2);
  console.log(`S0_MEASURE openings=${N} median_ms=${q(0.5)} p90_ms=${q(0.9)} max_ms=${ms[ms.length - 1].toFixed(2)} page48_ms~=${(Number(q(0.5)) * 48).toFixed(0)} box1000_ms~=${(Number(q(0.5)) * 1000).toFixed(0)}`);
});
