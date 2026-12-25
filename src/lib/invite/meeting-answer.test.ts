import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { before, test } from 'node:test';
import { deriveMailboxFp, openMailboxEnvelope, sealToMailbox, type MailboxEnvelopePackage, type MailboxSecretKeys } from '@/lib/crypto/mailbox-envelope';
import { uint8ToBase64 } from '@/lib/crypto/pq';
import { signWithEnvelope } from '@/lib/crypto/sign-envelope';
import { DOMAIN_JOINER_RESPONSE } from '@/lib/format/envelope';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import { pqSigningSecretForSend } from '@/lib/identity/pq-signing-secret';
import { DISPLAY_NAME_MAX_LEN } from '@/lib/trust/contact-update';
import { JOINER_PAD_FLOOR, type JoinerCarriedPass } from '@/lib/trust/joiner-response';
import { buildMeetBlock, deriveMeetingKeys, newMeetingRoot, parseInvitePackage, type MeetBlock, type MeetingKeys } from './meeting';
import { buildMeetAnswer, meetAnswerSigningInput, openMeetAnswer, parseMeetAnswer, sealMeetAnswer, verifyMeetAnswer, type MeetAnswer } from './meeting-answer';

const CODE = 'M7aXyz';
const ORIGIN = 'https://relay.example';
const SET: JoinerCarriedPass = { pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq: 4_294_967_295, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) };

async function mint() {
  const a = await mintHeadlessAgent({ throwaway: true });
  const id = a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  const s = a.secret_material;
  return { fp: id.fingerprint, pub: id.public_key, kem: id.pq_kem_public_key, sig: id.pq_sig_public_key, signer: { privateKeyArmored: s.classicalPrivateKey, passphrase: s.classicalKpass, pqSigningSecret: s.mldsa87Secret } };
}
type Person = Awaited<ReturnType<typeof mint>>;
let giver: Person, joiner: Person, keys: MeetingKeys, meet: MeetBlock, answer: MeetAnswer;

const invite = async (root: Uint8Array, origin = ORIGIN) =>
  buildMeetBlock({ giverFingerprint: giver.fp, keys: deriveMeetingKeys(root), relayOrigin: origin, expires: 1_800_000_000_000 }, giver.signer);
type Over = Partial<{ name: string; origin: string; set: JoinerCarriedPass; pin: string; meet: MeetBlock; from: Person }>;
const args = (o: Over = {}) => {
  const p = o.from ?? joiner;
  return {
    joinerFp: p.fp, joinerEpoch: 0, joinerPubKeyArmored: p.pub, joinerName: o.name ?? 'Ada', inviteNonce: CODE, ts: '2026-12-25T05:00:00.000Z',
    joinerPqKemPublicKey: p.kem, joinerPqSigPublicKey: p.sig, meet: o.meet ?? meet, relayOrigin: o.origin ?? ORIGIN,
    ...(o.set ? { carriedPass: o.set } : {}), ...(o.pin ? { joinerNextAuthorityCommitment: o.pin } : {}),
  };
};
const build = (o: Over = {}) => buildMeetAnswer(args(o), (o.from ?? joiner).signer);
const mine = () => ({ giverFingerprint: giver.fp, box: meet.box, relayOrigin: ORIGIN, code: CODE });
const refusal = async (a: MeetAnswer, over = {}) => { const v = await verifyMeetAnswer(a, { ...mine(), ...over }); return 'refused' in v ? v.refused : 'ACCEPTED'; };
const open = (p: MailboxEnvelopePackage, k: MailboxSecretKeys, m: MeetBlock) => openMailboxEnvelope(p, k, deriveMailboxFp(Buffer.from(m.seal_x25519, 'hex'), Buffer.from(m.seal_mlkem1024, 'base64')));
const size = (x: unknown) => new TextEncoder().encode(JSON.stringify(x)).length;

before(async () => {
  [giver, joiner] = await Promise.all([mint(), mint()]);
  const root = newMeetingRoot();
  keys = deriveMeetingKeys(root);
  meet = await invite(root);
  answer = await build({ set: SET, pin: 'e5'.repeat(32) });
});

test('the whole road: sealed to the invite, opened with its keys, verified; the person and the set arrive', async () => {
  const sealed = await sealMeetAnswer(answer, meet, sealToMailbox);
  const opened = await openMeetAnswer(sealed, keys, (p, k) => open(p, k, meet));
  assert.deepEqual(opened, answer);
  const v = await verifyMeetAnswer(opened!, mine());
  assert.ok('joiner' in v);
  assert.equal(v.joiner.fingerprint, joiner.fp);
  assert.equal(uint8ToBase64(v.joiner.pqSigningPublicKey!), joiner.sig);
  assert.equal(uint8ToBase64(v.joiner.pqKemPublicKey!), joiner.kem);
  assert.equal(v.joiner.authorityPin, 'e5'.repeat(32));
  assert.equal(v.joiner.displayName, 'Ada');
  assert.deepEqual(v.joiner.carriedPass, SET);
  const plain = await verifyMeetAnswer(await build(), mine());
  assert.ok('joiner' in plain && !('carriedPass' in plain.joiner), 'no set, and none invented');
});

test('only this invite\'s keys open it', async () => {
  const sealed = await sealMeetAnswer(answer, meet, sealToMailbox);
  assert.equal(await openMeetAnswer(sealed, deriveMeetingKeys(newMeetingRoot()), (p, k) => open(p, k, meet)), null);
});

test('T20 a classical-only answer is refused, and is never made', async () => {
  // What a normal browser identity hands out on the send path: nothing.
  const none = pqSigningSecretForSend({ signing: { secretKey: joiner.signer.pqSigningSecret } } as never) as unknown as Uint8Array;
  await assert.rejects(buildMeetAnswer(args(), { ...joiner.signer, pqSigningSecret: none }), /nothing was signed/);
  const { classical } = await signWithEnvelope('svrnty:meet-answer:v1', meetAnswerSigningInput(answer.envelope), joiner.signer.privateKeyArmored, joiner.signer.passphrase);
  const stripped = { ...answer, signature: { classical } } as unknown as MeetAnswer;
  assert.equal(parseMeetAnswer(JSON.stringify(stripped)), null);
  assert.equal(await refusal(stripped), 'bad-signature');
});

test('T20 an answer for one invite is refused in another\'s mailbox, at another relay, for another code or giver', async () => {
  assert.equal(await refusal(answer), 'ACCEPTED');
  assert.equal(await refusal(answer, { box: deriveMeetingKeys(newMeetingRoot()).box }), 'other-mailbox');
  assert.equal(await refusal(answer, { relayOrigin: 'https://other.example' }), 'other-server');
  assert.equal(await refusal(answer, { code: 'N7aXyz' }), 'other-code');
  assert.equal(await refusal(answer, { giverFingerprint: joiner.fp }), 'other-giver');
  assert.equal(await refusal(await build({ origin: 'https://other.example' })), 'other-server');
});

test('every field is under the signature', async () => {
  const swaps: Record<string, unknown>[] = [
    { joiner_epoch: 1 }, { joiner_display_name: 'Eve' }, { ts: '2026-12-25T05:00:00.001Z' }, { pad: answer.envelope.pad + '0' }, { pair_key: 'ff'.repeat(32) },
    { joiner_gate_pass: 'ff'.repeat(32) }, { joiner_pass_id: 'ff'.repeat(16) }, { joiner_pass_seq: 1 }, { joiner_mailbox_id: 'mbx2_' + 'ff'.repeat(32) }, { joiner_next_authority_commitment: 'ff'.repeat(32) },
  ];
  for (const s of swaps) {
    const a = parseMeetAnswer(JSON.stringify({ ...answer, envelope: { ...answer.envelope, ...s } }));
    assert.ok(a, `${Object.keys(s)} is still well formed`);
    assert.equal(await refusal(a), 'bad-signature', String(Object.keys(s)));
  }
  // The four fields the checks before the signature read: move the invite along with the field, so only the signature is left to refuse.
  const box = deriveMeetingKeys(newMeetingRoot()).box;
  for (const [field, over] of [
    [{ meeting_box: box }, { box }], [{ relay_origin: 'https://other.example' }, { relayOrigin: 'https://other.example' }],
    [{ invite_nonce: 'N7aXyz' }, { code: 'N7aXyz' }], [{ giver_fingerprint: joiner.fp }, { giverFingerprint: joiner.fp }],
  ] as const) assert.equal(await refusal({ ...answer, envelope: { ...answer.envelope, ...field } }, over), 'bad-signature', String(Object.keys(field)));
});

test('another person\'s name, keys or signature does not pass, nor does an answer signed for the old road', async () => {
  const e = answer.envelope;
  assert.equal(await refusal({ ...answer, envelope: { ...e, joiner_fingerprint: giver.fp } }), 'keys-do-not-match');
  assert.equal(await refusal({ ...answer, envelope: { ...e, joiner_pq_sig_public_key: giver.sig } }), 'keys-do-not-match');
  const other = await build({ from: giver });
  assert.equal(await refusal({ ...answer, signature: other.signature }), 'bad-signature');
  assert.equal(await refusal({ ...answer, signature: { ...answer.signature, pq_signature: other.signature.pq_signature } }), 'bad-signature');
  assert.equal(await refusal({ ...answer, signature: { ...answer.signature, classical: other.signature.classical } }), 'bad-signature');
  const old = await signWithEnvelope(DOMAIN_JOINER_RESPONSE, meetAnswerSigningInput(e), joiner.signer.privateKeyArmored, joiner.signer.passphrase, joiner.signer.pqSigningSecret);
  assert.equal(await refusal({ ...answer, signature: old as MeetAnswer['signature'] }), 'bad-signature');
});

test('T15 one size, with both new fields at their longest, with and without a set', async () => {
  const longest = 'https://' + 'a'.repeat(63) + '.' + 'b'.repeat(56);
  assert.equal(longest.length, 128);
  const far = await invite(newMeetingRoot(), longest);
  for (const name of ['Ada', '\u4e2d'.repeat(DISPLAY_NAME_MAX_LEN), '"'.repeat(DISPLAY_NAME_MAX_LEN)]) {
    for (const set of [undefined, SET]) {
      for (const o of [{}, { origin: longest, meet: far, pin: 'e5'.repeat(32) }]) {
        assert.equal(size((await build({ name, set, ...o })).envelope), JOINER_PAD_FLOOR);
      }
    }
  }
});

test('an invite with a real card and a block signed twice fits in a link: 16 KB of the relay\'s 64 KB stay free for a fuller card', async () => {
  const a = await mintHeadlessAgent({ throwaway: true });
  const text = JSON.stringify({ type: 'svrnty-invite-v1', card: a.introduction.card, meet });
  assert.ok(parseInvitePackage(text));
  const uploaded = Math.ceil((new TextEncoder().encode(text).length + 12 + 16) / 3) * 4; // createRelay: iv + sealed text + tag, in base64
  assert.ok(uploaded < 48 * 1024, `${uploaded} characters`);
});

test('the parser takes the exact answer and nothing else', () => {
  const env = (o: Record<string, unknown>, drop?: string) => { const e: Record<string, unknown> = { ...answer.envelope, ...o }; if (drop) delete e[drop]; return JSON.stringify({ ...answer, envelope: e }); };
  const bad: [string, string][] = [
    ['not JSON', '{'], ['null', 'null'], ['an old answer', JSON.stringify({ envelope: answer.envelope, signature: answer.signature })],
    ['another type', JSON.stringify({ ...answer, type: 'svrnty-meet-answer-v2' })], ['an extra field', JSON.stringify({ ...answer, x: 1 })],
    ['an unknown envelope field', env({ x: 1 })], ['four of the five set fields', env({}, 'pair_key')],
    ...['joiner_pq_sig_public_key', 'joiner_pq_kem_public_key', 'meeting_box', 'relay_origin', 'pad', 'invite_nonce'].map((k): [string, string] => [`no ${k}`, env({}, k)]),
    ['a v1 mailbox', env({ meeting_box: 'mbx_' + 'a'.repeat(64) })], ['an origin with a path', env({ relay_origin: ORIGIN + '/x' })], ['a message in the pad', env({ pad: '0hello' })],
    ['an empty half', JSON.stringify({ ...answer, signature: { ...answer.signature, pq_signature: '' } })],
    ['a third half', JSON.stringify({ ...answer, signature: { ...answer.signature, x: 'y' } })],
  ];
  assert.ok(parseMeetAnswer(JSON.stringify(answer)));
  for (const [what, text] of bad) assert.equal(parseMeetAnswer(text), null, what);
});

test('an answer the giver would drop is not signed', async () => {
  await assert.rejects(build({ origin: ORIGIN + '/' }), /nothing was signed/);
  await assert.rejects(buildMeetAnswer({ ...args(), inviteNonce: 'not a code' }, joiner.signer), /nothing was signed/);
  await assert.rejects(buildMeetAnswer({ ...args(), joinerPqSigPublicKey: undefined }, joiner.signer), /nothing was signed/);
});

test('known answer: the bytes both halves sign', () => {
  const bytes = meetAnswerSigningInput({
    joiner_fingerprint: 'f', joiner_epoch: 0, joiner_public_key: 'k', joiner_pq_sig_public_key: 's', joiner_pq_kem_public_key: 'e', joiner_display_name: 'n',
    giver_fingerprint: 'g', invite_nonce: 'c', ts: 't', meeting_box: 'b', relay_origin: 'o', pad: '00',
  });
  assert.equal(bytes, '{"giver_fingerprint":"g","invite_nonce":"c","joiner_display_name":"n","joiner_epoch":0,"joiner_fingerprint":"f","joiner_pq_kem_public_key":"e",'
    + '"joiner_pq_sig_public_key":"s","joiner_public_key":"k","meeting_box":"b","pad":"00","relay_origin":"o","ts":"t"}');
});

test('T17 no way to acknowledge from here, and the root takes no input', () => {
  assert.equal(newMeetingRoot.length, 0);
  for (const f of ['meeting.ts', 'meeting-answer.ts']) {
    const code = readFileSync(new URL(f, import.meta.url), 'utf8').replace(/\/\/.*|\/\*[\s\S]*?\*\//g, '');
    assert.doesNotMatch(code, /signOwnerOp|signMailboxOp|['"]ack['"]|fetch\(|pqSigningSecretForSend/, f);
  }
});
