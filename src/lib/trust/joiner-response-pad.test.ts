// src/lib/trust/joiner-response-pad.test.ts
// The joiner's answer is padded INSIDE the signed envelope to ONE length, with or without a carried set (plan v8 M1j:
// a no-root joiner's answer is the same size as one with a set; K and the pass never in the padded answer's length). Real keys, real sealing.
// Run: npx tsx --test src/lib/trust/joiner-response-pad.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import {
  buildJoinerResponse,
  buildJoinerResponseEnvelope,
  encryptJoinerResponseTo,
  signJoinerResponse,
  verifyJoinerResponse,
  JOINER_PAD_FLOOR,
  JOINER_PAD_STEP,
  capJoinerName,
  type BuildJoinerResponseArgs,
  type JoinerCarriedPass,
  type SignedJoinerResponse,
} from './joiner-response';
import { joinerResponseSigningInput, type JoinerResponseEnvelope } from '../format/envelope';
import { deriveOwnerHybridSecrets } from '@/lib/crypto/living-book-receive';
import type { LivingBookHybridSecrets } from '@/lib/crypto/living-book-sleeve';
import { uint8ToBase64 } from '@/lib/crypto/pq';
import { DISPLAY_NAME_MAX_LEN } from './contact-update';

const bytes = (x: string): number => new TextEncoder().encode(x).length;

type Id = { fp: string; pub: string; priv: string; pass: string; kem: string; kemSec: string; sig: string; sigSec: Uint8Array };
async function mint(): Promise<Id> {
  const a = await mintHeadlessAgent({ throwaway: true });
  const id = a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  return { fp: id.fingerprint, pub: id.public_key, priv: a.secret_material.classicalPrivateKey, pass: a.secret_material.classicalKpass, kem: id.pq_kem_public_key, kemSec: uint8ToBase64(a.secret_material.mlkem1024Sec), sig: id.pq_sig_public_key, sigSec: a.secret_material.mldsa87Secret };
}
const CODE = 'M7aXyz';
const set = (seq: number): JoinerCarriedPass => ({ pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) });
let joiner: Id;
let giver: Id;
let giverHybrid: LivingBookHybridSecrets;
before(async () => {
  joiner = await mint(); giver = await mint();
  const h = await deriveOwnerHybridSecrets(giver.priv, giver.pass, giver.kem, giver.kemSec);
  assert.ok(h, 'fixture: the giver derives hybrid secrets');
  giverHybrid = h;
});
const signHybrid = (env: JoinerResponseEnvelope): Promise<SignedJoinerResponse> => signJoinerResponse(env, joiner.priv, joiner.pass, joiner.sigSec);
const receive = async (s: SignedJoinerResponse) => verifyJoinerResponse(await encryptJoinerResponseTo(s, giver.pub, giver.kem), { fingerprint: giver.fp, privateKeyArmored: giver.priv, passphrase: giver.pass, hybrid: giverHybrid }, (n) => n === CODE, { requirePq: true });
const args = (name: string, carriedPass?: JoinerCarriedPass): BuildJoinerResponseArgs => ({
  joinerFp: joiner.fp, joinerEpoch: 0, joinerPubKeyArmored: joiner.pub, joinerName: name, giverFp: giver.fp, inviteNonce: CODE,
  ts: '2026-12-22T17:00:00.000Z', joinerPqKemPublicKey: joiner.kem, joinerPqSigPublicKey: joiner.sig, ...(carriedPass ? { carriedPass } : {}),
});

test('D1 one length: the envelope with a set (any seq width) and without one serializes to the SAME length, a step at or above the floor; the pad is only \'0\'', () => {
  for (const name of ['', 'Ada', 'x'.repeat(200), '\u{1F989}'.repeat(128)]) {
    const lens = [undefined, set(0), set(7), set(1_765_000_000), set(4_294_967_295)].map((c) => {
      const env = buildJoinerResponseEnvelope(args(name, c));
      assert.match(env.pad ?? '', /^0*$/);
      return bytes(JSON.stringify(env));
    });
    assert.equal(new Set(lens).size, 1, `one length for name of ${name.length}: ${lens.join(',')}`);
    assert.ok(lens[0] >= JOINER_PAD_FLOOR && lens[0] % JOINER_PAD_STEP === 0);
  }
});

// The OpenPGP signature around the envelope is a few bytes shorter at random (measured 12-22 over 120 answers: 17,359 vs 17,363, 2 of 60 without a set and 1 of 60
// with one). It does not depend on the set, so the test pins what the PAD controls exactly and lets only the signature differ, by at most SIG_NOISE.
const SIG_NOISE = 8;
test('D2 the SIGNED answer and the SEALED blob have one size with and without a set (what the relay and the giver\'s mailbox see), up to the signature\'s own noise', async () => {
  const signed = await Promise.all([buildJoinerResponse(args('Ada'), joiner.priv, joiner.pass), buildJoinerResponse(args('Ada', set(1_765_000_000)), joiner.priv, joiner.pass)]);
  const env = signed.map((s) => bytes(JSON.stringify(s.envelope)));
  assert.equal(env[0], env[1], 'the signed envelope: exactly one size');
  const sigLen = signed.map((s) => bytes(JSON.stringify(s.signature)));
  const total = signed.map((s) => bytes(JSON.stringify(s)));
  assert.equal(total[0] - sigLen[0], total[1] - sigLen[1], 'everything but the signature: exactly one size');
  assert.ok(Math.abs(sigLen[0] - sigLen[1]) <= SIG_NOISE, `the signatures differ by at most ${SIG_NOISE} bytes: ${sigLen.join(' vs ')}`);
  const blobs = await Promise.all(signed.map((s) => encryptJoinerResponseTo(s, giver.pub, giver.kem)));
  assert.equal(blobs[0].length - total[0], blobs[1].length - total[1], 'the seal adds the same bytes to both');
});

test('D5 a name in non-ASCII characters, at the longest a contact update may carry (128), gives the SAME envelope size as a three-letter ASCII name, with and without a set', () => {
  const longest = '\u{1F989}'.repeat(DISPLAY_NAME_MAX_LEN); // 4 UTF-8 bytes each
  assert.equal(bytes(longest), 4 * DISPLAY_NAME_MAX_LEN);
  const sizes = [args('Ada'), args('Ada', set(4_294_967_295)), args(longest), args(longest, set(4_294_967_295)), args('\u00e9'.repeat(DISPLAY_NAME_MAX_LEN))]
    .map((a) => bytes(JSON.stringify(buildJoinerResponseEnvelope(a))));
  assert.equal(new Set(sizes).size, 1, `one size in bytes: ${sizes.join(',')}`);
  assert.equal(sizes[0], JOINER_PAD_FLOOR, 'all of them fit under the floor');
});

test('D6 the SEALED blob with the longest non-ASCII name is the same size with and without a set, up to the signature\'s own noise', async () => {
  const longest = '\u{1F989}'.repeat(DISPLAY_NAME_MAX_LEN);
  const signed = await Promise.all([buildJoinerResponse(args(longest), joiner.priv, joiner.pass), buildJoinerResponse(args(longest, set(4_294_967_295)), joiner.priv, joiner.pass), buildJoinerResponse(args('Ada'), joiner.priv, joiner.pass)]);
  const sig = signed.map((s) => bytes(JSON.stringify(s.signature)));
  const blobs = await Promise.all(signed.map((s) => encryptJoinerResponseTo(s, giver.pub, giver.kem)));
  const lessSig = blobs.map((b, i) => b.length - sig[i]);
  assert.equal(new Set(lessSig).size, 1, `the sealed blob less its signature: one size for the longest name with and without a set and for 'Ada': ${lessSig.join(',')}`);
  assert.ok(Math.max(...sig) - Math.min(...sig) <= SIG_NOISE, `the signatures differ by at most ${SIG_NOISE} bytes: ${sig.join(',')}`);
});

test('D3 the pad is signed: the receiver accepts a padded answer with and without a set (and keeps the set), and drops one whose pad was changed or removed', async () => {
  for (const c of [undefined, set(9)]) {
    const env = buildJoinerResponseEnvelope(args('Ada', c));
    assert.ok(joinerResponseSigningInput(env).includes('"pad"'), 'the pad is in the signing input');
    const good = await signHybrid(env);
    const got = await receive(good);
    assert.ok(got && 'fingerprint' in got, `accepted (${c ? 'with' : 'without'} a set)`);
    assert.deepEqual((got as { carriedPass?: JoinerCarriedPass }).carriedPass, c, 'the set comes through exactly, or no set');
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- dropping the pad is the point
    const { pad: _p, ...stripped } = good.envelope;
    for (const tampered of [{ ...good, envelope: stripped as JoinerResponseEnvelope }, { ...good, envelope: { ...good.envelope, pad: (good.envelope.pad ?? '') + '0' } }]) {
      const r = await receive(tampered);
      assert.ok(r === null || ('replay' in r && r.replay === 'failed-check'), 'a changed or missing pad breaks the signature: refused, never a pending joiner');
      assert.equal(r !== null && 'fingerprint' in r, false);
    }
  }
});

test('D4 reverse compatibility: an answer from a joiner still on v16 (NO pad key at all, signed that way, no set), with and without a next-authority commitment, is ACCEPTED by this receiver and the commitment comes through', async () => {
  const PIN = 'e5'.repeat(32);
  for (const extra of [{}, { joinerNextAuthorityCommitment: PIN }]) {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- a v16 joiner never wrote a pad: build the envelope, take the pad out, THEN sign
    const { pad: _p, ...v16 } = buildJoinerResponseEnvelope({ ...args('Ada'), ...extra });
    assert.equal('pad' in v16, false, 'the v16 shape has no pad key');
    assert.equal(joinerResponseSigningInput(v16 as JoinerResponseEnvelope).includes('"pad"'), false, 'and nothing about a pad is signed');
    const got = await receive(await signHybrid(v16 as JoinerResponseEnvelope));
    assert.ok(got && 'fingerprint' in got, `accepted (${'joinerNextAuthorityCommitment' in extra ? 'with' : 'without'} a next-authority commitment)`);
    assert.equal((got as { fingerprint: string }).fingerprint, joiner.fp);
    assert.equal((got as { carriedPass?: unknown }).carriedPass, undefined, 'no set, and none invented');
    if ('joinerNextAuthorityCommitment' in extra) {
      assert.equal(JSON.stringify(got).includes(PIN), true, 'the commitment the v16 joiner signed reaches the giver');
    }
  }
});

// The floor 8,192 holds only with the name capped at DISPLAY_NAME_MAX_LEN at the sender (before padding) and at the receiver.
const PIN = 'e5'.repeat(32);
test('P1 a name past the cap (129, 5,000 units, ASCII or not) is cut to DISPLAY_NAME_MAX_LEN before padding: the answer is the size of one from \'Ada\', with and without a set', () => {
  const ada = bytes(JSON.stringify(buildJoinerResponseEnvelope(args('Ada'))));
  for (const name of ['x'.repeat(DISPLAY_NAME_MAX_LEN + 1), 'x'.repeat(5000), '\u4e2d'.repeat(DISPLAY_NAME_MAX_LEN + 1), '\u{1F989}'.repeat(300)]) {
    for (const c of [undefined, set(4_294_967_295)]) {
      const env = buildJoinerResponseEnvelope(args(name, c));
      assert.ok(env.joiner_display_name.length <= DISPLAY_NAME_MAX_LEN, `name cut to ${env.joiner_display_name.length} units`);
      assert.equal(bytes(JSON.stringify(env)), ada, `same size as 'Ada' for a name of ${name.length} units`);
    }
  }
});

test('P2 the worst case under the cap (128 three-byte characters, a set at the widest seq, an authority pin, both PQ keys) still pads to exactly JOINER_PAD_FLOOR: a field that eats the spare turns this red', () => {
  assert.equal(JOINER_PAD_FLOOR, 8192, 'the ruled floor; measured worst case leaves 648 bytes of pad');
  const worst = ['\u4e2d'.repeat(DISPLAY_NAME_MAX_LEN), '"'.repeat(DISPLAY_NAME_MAX_LEN), '\\'.repeat(DISPLAY_NAME_MAX_LEN), '\uD800'.repeat(DISPLAY_NAME_MAX_LEN)];
  for (const name of worst) {
    const env = buildJoinerResponseEnvelope({ ...args(name, set(4_294_967_295)), joinerNextAuthorityCommitment: PIN });
    assert.equal(bytes(JSON.stringify(env)), JOINER_PAD_FLOOR, `padded size for the worst name of its kind`);
    assert.ok((env.pad ?? '').length > 0, 'room left for padding');
  }
});

test('P3 the receiver cuts a name past the cap from a sender without it (an older client), and still accepts the answer', async () => {
  for (const [name, want] of [['y'.repeat(300), 'y'.repeat(DISPLAY_NAME_MAX_LEN)], ['\uD800abc', '\uFFFDabc']] as const) {
    const env = { ...buildJoinerResponseEnvelope(args('Ada')), joiner_display_name: name }; // what a sender without the cap would sign
    const got = await receive(await signHybrid(env));
    assert.ok(got && 'fingerprint' in got, 'accepted');
    assert.equal((got as { displayName: string }).displayName, want);
  }
});

test('P4 the cut never splits a surrogate pair, and a name at or under the cap is kept as it is', () => {
  assert.equal(capJoinerName('a'.repeat(DISPLAY_NAME_MAX_LEN - 1) + '\u{1F989}'), 'a'.repeat(DISPLAY_NAME_MAX_LEN - 1), 'a pair cut in half is dropped, not left as a lone half');
  assert.equal(capJoinerName('\u{1F989}'.repeat(64)), '\u{1F989}'.repeat(64));
  assert.equal(capJoinerName('Ada'), 'Ada');
  assert.equal(capJoinerName(''), '');
});

test('P5 the sender cleans the name the way a contact update does (normalizeOutgoingValue): controls, bidi marks and invisible characters go, then trim, before the cap', () => {
  for (const [raw, want] of [[' A\u202eda\u200b\n', 'Ada'], ['Mo\u200bm', 'Mom'], ['\u0000\u0007Ada', 'Ada']] as const) {
    assert.equal(buildJoinerResponseEnvelope(args(raw)).joiner_display_name, want);
  }
});
