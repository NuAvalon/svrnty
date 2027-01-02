// src/lib/relay/mailbox-auth-v2.test.ts
// #721 I1 (D1 + D2): the v2 mailbox id comes from a random hybrid AUTH key, and owner poll/ack carries no fingerprint, identity key or
// identity signature. Drives the REAL queue + ack routes over the real (in-memory) store. done_when 1, 3, 10 (Flint design v2 a494590d).
//
// Run: npx tsx --test src/lib/relay/mailbox-auth-v2.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { bytesToHex, concatBytes, hexToBytes, randomBytes } from '@noble/hashes/utils.js';
import { canonicalize } from '@/lib/format/canonical';
import { lpBin, lpStr, u64be } from '@/lib/crypto/lp-tlv';
import { ownerReplayCacheSize, resetOwnerReplayCache } from './owner-replay-cache';
import { generateKey } from 'openpgp';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { buildSignedMailboxPointer, verifyMailboxPointer } from '@/lib/crypto/mailbox-pointer';
import { depositEnvelope, pollMailbox, resetMailboxStore } from './mailbox-store';
import { deriveMailboxId, signMailboxPollRequest, OWNER_AUTH_HEADER } from './mailbox-auth';
import {
  deriveMailboxIdV2,
  generateMailboxAuthKeypair,
  isMailboxIdV2,
  signOwnerRequestV2,
  OWNER_AUTH_V2_HEADER,
  DOMAIN_MAILBOX_OWNER_V2,
  verifyOwnerRequestV2,
  ownerSignedMessageV2,
  type MailboxAuthKeypair,
} from './mailbox-auth-v2';

let A: MailboxAuthKeypair;
let B: MailboxAuthKeypair;
before(() => {
  A = generateMailboxAuthKeypair();
  B = generateMailboxAuthKeypair();
});
beforeEach(() => {
  resetMailboxStore();
  resetOwnerReplayCache(); // verify now CLAIMS each nonce: a claim from one test must not reach the next
  delete process.env.INVITE_REQUIRED;
  delete process.env.RELAY_REPLAY_CACHE_MAX;
  process.env.RELAY_OWNER_V2_ENABLED = '1'; // these tests exercise the v2 owner routes; default off (mailbox-config.ts)
});

// ---- The v2 header, built from the LAYOUT and not by the module under test, so the test and the module must agree on the bytes
// (a drift in either is RED here). C2: ONE binary blob, ONE base64url, 7,340 B raw = 9,787 chars:
//   version(1) | ed_pub(32) | dsa_pub(2592) | nonce(16) | ts(u64 big-endian, 8) | sig(64) | pq_sig(4627)
// The version byte is ALSO the first field after the domain in the signed bytes: LP(domain) ‖ LP(version) ‖ LP(op) ‖ LP(claim).
const VERSION = 2;
const BUNDLE_LEN = 7340;
const HEADER_CHARS = 9787;
const SEG = { version: [0, 1], ed_pub: [1, 33], dsa_pub: [33, 2625], nonce: [2625, 2641], ts: [2641, 2649], sig: [2649, 2713], pq_sig: [2713, 7340] } as const;
interface Parts { version: number; ed_pub: Uint8Array; dsa_pub: Uint8Array; nonce: string; ts: number; sig: Uint8Array; pq_sig: Uint8Array }
const b64u = (x: Uint8Array) => Buffer.from(x).toString('base64url');
function packBundle(p: Parts): Uint8Array {
  return concatBytes(Uint8Array.of(p.version), p.ed_pub, p.dsa_pub, hexToBytes(p.nonce), u64be(p.ts), p.sig, p.pq_sig);
}
const headerOf = (p: Parts) => b64u(packBundle(p));
function unpack(header: string): Parts {
  const raw = new Uint8Array(Buffer.from(header, 'base64url'));
  assert.equal(raw.length, BUNDLE_LEN, 'a v2 bundle is exactly 7,340 bytes');
  const at = (k: keyof typeof SEG) => raw.slice(SEG[k][0], SEG[k][1]);
  return {
    version: raw[0], ed_pub: at('ed_pub'), dsa_pub: at('dsa_pub'), nonce: bytesToHex(at('nonce')),
    ts: Number(new DataView(raw.buffer).getBigUint64(SEG.ts[0], false)), sig: at('sig'), pq_sig: at('pq_sig'),
  };
}
const hdr = (h: Record<string, string>) => h[OWNER_AUTH_V2_HEADER];
/** The bytes a signer signs, built here from the spec, not by ownerSignedMessageV2. */
function specMessage(op: string, mailboxId: string, nonce: string, ts: number, envelopeIds?: string[], version = VERSION): Uint8Array {
  const claim = op === 'ack' ? { mailbox_id: mailboxId, envelope_ids: envelopeIds ?? [], nonce, ts } : { mailbox_id: mailboxId, nonce, ts };
  return concatBytes(lpStr(DOMAIN_MAILBOX_OWNER_V2), lpBin(Uint8Array.of(version)), lpStr(op), lpStr(canonicalize(claim)));
}
/** A VALID hybrid request by `signer` with a CHOSEN nonce / ts / version, for any op and any claimed mailbox id. */
function signWith(signer: MailboxAuthKeypair, op: string, mailboxId: string, o: { nonce?: string; ts?: number; envelopeIds?: string[]; version?: number } = {}) {
  const nonce = o.nonce ?? bytesToHex(randomBytes(16));
  const ts = o.ts ?? Date.now();
  const version = o.version ?? VERSION;
  const msg = specMessage(op, mailboxId, nonce, ts, o.envelopeIds, version);
  const parts: Parts = {
    version, ed_pub: signer.edPublicKey, dsa_pub: signer.dsaPublicKey, nonce, ts,
    sig: ed25519.sign(msg, signer.edSecretKey), pq_sig: ml_dsa87.sign(msg, signer.dsaSecretKey),
  };
  return { parts, headers: { [OWNER_AUTH_V2_HEADER]: headerOf(parts) } as Record<string, string> };
}

async function poll(mailboxId: string, headers: Record<string, string>) {
  const { GET } = await import('../../../app/api/relay/queue/route');
  const res = await GET(new Request(`http://r.test/api/relay/queue?mailbox_id=${encodeURIComponent(mailboxId)}`, { headers }));
  return { status: res.status, body: await res.json() };
}
async function ack(mailboxId: string, envelopeIds: string[], headers: Record<string, string>) {
  const { POST } = await import('../../../app/api/relay/ack/route');
  const res = await POST(
    new Request('http://r.test/api/relay/ack', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ mailbox_id: mailboxId, envelope_ids: envelopeIds }),
    }),
  );
  return { status: res.status, body: await res.json() };
}
const pollHeaders = (k: MailboxAuthKeypair, now = Date.now()) => signOwnerRequestV2({ keypair: k, op: 'poll', now }).headers;

// ---- D1: the id

test('D1: mbx2_ id is deterministic per auth key, distinct across keys, and in the v2 namespace only', () => {
  const id = deriveMailboxIdV2(A);
  assert.match(id, /^mbx2_[0-9a-f]{64}$/);
  assert.equal(deriveMailboxIdV2({ edPublicKey: A.edPublicKey, dsaPublicKey: A.dsaPublicKey }), id);
  assert.notEqual(deriveMailboxIdV2(B), id);
  assert.equal(isMailboxIdV2(id), true);
  assert.equal(isMailboxIdV2('mbx_' + id.slice(5)), false, 'a v1-shaped id is never treated as v2');
  assert.throws(() => deriveMailboxIdV2({ edPublicKey: A.edPublicKey.slice(1), dsaPublicKey: A.dsaPublicKey }));
});

// ---- KNOWN-ANSWER vectors (Flint #2189 condition). Expected values computed INDEPENDENTLY in Python (hashlib + struct + json sort_keys)
// from the public-key bytes, not by this module. Every other reader (Python cells, the Weft) must reproduce them: a drift there means
// polling the wrong mailbox, which is silent loss.

const KAT_ED_PUB = 'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737'; // ed25519.getPublicKey(32 x 0x11)
const KAT_DSA_PUB_SHA256 = '80d5337fba46deb2112b8e3b3ea453e446bfcd311f4bf2bb79fdeb2aff45165d'; // ml_dsa87.keygen(32 x 0x22).publicKey
const KAT_ID = 'mbx2_49ff5d1d47e8bdb98c1f6ddc460a55fe859e6c73f6b574b56f0a3969090f5273';
const KAT_POLL_MSG =
  '000000177376726e74793a6d61696c626f782d6f776e65723a7632000000010200000004706f6c6c000000947b226d61696c626f785f6964223a226d6278325f34' +
  '396666356431643437653862646239386331663664646334363061353566653835396536633733663662353734623536663061333936393039306635323733222c' +
  '226e6f6e6365223a223030303130323033303430353036303730383039306130623063306430653066222c227473223a313730303030303030303030307d';
const KAT_ACK_MSG_SHA256 = '850307f4e6bf1cd6fcf75487ff40efb6887cafa009f230d792e633e89fcd0b75'; // envelope_ids ['e1','e2'], 218 bytes (was 213 before the version field: +LP(0x02) = +5)
const KAT_READ_MSG_SHA256 = 'f9220d0d4a8fe593e00598a6492e8084c76b9c654ad8b0b3732545ae76a6cc66'; // op 'read', poll-shaped claim, 192 bytes

function katKeys() {
  const edPublicKey = ed25519.getPublicKey(new Uint8Array(32).fill(0x11));
  const dsaPublicKey = ml_dsa87.keygen(new Uint8Array(32).fill(0x22)).publicKey;
  return { edPublicKey, dsaPublicKey };
}

test('KAT: fixed keys -> the exact mbx2_ id (pins the domain tag, LP framing, field order, hash and hex)', async () => {
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const k = katKeys();
  assert.equal(bytesToHex(k.edPublicKey), KAT_ED_PUB, 'Ed25519 keygen from the seed (RFC 8032)');
  assert.equal(bytesToHex(sha256(k.dsaPublicKey)), KAT_DSA_PUB_SHA256, 'ML-DSA-87 keygen from the seed (FIPS 204)');
  assert.equal(deriveMailboxIdV2(k), KAT_ID);
});

test('KAT: the exact bytes a poll signs, and the digest of the bytes an ack signs', async () => {
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const nonce = '000102030405060708090a0b0c0d0e0f';
  assert.equal(bytesToHex(ownerSignedMessageV2('poll', KAT_ID, nonce, 1_700_000_000_000)), KAT_POLL_MSG);
  const ack = ownerSignedMessageV2('ack', KAT_ID, nonce, 1_700_000_000_000, ['e1', 'e2']);
  assert.equal(ack.length, 218);
  assert.equal(bytesToHex(sha256(ack)), KAT_ACK_MSG_SHA256);
  const read = ownerSignedMessageV2('read', KAT_ID, nonce, 1_700_000_000_000);
  assert.equal(read.length, 192);
  assert.equal(bytesToHex(sha256(read)), KAT_READ_MSG_SHA256, 'the read op is poll-shaped and separated only by LP(op)');
  // the version byte is the FIRST field after the domain: LP(domain) ‖ 00000001 02 ‖ LP(op) ...
  assert.equal(bytesToHex(ownerSignedMessageV2('poll', KAT_ID, nonce, 1_700_000_000_000).slice(27, 32)), '0000000102');
  assert.equal(bytesToHex(specMessage('poll', KAT_ID, nonce, 1_700_000_000_000)), KAT_POLL_MSG, 'the test-side spec builder agrees with the Python vector');
});

// ---- done_when 1: no fingerprint / identity key / identity signature in any v2 owner request

test('done_when 1 + C2: the v2 header is ONE binary blob of exactly 7,340 bytes (version | ed_pub | dsa_pub | nonce | ts | sig | pq_sig) with the fixed version, and no v1 header rides along', () => {
  const { headers } = signOwnerRequestV2({ keypair: A, op: 'poll', now: 1_700_000_000_000 });
  assert.deepEqual(Object.keys(headers), [OWNER_AUTH_V2_HEADER]);
  assert.equal(OWNER_AUTH_HEADER in headers, false);
  assert.equal(hdr(headers).length, HEADER_CHARS, '9,787 chars: one base64url, not base64url of base64url');
  assert.match(hdr(headers), /^[A-Za-z0-9_-]+$/, 'strict base64url alphabet, no padding');
  const p = unpack(hdr(headers));
  assert.equal(p.version, VERSION);
  assert.deepEqual(p.ed_pub, A.edPublicKey);
  assert.deepEqual(p.dsa_pub, A.dsaPublicKey);
  assert.equal(p.ts, 1_700_000_000_000);
  assert.match(p.nonce, /^[0-9a-f]{32}$/);
  assert.equal(headerOf(p), hdr(headers), 'the test-side packer reproduces the signer\'s bytes exactly');
});

test('done_when 1: the owner polls and acks its v2 mailbox with the auth key alone', async () => {
  const id = deriveMailboxIdV2(A);
  depositEnvelope(id, 'blob-1', Date.now());
  depositEnvelope(id, 'blob-2', Date.now());
  const p = await poll(id, pollHeaders(A));
  assert.equal(p.status, 200);
  assert.equal((p.body as unknown[]).length, 2);
  const eid = (p.body as { envelope_id: string }[])[0].envelope_id;
  const a = await ack(id, [eid], signOwnerRequestV2({ keypair: A, op: 'ack', now: Date.now(), envelopeIds: [eid] }).headers);
  assert.equal(a.status, 200);
  assert.equal(pollMailbox(id, Date.now()).length, 1);
});

test('done_when 1 NEG: a v1 identity bundle is refused on a v2 mailbox (and the store is never reached)', async () => {
  const id = deriveMailboxIdV2(A);
  depositEnvelope(id, 'blob', Date.now());
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'o', email: 'o@x.test' }],
    passphrase: 'pw',
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const v1 = await signMailboxPollRequest({
    mailboxId: id,
    fingerprint: 'A'.repeat(64),
    publicKeyArmored: publicKey,
    privateKeyArmored: privateKey,
    passphrase: 'pw',
    now: Date.now(),
    kemPublicKey: uint8ToBase64(pq.kem.publicKey),
    sigPublicKey: uint8ToBase64(pq.signing.publicKey),
  });
  assert.equal((await poll(id, v1)).status, 401);
  assert.equal((await poll(id, { ...v1, [OWNER_AUTH_V2_HEADER]: v1[OWNER_AUTH_HEADER] })).status, 401, 'a v1 bundle in the v2 header');
});

test('NEG: a v2 bundle is refused on a v1 (mbx_) id, on another key\'s mailbox, and with no header', async () => {
  assert.equal((await poll(deriveMailboxId('A'.repeat(64)), pollHeaders(A))).status, 401);
  assert.equal((await poll(deriveMailboxIdV2(B), pollHeaders(A))).status, 401);
  assert.equal((await poll(deriveMailboxIdV2(A), {})).status, 401);
});

test('NEG: tampered sig, tampered pq_sig, a swapped key, a trailing byte, a stale ts: all refused', async () => {
  const id = deriveMailboxIdV2(A);
  const b = unpack(hdr(pollHeaders(A)));
  const flip = (x: Uint8Array) => {
    const y = x.slice();
    y[3] ^= 1;
    return y;
  };
  const bad = (o: Partial<Parts>) => ({ [OWNER_AUTH_V2_HEADER]: headerOf({ ...b, ...o }) });
  assert.equal((await poll(id, bad({ sig: flip(b.sig) }))).status, 401, 'Ed25519 half');
  assert.equal((await poll(id, bad({ pq_sig: flip(b.pq_sig) }))).status, 401, 'ML-DSA half: BOTH must verify');
  const Bb = unpack(hdr(pollHeaders(B)));
  assert.equal((await poll(id, bad({ ed_pub: Bb.ed_pub }))).status, 401, 'key no longer derives this id');
  assert.equal((await poll(id, { [OWNER_AUTH_V2_HEADER]: b64u(concatBytes(packBundle(b), Uint8Array.of(0))) })).status, 401, 'no byte outside the fixed layout');
  assert.equal((await poll(id, pollHeaders(A, Date.now() - 10 * 60_000))).status, 401, 'outside the freshness window');
  assert.equal((await poll(id, { [OWNER_AUTH_V2_HEADER]: hdr(pollHeaders(A)) })).status, 200, 'control: an untampered bundle is accepted');
});

test('NEG: op separation: a poll signature never authorises an ack; an ack is bound to its exact envelope_ids', async () => {
  const id = deriveMailboxIdV2(A);
  depositEnvelope(id, 'blob', Date.now());
  const e = pollMailbox(id, Date.now())[0];
  assert.equal((await ack(id, [e.envelope_id], pollHeaders(A))).status, 401);
  const signedFor = signOwnerRequestV2({ keypair: A, op: 'ack', now: Date.now(), envelopeIds: ['other'] }).headers;
  assert.equal((await ack(id, [e.envelope_id], signedFor)).status, 401);
  assert.equal(pollMailbox(id, Date.now()).length, 1, 'nothing deleted');
});

/** A VALID hybrid signature by `signer` over a claim naming ANY mailbox id: what an attacker with their own key can always make. */
const forge = (signer: MailboxAuthKeypair, op: string, mailboxId: string) => signWith(signer, op, mailboxId).headers;

test('NEG: someone validly signing a claim for ANOTHER key\'s mailbox id is refused: the key must derive the id', async () => {
  const victim = deriveMailboxIdV2(A);
  depositEnvelope(victim, 'secret', Date.now());
  assert.equal((await poll(deriveMailboxIdV2(B), forge(B, 'poll', deriveMailboxIdV2(B)))).status, 200, 'control: forge() is a valid own-mailbox poll');
  assert.equal((await poll(victim, forge(B, 'poll', victim))).status, 401);
});

test('NEG: a poll signature is not a claim signature (same claim body; only the op separates them)', async () => {
  const id = deriveMailboxIdV2(A);
  const req = () => new Request('http://r.test/x', { headers: pollHeaders(A) });
  assert.equal(await verifyOwnerRequestV2(req(), 'poll', id, Date.now()), true, 'control');
  assert.equal(await verifyOwnerRequestV2(req(), 'claim', id, Date.now()), false);
});

// ---- done_when 3: the auth key can't produce an identity or pointer signature (key + domain separation)

test('done_when 3: an auth-key-signed pointer never verifies as the identity\'s pointer', () => {
  const identitySeed = ed25519.utils.randomSecretKey();
  const identityPub = ed25519.getPublicKey(identitySeed);
  const x = new Uint8Array(32).fill(7);
  const k = new Uint8Array(1568).fill(9);
  assert.ok(verifyMailboxPointer(buildSignedMailboxPointer(1, x, k, identitySeed), identityPub), 'control: the identity can publish');
  assert.equal(verifyMailboxPointer(buildSignedMailboxPointer(1, x, k, A.edSecretKey), identityPub), null);
});

test('done_when 3: a v2 owner signature is bound to its domain + op, so it is not a signature over anything else', () => {
  const b = unpack(hdr(pollHeaders(A)));
  const sig = b.sig;
  // the same signature over the bare claim (no domain / op framing), as any other signer of that JSON would sign it, does not verify
  const claim = JSON.stringify({ mailbox_id: deriveMailboxIdV2(A), nonce: b.nonce, ts: b.ts });
  assert.equal(ed25519.verify(sig, new TextEncoder().encode(claim), A.edPublicKey), false);
});

// ---- done_when 10: /mailbox/register has no caller (R1c: stays unwired until it moves to the mailbox key)

function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) out.push(p);
  }
  return out;
}

test('done_when 10: nothing outside its own module imports the /mailbox/register client', () => {
  const root = join(__dirname, '..', '..', '..');
  const offenders = ['src', 'app', 'scripts']
    .flatMap((d) => walk(join(root, d)))
    .filter((p) => !p.endsWith('mailbox-registry-client.ts'))
    .filter((p) => /mailbox-registry-client/.test(readFileSync(p, 'utf8')));
  assert.deepEqual(offenders, []);
});

test('NEG: freshness is two-sided: a bundle dated 10 min in the FUTURE is refused too (else one signed header stays replayable until its ts)', async () => {
  const id = deriveMailboxIdV2(A);
  assert.equal((await poll(id, pollHeaders(A, Date.now() + 10 * 60_000))).status, 401, 'future-dated, outside the window');
  assert.equal((await poll(id, pollHeaders(A, Date.now()))).status, 200, 'control: a current bundle is accepted');
});

test('N7 header budget: the once-encoded v2 owner-auth header is exactly 9,787 chars (was 13,160), <= 10,000 B with its name, the same for every op', () => {
  const sizes = [
    signOwnerRequestV2({ keypair: A, op: 'poll', now: Date.now() }),
    signOwnerRequestV2({ keypair: A, op: 'claim', now: Date.now() }),
    signOwnerRequestV2({ keypair: A, op: 'read', now: Date.now() }),
    signOwnerRequestV2({ keypair: A, op: 'ack', now: Date.now(), envelopeIds: Array.from({ length: 50 }, (_, i) => `e${i}`) }),
  ].map((r) => r.headers[OWNER_AUTH_V2_HEADER].length);
  for (const n of sizes) {
    assert.equal(n, HEADER_CHARS, 'the value is exactly ceil(7,340 x 4/3) = 9,787 base64url chars, no padding');
    assert.ok(OWNER_AUTH_V2_HEADER.length + 2 + n <= 10_000, `${n} + name`);
  }
  assert.equal(new Set(sizes).size, 1, 'constant size: envelope ids ride the ack BODY, not the header');
});

// ---- C1: a signed owner request is accepted ONCE (a one-time claim of its nonce, AFTER both signatures)

const asReq = (headers: Record<string, string>) => new Request('http://r.test/x', { headers });

test('N1 replay: the same signed poll twice is accepted once; the second gets the non-owner refusal and no content', async () => {
  const id = deriveMailboxIdV2(A);
  depositEnvelope(id, 'BLOB-N1', Date.now());
  const h = pollHeaders(A);
  const first = await poll(id, h);
  assert.equal(first.status, 200);
  assert.ok(JSON.stringify(first.body).includes('BLOB-N1'), 'control: the first poll returns the content');
  const again = await poll(id, h);
  assert.equal(again.status, 401);
  assert.ok(!JSON.stringify(again.body).includes('BLOB-N1'));
  assert.deepEqual(again, await poll(id, {}), 'a replay gets the SAME refusal as a stranger');
});

test('N1b replay with an explicit clock: refused anywhere inside the freshness window, not only in the same millisecond', async () => {
  const id = deriveMailboxIdV2(A);
  const T = Date.now();
  const h = signOwnerRequestV2({ keypair: A, op: 'poll', now: T }).headers;
  assert.equal(await verifyOwnerRequestV2(asReq(h), 'poll', id, T), true, 'first use');
  assert.equal(await verifyOwnerRequestV2(asReq(h), 'poll', id, T + 1), false, 'replay 1 ms later');
  assert.equal(await verifyOwnerRequestV2(asReq(h), 'poll', id, T + 30_000), false, 'replay 30 s later, still inside the 60 s window');
});

test('N1c a used request stays used through the last millisecond at which it is still fresh (59,999 / 60,000 / 60,001 ms)', async () => {
  const id = deriveMailboxIdV2(A);
  const T = 1_800_000_000_000;
  const at = (h: Record<string, string>, now: number) => verifyOwnerRequestV2(asReq(h), 'poll', id, now);
  for (const late of [59_999, 60_000, 60_001]) {
    const used = pollHeaders(A, T);
    assert.equal(await at(used, T), true, 'first use');
    assert.equal(await at(used, T + late), false, `its replay at ${late} ms`);
  }
  // Controls: an UNUSED request is still accepted at 60,000 ms (so there the refusal above comes from the memory, not from its age), and not after.
  assert.equal(await at(pollHeaders(A, T), T + 60_000), true, 'unused, at 60,000 ms');
  assert.equal(await at(pollHeaders(A, T), T + 60_001), false, 'unused, at 60,001 ms: too old');
});

test('N1d a replay stops BEFORE both signature checks (the seen-check comes first in the verifier)', () => {
  // The outcome can't show this: the claim at the end refuses a replay too, only after two full signature checks.
  const src = readFileSync(join(process.cwd(), 'src/lib/relay/mailbox-auth-v2.ts'), 'utf8');
  const body = src.slice(src.indexOf('export async function verifyOwnerRequestV2('));
  const seen = body.indexOf('if (isOwnerNonceSeen(mailboxId, b.nonce, now)) return false;');
  assert.ok(seen > 0 && seen < body.indexOf('ed25519.verify(') && seen < body.indexOf('ml_dsa87.verify('));
  assert.ok(body.indexOf('claimOwnerNonce(') > body.indexOf('ml_dsa87.verify('), 'and the nonce is recorded only after both');
});

test('N2 the same nonce on a DIFFERENT mailbox is not a replay of the first; each one alone is still one-time', async () => {
  const idA = deriveMailboxIdV2(A);
  const idB = deriveMailboxIdV2(B);
  const nonce = bytesToHex(randomBytes(16));
  const a = signWith(A, 'poll', idA, { nonce }).headers;
  const b = signWith(B, 'poll', idB, { nonce }).headers;
  assert.equal((await poll(idA, a)).status, 200);
  assert.equal((await poll(idB, b)).status, 200, 'same nonce, other mailbox: its own claim');
  assert.equal((await poll(idA, a)).status, 401, 'each mailbox\'s own replay is still refused');
  assert.equal((await poll(idB, b)).status, 401);
});

test('N3 a request whose signature fails takes NO cache slot, and the real one still works afterwards', async () => {
  // Mailbox id and public keys are public. If a bad signature were recorded, a stranger could fill the cache for free.
  const id = deriveMailboxIdV2(A);
  const good = signWith(A, 'poll', id);
  const flip = (x: Uint8Array) => { const y = x.slice(); y[5] ^= 1; return y; };
  const before = ownerReplayCacheSize(Date.now());
  assert.equal((await poll(id, { [OWNER_AUTH_V2_HEADER]: headerOf({ ...good.parts, sig: flip(good.parts.sig) }) })).status, 401, 'bad Ed25519 half');
  assert.equal((await poll(id, { [OWNER_AUTH_V2_HEADER]: headerOf({ ...good.parts, pq_sig: flip(good.parts.pq_sig) }) })).status, 401, 'bad ML-DSA half');
  assert.equal(ownerReplayCacheSize(Date.now()), before, 'a refused signature records no nonce');
  assert.equal((await poll(id, good.headers)).status, 200, 'the real signature over that same nonce still works');
  assert.equal(ownerReplayCacheSize(Date.now()), before + 1, 'and only now is the nonce recorded');
});

test('N4 a stale or future ts takes no slot (freshness is checked before the claim)', async () => {
  const id = deriveMailboxIdV2(A);
  const before = ownerReplayCacheSize(Date.now());
  assert.equal((await poll(id, pollHeaders(A, Date.now() - 10 * 60_000))).status, 401, 'stale');
  assert.equal((await poll(id, pollHeaders(A, Date.now() + 10 * 60_000))).status, 401, 'future');
  assert.equal(ownerReplayCacheSize(Date.now()), before);
  assert.equal((await poll(id, pollHeaders(A))).status, 200, 'control: a current request is accepted');
  assert.equal(ownerReplayCacheSize(Date.now()), before + 1);
});

// ---- C2: ONE encoding. The old double-encoded JSON form is gone, and exactly one canonical binary form is accepted.

test('N5 no fallback: today\'s double-encoded JSON header (a perfectly valid old-format request) is refused and takes no slot', async () => {
  const id = deriveMailboxIdV2(A);
  const nonce = bytesToHex(randomBytes(16));
  const ts = Date.now();
  // the OLD signed bytes (no version field) and the OLD wire form (base64url of JSON of base64url fields)
  const oldMsg = concatBytes(lpStr(DOMAIN_MAILBOX_OWNER_V2), lpStr('poll'), lpStr(canonicalize({ mailbox_id: id, nonce, ts })));
  const oldBundle = {
    v: 2, ed_pub: b64u(A.edPublicKey), dsa_pub: b64u(A.dsaPublicKey), nonce, ts,
    sig: b64u(ed25519.sign(oldMsg, A.edSecretKey)), pq_sig: b64u(ml_dsa87.sign(oldMsg, A.dsaSecretKey)),
  };
  const oldHeader = { [OWNER_AUTH_V2_HEADER]: Buffer.from(JSON.stringify(oldBundle), 'utf8').toString('base64url') };
  const before = ownerReplayCacheSize(Date.now());
  assert.equal((await poll(id, oldHeader)).status, 401);
  assert.equal(ownerReplayCacheSize(Date.now()), before);
  assert.equal((await poll(id, pollHeaders(A))).status, 200, 'control: the new form is accepted');
});

test('N6 exactly one form: short, long, trailing byte, any other version byte, padding, the standard alphabet: each refused; the exact form is accepted', async () => {
  const id = deriveMailboxIdV2(A);
  const good = signWith(A, 'poll', id);
  const raw = packBundle(good.parts);
  assert.equal(raw.length, BUNDLE_LEN);
  const sameWithTrailing = { [OWNER_AUTH_V2_HEADER]: b64u(concatBytes(raw, Uint8Array.of(0))) };
  const refused: Record<string, Record<string, string>> = {
    'one byte short': { [OWNER_AUTH_V2_HEADER]: b64u(raw.slice(0, -1)) },
    'one byte long (a trailing byte after a valid bundle)': sameWithTrailing,
    'the whole bundle twice': { [OWNER_AUTH_V2_HEADER]: b64u(concatBytes(raw, raw)) },
    'empty': { [OWNER_AUTH_V2_HEADER]: '' },
    'base64url padding appended': { [OWNER_AUTH_V2_HEADER]: hdr(good.headers) + '=' },
  };
  for (const v of [0, 1, 3, 255]) refused[`version byte ${v} (validly signed over that byte)`] = signWith(A, 'poll', id, { version: v }).headers;
  // The verifier signs over its own constant version, so a header with another version byte over an otherwise VALID signature (over version 2)
  // is only stopped by the version check itself: the case above fails the signature either way.
  for (const v of [0, 1, 3, 255]) {
    const other = raw.slice();
    other[0] = v;
    refused[`version byte ${v} written over an otherwise valid bundle (signed over version 2)`] = { [OWNER_AUTH_V2_HEADER]: b64u(other) };
  }
  // the standard alphabet: the same bytes with '-' -> '+' and '_' -> '/'. Needs a header that has either; a 7,340 B random-ish blob has hundreds.
  const std = hdr(good.headers).replace(/-/g, '+').replace(/_/g, '/');
  assert.notEqual(std, hdr(good.headers), 'precondition: this header uses - or _');
  refused['standard base64 alphabet'] = { [OWNER_AUTH_V2_HEADER]: std };
  for (const [why, h] of Object.entries(refused)) assert.equal((await poll(id, h)).status, 401, why);
  assert.equal((await poll(id, good.headers)).status, 200, 'control: the exact form, unused until now, is accepted (so no refusal above consumed its nonce)');
});

test('N6b canonical encoding: the 3 other spellings of the last character (same bytes) are refused BEFORE the exact one is used', async () => {
  // 7,340 mod 3 = 2: the last base64url char carries 2 unused bits, so 4 header strings decode to the SAME 7,340 bytes.
  const A64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const id = deriveMailboxIdV2(A);
  const good = signWith(A, 'poll', id);
  const h = hdr(good.headers);
  const last = h.at(-1)!;
  const i = A64.indexOf(last);
  const spellings = [0, 1, 2, 3].map((k) => A64[(i & ~3) | k]).filter((c) => c !== last);
  assert.equal(spellings.length, 3);
  for (const c of spellings) {
    assert.deepEqual(new Uint8Array(Buffer.from(h.slice(0, -1) + c, 'base64url')), new Uint8Array(Buffer.from(h, 'base64url')), 'precondition: same decoded bytes');
    assert.equal((await poll(id, { [OWNER_AUTH_V2_HEADER]: h.slice(0, -1) + c })).status, 401, `non-canonical last char ${c}`);
  }
  assert.equal((await poll(id, good.headers)).status, 200, 'control: the canonical spelling is accepted, and was still unused');
});

// ---- C3: the owner 'read' op (VERIFIER only: no route in step 1) is op-separated like the others

test('N8 op separation with read: a poll signature never authorises a read, a read signature never authorises poll, ack or claim', async () => {
  const id = deriveMailboxIdV2(A);
  const T = Date.now();
  const readH = () => signOwnerRequestV2({ keypair: A, op: 'read', now: T }).headers;
  const pollH = () => signOwnerRequestV2({ keypair: A, op: 'poll', now: T }).headers;
  const r = readH();
  assert.equal(await verifyOwnerRequestV2(asReq(r), 'poll', id, T), false, 'read sig as poll');
  assert.equal(await verifyOwnerRequestV2(asReq(r), 'ack', id, T, []), false, 'read sig as ack');
  assert.equal(await verifyOwnerRequestV2(asReq(r), 'claim', id, T), false, 'read sig as claim');
  assert.equal(await verifyOwnerRequestV2(asReq(r), 'read', id, T), true, 'control: as read it verifies');
  const p = pollH();
  assert.equal(await verifyOwnerRequestV2(asReq(p), 'read', id, T), false, 'poll sig as read');
  assert.equal(await verifyOwnerRequestV2(asReq(p), 'poll', id, T), true, 'control: as poll it verifies');
  assert.equal(await verifyOwnerRequestV2(asReq(pollH()), 'frobnicate' as never, id, T), false, 'an unknown op is refused');
});

test('N9 one-time across ops: a validly signed ack that reuses a just-used poll nonce is refused', async () => {
  const id = deriveMailboxIdV2(A);
  const T = Date.now();
  const nonce = bytesToHex(randomBytes(16));
  const p = signWith(A, 'poll', id, { nonce, ts: T }).headers;
  const a = signWith(A, 'ack', id, { nonce, ts: T, envelopeIds: ['e1'] }).headers;
  assert.equal(await verifyOwnerRequestV2(asReq(p), 'poll', id, T), true);
  assert.equal(await verifyOwnerRequestV2(asReq(a), 'ack', id, T, ['e1']), false, 'same (mailbox, nonce): used');
  const fresh = signWith(A, 'ack', id, { ts: T, envelopeIds: ['e1'] }).headers;
  assert.equal(await verifyOwnerRequestV2(asReq(fresh), 'ack', id, T, ['e1']), true, 'control: a fresh nonce is accepted');
});

// ---- the routes: each calls verify ONCE per request; a replay never reaches the store

test('N10 route level: an identical second ack is refused with the non-owner refusal; a fresh poll, ack and read are each accepted once (verify claims once per call)', async () => {
  const id = deriveMailboxIdV2(A);
  depositEnvelope(id, 'blob-1', Date.now());
  depositEnvelope(id, 'blob-2', Date.now());
  const e = (await poll(id, pollHeaders(A))).body as { envelope_id: string }[];
  assert.equal(e.length, 2);
  const ackH = signOwnerRequestV2({ keypair: A, op: 'ack', now: Date.now(), envelopeIds: [e[0].envelope_id] }).headers;
  assert.equal((await ack(id, [e[0].envelope_id], ackH)).status, 200);
  assert.equal(pollMailbox(id, Date.now()).length, 1, 'the ack deleted exactly one');
  const replay = await ack(id, [e[0].envelope_id], ackH);
  assert.equal(replay.status, 401);
  assert.deepEqual(replay, await ack(id, [e[0].envelope_id], {}), 'the replay gets the SAME refusal as a stranger');
  assert.equal(pollMailbox(id, Date.now()).length, 1, 'and nothing else was touched');
  assert.equal(await verifyOwnerRequestV2(asReq(signOwnerRequestV2({ keypair: A, op: 'read', now: Date.now() }).headers), 'read', id, Date.now()), true);
});

test('P1 fresh requests keep working: 5 separately signed polls, acks and reads are each accepted once', async () => {
  const id = deriveMailboxIdV2(A);
  const nonces = new Set<string>();
  for (let i = 0; i < 5; i++) {
    const h = pollHeaders(A);
    nonces.add(unpack(hdr(h)).nonce);
    assert.equal((await poll(id, h)).status, 200, `poll ${i}`);
    const a = signOwnerRequestV2({ keypair: A, op: 'ack', now: Date.now(), envelopeIds: [`x${i}`] });
    nonces.add(unpack(hdr(a.headers)).nonce);
    assert.equal((await ack(id, [`x${i}`], a.headers)).status, 200, `ack ${i}`);
    const r = signOwnerRequestV2({ keypair: A, op: 'read', now: Date.now() });
    nonces.add(unpack(hdr(r.headers)).nonce);
    assert.equal(await verifyOwnerRequestV2(asReq(r.headers), 'read', id, Date.now()), true, `read ${i}`);
  }
  assert.equal(nonces.size, 15, 'every signing draws a fresh 16-byte nonce');
});

// ---- the limits, pinned so nobody mistakes them for guarantees (plan section 6)

test('N11 LIMITS: a full cache fails OPEN (logged once, nothing evicted); a relay restart forgets, so a captured request replays inside its window', async () => {
  process.env.RELAY_REPLAY_CACHE_MAX = '2';
  const id = deriveMailboxIdV2(A);
  const signed = [pollHeaders(A), pollHeaders(A), pollHeaders(A)];
  const lines: string[] = [];
  const orig = console.warn;
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  try {
    assert.equal((await poll(id, signed[0])).status, 200);
    assert.equal((await poll(id, signed[1])).status, 200);
    assert.equal((await poll(id, signed[2])).status, 200, 'full: the one-time check is skipped, not a refusal');
    assert.equal((await poll(id, signed[0])).status, 401, 'a RECORDED nonce is still refused: nothing was evicted');
    assert.equal((await poll(id, signed[2])).status, 200, 'the stated cost of failing open: the unrecorded one replays');
  } finally { console.warn = orig; }
  assert.equal(lines.filter((l) => l.includes('reason=replay_cache_full')).length, 1, 'logged, one line per window');
  delete process.env.RELAY_REPLAY_CACHE_MAX;
  resetOwnerReplayCache(); // what a relay restart does: the cache is per process and in memory
  assert.equal((await poll(id, signed[0])).status, 200, 'after a restart the captured request replays for the rest of its window');
});
