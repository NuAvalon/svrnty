// src/lib/crypto/mailbox-auth-seed.test.ts
// The seed-derived mailbox AUTH keypair, with GENERATIONS. Pure derivation only: no storage, no
// wiring (a later change), no restore (a later change). Conditions (a) 1-5: the secret is the only input, a separate domain, counter and generation,
// and a device holding root_g can derive nothing of g+1. Vectors were recomputed in Python (kat_seed.py: HKDF by hmac, Ed25519 and
// ML-DSA-87 by cryptography/OpenSSL), not by this module.
//
// Run: npx tsx --test src/lib/crypto/mailbox-auth-seed.test.ts

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { mailboxRootFromMasterSecret, deriveMailboxAuthKeypairV2, generationAfterPhraseEntry } from './mailbox-auth-seed';
import { masterSecretToSeedPhrase, seedPhraseToMasterSecret } from './recovery';
import { deriveMailboxIdV2, signOwnerRequestV2, verifyOwnerRequestV2 } from '@/lib/relay/mailbox-auth-v2';
import { resetOwnerReplayCache } from '@/lib/relay/owner-replay-cache';

beforeEach(() => resetOwnerReplayCache());

const MASTER = new Uint8Array(32).fill(0x33);
const MAX_INDEX = 2 ** 31 - 1;
const hx = bytesToHex;
const kdf = (ikm: Uint8Array, info: string) => hkdf(sha256, ikm, undefined, utf8ToBytes(info), 32); // the repo idiom: no salt
const rotLeg = (epoch: number, name: 'ed' | 'dsa') => kdf(MASTER, `svrnty:rotation-authority:v1:epoch-${epoch}:${name}`);
const rootOf = (g: number) => mailboxRootFromMasterSecret(MASTER, g);
const keysOf = (g: number, c: number) => deriveMailboxAuthKeypairV2(rootOf(g), c);
const idOf = (g: number, c: number) => deriveMailboxIdV2(keysOf(g, c));
const asReq = (headers: Record<string, string>) => new Request('http://r.test/x', { headers });

// ---- P1 pinned vectors (independent Python recompute; a library bump or a changed domain string goes red) ----
const ROOT_0 = 'fd0ec88cbc9b857ab35321b175f857f7150045f89cd38050863c481b7804ed69';
const ROOT_1 = '9017c5eef9edb5fc50b7f387e6a5b8eb9eae3016a5b720765b4b50cc7942461c';
const NAIVE_CHAIN_1_FROM_0 = '4541a3d403614fe5a7222b982b4ddeec828889057b48f552cad749faf1f61351'; // HKDF(root_0, 'svrnty:mailbox-root:v2:gen-1'): what a chained derivation WOULD give (N9)
const KEYS = {
  '0:0': { edSeed: '904ba86030fffe1970066264fc80af0672b82bf299a8f89b9d385f7959ede938', edPub: 'e4bd0ed781ea8f20a5606250dbcfd0623aa1a64d0ace636392fcbdf75051eb60', dsaPubSha256: '25d012b1690b4773291749b94de8c0955fd8f16188ed73ee4a693eccdd3425bf', id: 'mbx2_7ef0a8eb4e35cea74b4cadce534d6f9e3c405cdf08374fd619985bf3d9951743' },
  '0:1': { edSeed: 'caf94660d282c69f959ba202713b5d26836c15be409843c2681e139b5157a73f', edPub: '0ed1a41738bcf2c1f09184dd2f8bd48fe4d8cc8017664b3803a8081d81451b33', dsaPubSha256: 'cedd5bd3d9d87f9092584c7315e0f1e852f54488d4f2fe8837330030abd12fb6', id: 'mbx2_803bb088e9754dcb90f864927afd6794a25328b33ddba77411ec1bce21796b7a' },
  '1:0': { edSeed: '673d36e445cd468bce2eae56f72fa021ed959961b4723385c025211178a20128', edPub: 'b0a61fc190301fa0b73bf023c6a917fe607c427c964ab73beac1fab9925cdbbf', dsaPubSha256: '0f57b9dae9a9d59ae9b662ba9ef6cb9f362a68687fe5299b9265fcbe6840fcc9', id: 'mbx2_975c1f0f757e35e5299605f9a7582ec444d8b6eb9ad6e6e132ddc01cc8da728b' },
} as const;

test('P1 KAT: the exact roots, seeds, public keys and ids for a fixed master secret (recomputed independently in Python)', () => {
  assert.equal(hx(rootOf(0)), ROOT_0);
  assert.equal(hx(rootOf(1)), ROOT_1);
  for (const [key, want] of Object.entries(KEYS)) {
    const [g, c] = key.split(':').map(Number);
    const kp = keysOf(g, c);
    assert.equal(hx(kp.edSecretKey), want.edSeed, `${key} Ed25519 seed leg`);
    assert.equal(hx(kp.edPublicKey), want.edPub, `${key} Ed25519 public key`);
    assert.equal(hx(sha256(kp.dsaPublicKey)), want.dsaPubSha256, `${key} ML-DSA-87 public key`);
    assert.equal(deriveMailboxIdV2(kp), want.id, `${key} mbx2_ id`);
  }
});

// ---- condition 1: only the SECRET goes in ----

test('N1 (cond 1) no public input reproduces the key: a root or key derived from a fingerprint, a card hash or an identity public key is not the real one', () => {
  const real = idOf(0, 0);
  const publics: Record<string, Uint8Array> = {
    'a fingerprint (64 hex chars as text)': utf8ToBytes('ab'.repeat(32)),
    'a card hash': sha256(utf8ToBytes('identity card')),
    'an identity public key': ed25519.getPublicKey(new Uint8Array(32).fill(0x44)),
    'the master secret HASHED': sha256(MASTER),
  };
  for (const [what, pub] of Object.entries(publics)) {
    const asRoot = kdf(pub, 'svrnty:mailbox-root:v2:gen-0');
    assert.notEqual(deriveMailboxIdV2(deriveMailboxAuthKeypairV2(asRoot, 0)), real, `${what}: as an HKDF input`);
    if (pub.length === 32) assert.notEqual(deriveMailboxIdV2(deriveMailboxAuthKeypairV2(mailboxRootFromMasterSecret(pub, 0), 0)), real, `${what}: as the master`);
  }
  assert.equal(idOf(0, 0), real, 'control: the real derivation is stable');
});

// ---- condition 2: a separate domain; the mailbox key never equals or signs as another key ----

test('N2 (cond 2) the root and the mailbox keys differ from every rotation-authority leg, and signatures do not cross-verify', () => {
  const msg = utf8ToBytes('cross-verify');
  for (let g = 0; g < 3; g++) {
    for (let e = 0; e < 4; e++) for (const n of ['ed', 'dsa'] as const) assert.notEqual(hx(rootOf(g)), hx(rotLeg(e, n)), `root_${g} vs rotation epoch ${e} ${n}`);
  }
  const mb = keysOf(0, 0);
  for (let e = 0; e < 4; e++) {
    const rotEd = rotLeg(e, 'ed');
    const rotDsa = rotLeg(e, 'dsa');
    const rotEdPub = ed25519.getPublicKey(rotEd);
    const rotDsaPub = ml_dsa87.keygen(rotDsa).publicKey;
    assert.notEqual(hx(mb.edPublicKey), hx(rotEdPub));
    assert.notEqual(hx(sha256(mb.dsaPublicKey)), hx(sha256(rotDsaPub)));
    assert.equal(ed25519.verify(ed25519.sign(msg, mb.edSecretKey), msg, rotEdPub), false, 'mailbox Ed25519 signature must not verify as rotation authority');
    assert.equal(ed25519.verify(ed25519.sign(msg, rotEd), msg, mb.edPublicKey), false, 'rotation authority Ed25519 signature must not verify as the mailbox key');
    assert.equal(ml_dsa87.verify(ml_dsa87.sign(msg, mb.dsaSecretKey), msg, rotDsaPub), false, 'mailbox ML-DSA signature must not verify as rotation authority');
    assert.equal(ml_dsa87.verify(ml_dsa87.sign(msg, ml_dsa87.keygen(rotDsa).secretKey), msg, mb.dsaPublicKey), false, 'rotation ML-DSA signature must not verify as the mailbox key');
  }
  assert.equal(ed25519.verify(ed25519.sign(msg, mb.edSecretKey), msg, mb.edPublicKey), true, 'control: it verifies under its own key');
});

test('N3 the two legs differ, and each key comes from ITS OWN leg (a shared leg would let one seed reveal the other key)', () => {
  const root = rootOf(0);
  const edLeg = kdf(root, 'svrnty:mailbox-key:v2:counter-0:ed');
  const dsaLeg = kdf(root, 'svrnty:mailbox-key:v2:counter-0:dsa');
  assert.notEqual(hx(edLeg), hx(dsaLeg));
  const kp = deriveMailboxAuthKeypairV2(root, 0);
  assert.equal(hx(kp.edSecretKey), hx(edLeg));
  assert.equal(hx(kp.edPublicKey), hx(ed25519.getPublicKey(edLeg)));
  assert.equal(hx(kp.dsaPublicKey), hx(ml_dsa87.keygen(dsaLeg).publicKey), 'the ML-DSA key comes from the dsa leg');
  assert.notEqual(hx(kp.dsaPublicKey), hx(ml_dsa87.keygen(edLeg).publicKey), 'and not from the ed leg');
});

// ---- counter and generation ----

test('N4 counters and generations: each gives a different root, key and id; anything but an integer in 0..2^31-1 is refused', () => {
  assert.notEqual(idOf(0, 0), idOf(0, 1), 'counter');
  assert.notEqual(hx(rootOf(0)), hx(rootOf(1)), 'generation: root');
  assert.notEqual(idOf(0, 0), idOf(1, 0), 'generation: id');
  assert.notEqual(idOf(1, 0), idOf(0, 1));
  const bad = [-1, 1.5, NaN, Infinity, -Infinity, 2 ** 31, 2 ** 53, '1', null, undefined, BigInt(1), [0], {}];
  for (const b of bad) {
    assert.throws(() => deriveMailboxAuthKeypairV2(rootOf(0), b as never), `counter ${String(b)}`);
    assert.throws(() => mailboxRootFromMasterSecret(MASTER, b as never), `generation ${String(b)}`);
  }
  assert.doesNotThrow(() => deriveMailboxAuthKeypairV2(rootOf(0), MAX_INDEX), 'control: the top of the range is accepted');
  assert.doesNotThrow(() => mailboxRootFromMasterSecret(MASTER, MAX_INDEX));
});

test('N5 lengths: a master secret or a root that is not exactly 32 bytes is refused, and no call changes its input', () => {
  for (const n of [0, 31, 33, 64]) {
    assert.throws(() => mailboxRootFromMasterSecret(new Uint8Array(n), 0), `master ${n} bytes`);
    assert.throws(() => deriveMailboxAuthKeypairV2(new Uint8Array(n), 0), `root ${n} bytes`);
  }
  const m = MASTER.slice();
  const r = rootOf(0).slice();
  const rBefore = r.slice();
  mailboxRootFromMasterSecret(m, 2);
  deriveMailboxAuthKeypairV2(r, 3);
  assert.deepEqual(m, MASTER, 'the master secret is neither zeroed nor changed');
  assert.deepEqual(r, rBefore, 'the root is neither zeroed nor changed');
});

test('N6 restore parity: phrase text -> master -> root_g -> keys equals the mint-time path, with no old device', () => {
  const back = seedPhraseToMasterSecret(masterSecretToSeedPhrase(MASTER));
  assert.deepEqual(back, MASTER, 'the phrase round-trips');
  for (const [g, c] of [[0, 0], [0, 3], [2, 1]] as const) {
    assert.equal(hx(mailboxRootFromMasterSecret(back, g)), hx(rootOf(g)), `root g=${g}`);
    assert.equal(deriveMailboxIdV2(deriveMailboxAuthKeypairV2(mailboxRootFromMasterSecret(back, g), c)), idOf(g, c), `id g=${g} c=${c}`);
  }
  assert.equal(idOf(0, 0), KEYS['0:0'].id, 'and it is the pinned vector');
});

test('N7 the derived keypair works end to end through the step-1 verifier: it signs a v2 poll and the verifier accepts it on its derived id', async () => {
  const kp = keysOf(1, 2);
  const id = deriveMailboxIdV2(kp);
  const T = Date.now();
  const { headers } = signOwnerRequestV2({ keypair: kp, op: 'poll', now: T });
  assert.equal(await verifyOwnerRequestV2(asReq(headers), 'poll', id, T), true);
  assert.equal(await verifyOwnerRequestV2(asReq(signOwnerRequestV2({ keypair: kp, op: 'poll', now: T }).headers), 'poll', idOf(1, 3), T), false, 'not on another counter\'s id');
});

// ---- the root derives nothing else, and nothing forward ----

test('N8 root_g derives no identity or rotation-authority key: HKDF over root_g with their info strings reproduces none of them', () => {
  const targets = new Set<string>();
  for (let e = 0; e < 4; e++) for (const n of ['ed', 'dsa'] as const) targets.add(hx(rotLeg(e, n)));
  for (let g = 0; g < 3; g++) {
    for (let e = 0; e < 4; e++) for (const n of ['ed', 'dsa'] as const) {
      assert.equal(targets.has(hx(kdf(rootOf(g), `svrnty:rotation-authority:v1:epoch-${e}:${n}`))), false, `root_${g} under the rotation-authority info, epoch ${e} ${n}`);
    }
    assert.equal(targets.has(hx(rootOf(g))), false, `root_${g} is not a rotation-authority leg`);
    assert.notEqual(hx(rootOf(g)), hx(MASTER), 'and not the master secret');
  }
});

test('N9 no forward derivation: from root_g alone no key of generation g+1 can be computed (a chained derivation differs from the real root_1)', () => {
  const naive = hx(kdf(rootOf(0), 'svrnty:mailbox-root:v2:gen-1'));
  assert.equal(naive, NAIVE_CHAIN_1_FROM_0, 'precondition: this is the chain a derivation from the previous root would give (pinned from Python)');
  assert.notEqual(naive, hx(rootOf(1)), 'root_1 is NOT the chain from root_0');
  assert.notEqual(naive, ROOT_1);
  const under0 = new Set(Array.from({ length: 16 }, (_, c) => idOf(0, c)));
  for (let c = 0; c < 16; c++) assert.equal(under0.has(idOf(1, c)), false, `no counter ${c} id under root_1 appears under root_0`);
});

// ---- the generation rule (the pure half of N10; the persisted half is a later change) ----

test('N10 (the generation-rule half) a phrase entry always makes a NEW generation, NEVER the mint generation 0: max(known) + 1, and 1 when none is known; invalid input refused', () => {
  assert.equal(generationAfterPhraseEntry([]), 1, 'an empty or failed scan must not send a restore back to the mint root');
  assert.equal(generationAfterPhraseEntry([0]), 1);
  assert.equal(generationAfterPhraseEntry([0, 1, 2]), 3);
  assert.equal(generationAfterPhraseEntry([5, 2]), 6);
  assert.equal(generationAfterPhraseEntry([2, 2, 2]), 3, 'duplicates are fine');
  assert.equal(generationAfterPhraseEntry([MAX_INDEX - 1]), MAX_INDEX);
  for (const bad of [[-1], [1.5], [NaN], [MAX_INDEX], [2 ** 40], ['1'], [null], [0, -1]]) assert.throws(() => generationAfterPhraseEntry(bad as never), JSON.stringify(bad));
  assert.throws(() => generationAfterPhraseEntry(null as never));
  // 0 is MINT ONLY: whatever the input (an empty scan, a lying one), a phrase entry never lands on the generation a stolen phone holds
  for (const known of [[], [0], [0, 0], [1], [5, 2], [MAX_INDEX - 2], Array.from({ length: 50 }, (_, i) => i)]) {
    const next = generationAfterPhraseEntry(known);
    assert.ok(next >= 1, `a phrase entry never yields generation 0 (known ${JSON.stringify(known).slice(0, 40)})`);
    assert.notEqual(idOf(next, 0), idOf(0, 0), 'and never the mint mailbox id');
  }
  for (const known of [[0], [0, 1], [3]]) {
    const next = generationAfterPhraseEntry(known);
    assert.equal(known.includes(next), false, 'the new generation is never one already known');
    assert.notEqual(idOf(next, 0), idOf(known[known.length - 1], 0), 'so the mailbox id differs from the pre-restore one at the same counter');
  }
});

// ---- N11: no restore path may produce a v2 mailbox key or root in 2A ----

const REPO = join(__dirname, '..', '..', '..');
const MENTIONS = /mailbox-auth-seed|mailboxRootFromMasterSecret|deriveMailboxAuthKeypairV2|generateMailboxAuthKeypair/;
// A CLOSED list of the non-test files that import the module. The mint helper derives root_0 at mint. Since 2B-4b-1 (7204e145) the v2 client transport is the second: it derives
// the owner's v2 mailbox keypair at POLL time, from the stored root, and never from a restore. The invite
// formats are the third: they derive an invite's one-time mailbox from that invite's own random root, never from the identity's. The restore change replaces this whole test with "restore => g+1".
const ALLOWED_NON_TEST_IMPORTERS: string[] = ['src/lib/identity/mailbox-auth-mint.ts', 'src/lib/invite/meeting.ts', 'src/lib/sync/mailbox-v2-transport.ts'];
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue;
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) out.push(p);
  }
  return out;
}

test('N11 no restore entry point produces a v2 mailbox key or root: nothing outside tests imports the derivation, and the named restore files never mention it', () => {
  // the scanner can find what it looks for (a check that found nothing must prove it could find something)
  assert.equal(MENTIONS.test("import { mailboxRootFromMasterSecret } from '@/lib/crypto/mailbox-auth-seed';"), true);
  assert.equal(MENTIONS.test("const _ms = seedPhraseToMasterSecret(phrase);"), false);
  const files = ['src', 'app'].flatMap((d) => walk(join(REPO, d)));
  assert.ok(files.length > 500, `the scan saw the tree (${files.length} files)`);
  const importers = files.filter((p) => /mailbox-auth-seed/.test(readFileSync(p, 'utf8')) && !p.endsWith('mailbox-auth-seed.ts')).map((p) => p.slice(REPO.length + 1));
  assert.deepEqual(importers, ALLOWED_NON_TEST_IMPORTERS, 'who imports the module outside tests');
  const restoreEntryPoints = [
    'src/components/recovery/seedVaultRestore.ts',
    'src/components/SoverentityFrontend.tsx',
    'src/lib/sync/vault.ts',
    'src/lib/sync/vault.selftest.ts',
    'src/lib/crypto/recovery.ts',
    'src/lib/crypto/index.ts',
  ];
  for (const f of restoreEntryPoints) {
    const src = readFileSync(join(REPO, f), 'utf8'); // throws if a file was renamed: the guard must never pass by looking at nothing
    assert.ok(src.length > 200, `${f} was read`);
    assert.equal(MENTIONS.test(src), false, `${f} must not produce a v2 mailbox key or root in 2A`);
    // The transport is allowed to derive at poll time; it must not become a back door into a restore path.
    assert.equal(/mailbox-v2-transport/.test(src), false, `${f} must not import the v2 transport`);
  }
});
