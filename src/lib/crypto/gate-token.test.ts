// src/lib/crypto/gate-token.test.ts
// The blinded mailbox gate: the PURE primitives. A pass is 32 CSPRNG bytes per pair; the sender presents a token t derived from it for one mailbox id and one epoch;
// the relay stores only a hash of t; inside the sealed message a MAC under the pass proves the message came from that pass. No storage, no wire, no importer yet.
//
// What is pinned: exact known-answer vectors recomputed by an INDEPENDENT Python script (hmac/hashlib only, validated against RFC 4231 first); each input changes the
// output; the three outputs (token, stored hash, inner MAC) can never equal one another; fixed widths and refusals; a repo-wide guard that the three domain strings are
// unique and not prefixes of any other domain; the module is dark (no non-test importer), pure, and compares MACs in constant time; the epoch length is a decision that is
// still open and the code refuses to guess it.
// Run: npx tsx --test src/lib/crypto/gate-token.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  GATE_TOKEN_DOMAIN,
  GATE_STORED_DOMAIN,
  GATE_INNER_DOMAIN,
  GATE_PASS_BYTES,
  GATE_NONCE_BYTES,
  GATE_TAG_BYTES,
  newGatePass,
  newMsgNonce,
  gateToken,
  gateStored,
  gateInnerMac,
  verifyGateInnerMac,
  gateEpochMs,
  epochAt,
} from './gate-token';

const REPO = join(__dirname, '..', '..', '..');
const SRC = 'src/lib/crypto/gate-token.ts';
const source = (): string => readFileSync(join(REPO, SRC), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

// ---- vectors: recomputed by tmp kat_gate.py (Python hmac/hashlib), NOT by this module ----
interface Vec { name: string; pass: string; mailbox_id: string; epoch: number; nonce: string; body: Uint8Array; body_sha256: string; token: string; stored: string; inner: string }
const body3 = (() => { const out = new Uint8Array(1024); for (let i = 0; i < 1024; i++) out[i] = i % 256; return out; })();
const VECTORS: Vec[] = [
  {
    name: 'plain', pass: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
    mailbox_id: 'mbx2_202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', epoch: 20419, nonce: '404142434445464748494a4b4c4d4e4f',
    body: new TextEncoder().encode('hello gate'), body_sha256: '309748cbe858e290adcd25b8a1ec99c975b44523a21ac84d4ee55cf3dc51006c',
    token: '843cc2ad11642aa9f531127f1b8ce5f79f7bd973894c6fc07ba9d7873c4f867b',
    stored: '21a3ed8218c32cdc32dde8d9a674ce68e15fb2c85fa481ec79d46eca202a12e6',
    inner: '6e4111b1c3b5e2d7489912da846235357e4a93a18a271baa4d1e0eeb9f0f15da',
  },
  {
    name: 'epoch 0, empty body', pass: 'aa'.repeat(32), mailbox_id: 'mbx2_' + '5c'.repeat(32), epoch: 0, nonce: '01'.repeat(16),
    body: new Uint8Array(0), body_sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    token: '0ba43808c0c7d52374cf9c48d0da8dd1cc60f16053d721f5e9a5e9ab99b747c5',
    stored: '4a5c0760727858517d69dcb716652268e890c930439a66b440b68366534c7801',
    inner: '67305e00751c2ce99ed73b24ec9904b6ed1016b3588a041f32e8e5ffc652e7b8',
  },
  {
    name: 'max safe epoch, 1 KiB body', pass: '01020304'.repeat(8), mailbox_id: 'mbx2_' + 'ff'.repeat(32), epoch: Number.MAX_SAFE_INTEGER, nonce: '101112131415161718191a1b1c1d1e1f',
    body: body3, body_sha256: '785b0751fc2c53dc14a4ce3d800e69ef9ce1009eb327ccf458afe09c242c26c9',
    token: 'f40f3f6519e86e84dc1c07f49c5198a19f02431d83682b4cb6eb62c38657d52d',
    stored: '315ee7dacb28c0a39e4815617a7f7142d0cd2a742b238ef4ac0bfcab674152b7',
    inner: '9a791480ea867e1e646c4507345bf0bfca4a98628944641fd61635334ffd9847',
  },
];
const P = (v: Vec) => hexToBytes(v.pass);
const N = (v: Vec) => hexToBytes(v.nonce);

test('G1 known answers: token, stored hash and inner MAC equal the independent Python vectors (3 vectors incl. epoch 0, the largest safe epoch, an empty and a 1 KiB body)', () => {
  for (const v of VECTORS) {
    assert.equal(bytesToHex(sha256(v.body)), v.body_sha256, `${v.name}: the body bytes rebuilt here are the ones the vector used`);
    const t = gateToken(P(v), v.mailbox_id, v.epoch);
    assert.equal(bytesToHex(t), v.token, `${v.name}: token`);
    assert.equal(bytesToHex(gateStored(t)), v.stored, `${v.name}: stored hash`);
    assert.equal(bytesToHex(gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body)), v.inner, `${v.name}: inner MAC`);
    assert.equal(verifyGateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body, hexToBytes(v.inner)), true, `${v.name}: verify`);
  }
});

test('G2 every input matters: the token changes with the pass, the mailbox id and the epoch; the inner MAC changes with each of those and the nonce and the body', () => {
  const v = VECTORS[0];
  const t0 = bytesToHex(gateToken(P(v), v.mailbox_id, v.epoch));
  const m0 = bytesToHex(gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body));
  const flip = (b: Uint8Array, i = 0): Uint8Array => { const c = b.slice(); c[i] ^= 1; return c; };
  const otherId = 'mbx2_' + '20212223242526272829' + '2a2b2c2d2e2f303132333435363738393a3b3c3d3e40';
  assert.notEqual(otherId, v.mailbox_id);
  assert.equal(otherId.length, v.mailbox_id.length);
  const tokenCases: Array<[string, Uint8Array]> = [
    ['pass', gateToken(flip(P(v)), v.mailbox_id, v.epoch)], ['mailbox id', gateToken(P(v), otherId, v.epoch)], ['epoch', gateToken(P(v), v.mailbox_id, v.epoch + 1)],
  ];
  for (const [what, t] of tokenCases) assert.notEqual(bytesToHex(t), t0, `the token changes with the ${what}`);
  const macCases: Array<[string, Uint8Array]> = [
    ['pass', gateInnerMac(flip(P(v)), v.mailbox_id, v.epoch, N(v), v.body)],
    ['mailbox id', gateInnerMac(P(v), otherId, v.epoch, N(v), v.body)],
    ['epoch', gateInnerMac(P(v), v.mailbox_id, v.epoch + 1, N(v), v.body)],
    ['nonce', gateInnerMac(P(v), v.mailbox_id, v.epoch, flip(N(v)), v.body)],
    ['body', gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), flip(v.body, 3))],
    ['body length', gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), new Uint8Array([...v.body, 0]))],
  ];
  for (const [what, m] of macCases) assert.notEqual(bytesToHex(m), m0, `the inner MAC changes with the ${what}`);
  assert.equal(new Set([...tokenCases, ...macCases].map(([, x]) => bytesToHex(x))).size, tokenCases.length + macCases.length, 'and all the variants differ from one another');
});

test('G3 domain separation: for one input set the token, the stored hash and the inner MAC are three different values; the three domain strings are distinct and none is a prefix of another', () => {
  for (const v of VECTORS) {
    const t = gateToken(P(v), v.mailbox_id, v.epoch);
    const computed = [bytesToHex(t), bytesToHex(gateStored(t)), bytesToHex(gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body))];
    assert.equal(new Set(computed).size, 3, `${v.name}: the COMPUTED token, stored hash and inner MAC are three different values`);
    assert.equal(new Set([v.token, v.stored, v.inner]).size, 3, `${v.name}: and so are the independent vectors`);
  }
  const d = [GATE_TOKEN_DOMAIN, GATE_STORED_DOMAIN, GATE_INNER_DOMAIN];
  assert.equal(new Set(d).size, 3);
  for (const a of d) for (const b of d) if (a !== b) assert.equal(b.startsWith(a), false, `${a} is not a prefix of ${b}`);
  assert.deepEqual(d, ['svrnty:gate:v1', 'svrnty:gate-stored:v1', 'svrnty:gate-inner:v1']);
});

test('G4 fixed widths: outputs are 32 bytes; a wrong-width pass, nonce or mailbox id, a bad epoch or a non-byte body is REFUSED (the throwing calls throw; verify returns false and never throws)', () => {
  const v = VECTORS[0];
  assert.equal(GATE_PASS_BYTES, 32);
  assert.equal(GATE_NONCE_BYTES, 16);
  assert.equal(GATE_TAG_BYTES, 32);
  assert.equal(gateToken(P(v), v.mailbox_id, v.epoch).length, 32);
  assert.equal(gateStored(gateToken(P(v), v.mailbox_id, v.epoch)).length, 32);
  assert.equal(gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body).length, 32);
  for (const bad of [0, 1, 8, 16, 31, 33, 64]) assert.throws(() => gateToken(new Uint8Array(bad), v.mailbox_id, v.epoch), `pass of ${bad} bytes`);
  for (const bad of [0, 8, 15, 17, 32]) assert.throws(() => gateInnerMac(P(v), v.mailbox_id, v.epoch, new Uint8Array(bad), v.body), `nonce of ${bad} bytes`);
  const goodHex = v.mailbox_id.slice(5);
  const badIds = ['', 'mbx_' + goodHex, 'mbx2_' + goodHex.slice(1), 'mbx2_' + goodHex + '0', 'mbx2_' + goodHex.toUpperCase(), 'mbx2_' + 'g'.repeat(64), goodHex, 'MBX2_' + goodHex];
  for (const id of badIds) assert.throws(() => gateToken(P(v), id, v.epoch), `mailbox id ${JSON.stringify(id.slice(0, 12))}...`);
  for (const e of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.MAX_SAFE_INTEGER + 1, 2 ** 64]) assert.throws(() => gateToken(P(v), v.mailbox_id, e), `epoch ${e}`);
  assert.throws(() => gateToken(P(v), v.mailbox_id, '5' as unknown as number), 'a string epoch');
  assert.throws(() => gateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), 'text' as unknown as Uint8Array), 'a string body');
  assert.throws(() => gateToken(Array.from(P(v)) as unknown as Uint8Array, v.mailbox_id, v.epoch), 'a plain array is not bytes');
  const good = hexToBytes(v.inner);
  for (const m of [good.slice(0, 31), new Uint8Array([...good, 0]), new Uint8Array(0)]) assert.equal(verifyGateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body, m), false, 'a wrong-length MAC is false');
  assert.equal(verifyGateInnerMac(new Uint8Array(5), v.mailbox_id, v.epoch, N(v), v.body, good), false, 'a malformed pass makes verify FALSE, not a throw');
  assert.equal(verifyGateInnerMac(P(v), 'nope', v.epoch, N(v), v.body, good), false, 'a malformed id makes verify FALSE, not a throw');
  assert.equal(verifyGateInnerMac(P(v), v.mailbox_id, -3, N(v), v.body, good), false, 'a bad epoch makes verify FALSE, not a throw');
  assert.equal(verifyGateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body, 'x' as unknown as Uint8Array), false, 'a non-byte MAC makes verify FALSE');
});

test('G5 a pass and a nonce are fresh CSPRNG bytes: right width, never zero, 200 calls all different; newGatePass takes NO input, so no public value can feed it', () => {
  const passes = new Set<string>();
  const nonces = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const p = newGatePass();
    const n = newMsgNonce();
    assert.equal(p.length, 32);
    assert.equal(n.length, 16);
    assert.equal(p.every((b) => b === 0), false);
    assert.equal(n.every((b) => b === 0), false);
    passes.add(bytesToHex(p));
    nonces.add(bytesToHex(n));
  }
  assert.equal(passes.size, 200);
  assert.equal(nonces.size, 200);
  const code = noComments(source());
  assert.match(code, /export function newGatePass\(\): Uint8Array/, 'newGatePass has no parameters');
  assert.match(code, /export function newMsgNonce\(\): Uint8Array/, 'newMsgNonce has no parameters');
  assert.match(code, /crypto\.getRandomValues\(/, 'it draws from the platform CSPRNG');
  assert.doesNotMatch(code, /Math\.random/, 'never Math.random');
  assert.equal(newGatePass.length, 0);
  assert.equal(newMsgNonce.length, 0);
});

// ---- repo-wide ----
function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}
const shippedFiles = (): string[] => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  return files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f));
};

test('G6 the three domain strings each appear in exactly ONE shipped file (this module), once as a literal, and no other domain string in the repo equals, prefixes or is prefixed by one', () => {
  const files = shippedFiles();
  assert.ok(files.length > 100, `the scan sees the shipped source (${files.length} files)`);
  const all = new Map<string, string[]>();
  for (const f of files) {
    for (const m of readFileSync(f, 'utf8').matchAll(/['"`](svrnty:[A-Za-z0-9_:.-]+)['"`]/g)) {
      const k = m[1];
      all.set(k, [...(all.get(k) ?? []), f.slice(REPO.length + 1)]);
    }
  }
  const mine = [GATE_TOKEN_DOMAIN, GATE_STORED_DOMAIN, GATE_INNER_DOMAIN];
  for (const d of mine) assert.deepEqual(all.get(d), [SRC], `${d} is defined once, here`);
  for (const [other] of all) {
    if (mine.includes(other)) continue;
    for (const d of mine) {
      assert.notEqual(other, d);
      assert.equal(other.startsWith(d), false, `${other} must not extend ${d}`);
      assert.equal(d.startsWith(other), false, `${other} must not be a prefix of ${d}`);
    }
  }
});

test('G7 the module is DARK: its only shipped importers are the frame module (pinned dark by gate-frame.test.ts F13), the pass book in client-store.ts and (4d-1) the v2 send planner (its callers pinned absent by gate-pass-book.test.ts H10)', () => {
  const importers = shippedFiles().filter((f) => f.slice(REPO.length + 1) !== SRC && /gate-token/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  // FLIPPED by 4d-1 (was the frame module and the pass book): the pure v2 send planner draws the per-message nonce with newMsgNonce
  assert.deepEqual(importers, ['src/lib/crypto/gate-frame.ts', 'src/lib/identity/client-store.ts', 'src/lib/sync/v2-send-plan.ts'], 'the frame module, the pass book (which draws a pass) and, since 4d-1, the v2 send planner (which draws a nonce) are the only importers; nothing else until the slice that wires them');
});

test('G8 the inner MAC is compared in CONSTANT time with the repo helper, never with ===, Buffer.compare or a hex string; and flipping ANY one of its 256 bits makes verify false', () => {
  const v = VECTORS[0];
  const good = hexToBytes(v.inner);
  for (let bit = 0; bit < 256; bit++) {
    const bad = good.slice();
    bad[bit >> 3] ^= 1 << (bit & 7);
    assert.equal(verifyGateInnerMac(P(v), v.mailbox_id, v.epoch, N(v), v.body, bad), false, `bit ${bit}`);
  }
  const code = noComments(source());
  assert.match(code, /from '\.\/ct-equal'/, 'it uses the repo constant-time compare');
  assert.match(code, /ctEqual\(/);
  assert.doesNotMatch(code, /timingSafeEqual|Buffer\.compare|bytesToHex\([^)]*\)\s*===|===\s*bytesToHex\(/, 'no other way of comparing a MAC');
});

test('G9 purity: the module does no I/O, reads no clock, no environment, no random except the CSPRNG, imports nothing from identity, contacts, relay or the card, and changes none of its inputs', () => {
  const code = noComments(source());
  for (const banned of [/\bfetch\(/, /XMLHttpRequest/, /indexedDB/, /localStorage|sessionStorage/, /\bconsole\./, /process\.env/, /Date\.now\(|new Date\(/, /\bwindow\b|\bdocument\b/]) assert.doesNotMatch(code, banned, String(banned));
  const imports = [...code.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
  for (const i of imports) assert.match(i, /^(@noble\/hashes\/|\.\/ct-equal$)/, `import ${i} is a hash library or the constant-time helper only`);
  const v = VECTORS[2];
  const before = [P(v).slice(), N(v).slice(), v.body.slice()];
  const pass = P(v), nonce = N(v), body = v.body.slice();
  const token = gateToken(pass, v.mailbox_id, v.epoch);
  const tokenCopy = token.slice();
  gateStored(token);
  assert.deepEqual(bytesToHex(token), bytesToHex(tokenCopy), 'gateStored did not change its input');
  assert.deepEqual([pass].map(bytesToHex), [before[0]].map(bytesToHex), 'gateToken did not change the pass');
  gateInnerMac(pass, v.mailbox_id, v.epoch, nonce, body);
  assert.deepEqual([pass, nonce, body].map(bytesToHex), before.map(bytesToHex), 'gateInnerMac changed none of its inputs');
  verifyGateInnerMac(pass, v.mailbox_id, v.epoch, nonce, body, hexToBytes(v.inner));
  assert.deepEqual([pass, nonce, body].map(bytesToHex), before.map(bytesToHex), 'verify changed none of its inputs');
});

test('G10 the epoch LENGTH is not chosen: gateEpochMs() refuses until it is; epochAt is floor(now / length) with exact boundaries and refuses a bad length or time', () => {
  assert.throws(() => gateEpochMs(), /not chosen/, 'the epoch length is an open decision and the code refuses to guess it');
  assert.equal(epochAt(0, 1000), 0);
  assert.equal(epochAt(999, 1000), 0);
  assert.equal(epochAt(1000, 1000), 1);
  assert.equal(epochAt(1999, 1000), 1);
  assert.equal(epochAt(2000, 1000), 2);
  assert.equal(epochAt(86_400_000 * 20419 + 5, 86_400_000), 20419);
  for (const len of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => epochAt(1000, len), `length ${len}`);
  for (const now of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => epochAt(now, 1000), `time ${now}`);
  assert.throws(() => epochAt(1000, '1000' as unknown as number));
  const code = noComments(source());
  assert.doesNotMatch(code, /86400000|86_400_000|24 \* 60 \* 60|7 \* 24/, 'no epoch length is written into the module');
});

test('G11 every hash has its OWN domain, by structure: each function uses its own domain constant FIRST and no other, so no value of one kind can be presented as another', () => {
  const code = noComments(source());
  const body = (name: string): string => {
    const m = new RegExp(`export function ${name}\\([\\s\\S]*?\\n\\}\\n`).exec(code);
    assert.ok(m, `${name} found`);
    return m[0];
  };
  const stored = body('gateStored');
  assert.match(stored, /sha256\(concatBytes\(utf8ToBytes\(GATE_STORED_DOMAIN\), bytesOf\('token', token, GATE_TAG_BYTES\)\)\)/, 'the stored hash is SHA-256 of (its domain, then the token): domain FIRST');
  const token = body('gateToken');
  const inner = body('gateInnerMac');
  const domains = ['GATE_TOKEN_DOMAIN', 'GATE_STORED_DOMAIN', 'GATE_INNER_DOMAIN'];
  const usedBy = (b: string): string[] => domains.filter((d) => b.includes(d));
  assert.deepEqual(usedBy(stored), ['GATE_STORED_DOMAIN'], 'gateStored uses its own domain only');
  assert.deepEqual(usedBy(token), ['GATE_TOKEN_DOMAIN'], 'gateToken uses its own domain only');
  assert.deepEqual(usedBy(inner), ['GATE_INNER_DOMAIN'], 'gateInnerMac uses its own domain only');
  assert.match(token, /concatBytes\(utf8ToBytes\(GATE_TOKEN_DOMAIN\), /, 'the token domain comes first');
  assert.match(inner, /concatBytes\(utf8ToBytes\(GATE_INNER_DOMAIN\), /, 'the inner domain comes first');
});
