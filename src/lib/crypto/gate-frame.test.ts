// src/lib/crypto/gate-frame.test.ts
// The blinded mailbox gate: the FRAME that rides inside the sealed message, and the decision a client makes about it. Pure and dark: every input is passed in (the decrypted
// bytes, the owner's mailbox id, the epoch, the book of passes, a store for replay records), nothing is read from the outside, and nothing imports it yet.
//
// The frame sits IN FRONT of the body, fixed width: version 0x01 (checked exactly), the pass id (16, the owner's own label for the pair), epoch (u64, big endian), the sender's
// message nonce (16), the inner MAC (32): 73 bytes. The client looks the label up in its book and verifies under THAT pass only (one MAC per message, never a scan of the book).
// A message with no frame, a short frame or another version is DROPPED, never treated as ungated. The client is the authority: a message is shown only if the inner MAC
// matches a pass in the owner's CURRENT book; the relay is only a filter and may be wrong or hostile.
// Run: npx tsx --test src/lib/crypto/gate-frame.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { gateInnerMac, gateToken } from './gate-token';
import {
  GATE_FRAME_VERSION,
  GATE_FRAME_BYTES,
  GATE_PASS_ID_BYTES,
  parseGateFrame,
  buildGatedPlaintext,
  decideGated,
  windowEpochs,
  type GateBookEntry,
  type GateDedupeStore,
} from './gate-frame';

const REPO = join(__dirname, '..', '..', '..');
const SRC = 'src/lib/crypto/gate-frame.ts';
const source = (): string => readFileSync(join(REPO, SRC), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

// ---- the independent vector (kat_frame.py: Python, concatenation of the inner-MAC vector of the primitives) ----
const PASS = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
const MBX = 'mbx2_202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f';
const OTHER_MBX = 'mbx2_' + '77'.repeat(32);
const NONCE = hexToBytes('404142434445464748494a4b4c4d4e4f');
const EPOCH = 20419;
const BODY = new TextEncoder().encode('hello gate');
const PASS_ID = hexToBytes('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf');
const OTHER_ID = hexToBytes('b0b1b2b3b4b5b6b7b8b9babbbcbdbebf');
const ID1 = bytesToHex(PASS_ID);
const ID2 = bytesToHex(OTHER_ID);
const KAT_FRAME = '01a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000000000004fc3404142434445464748494a4b4c4d4e4f6e4111b1c3b5e2d7489912da846235357e4a93a18a271baa4d1e0eeb9f0f15da';
const KAT_PLAINTEXT = KAT_FRAME + '68656c6c6f2067617465';

// ---- the world the decision runs in: day-long epochs, a 7-day envelope life (the relay's default); the length is passed in because the real one is not chosen yet ----
const EPOCH_MS = 86_400_000;
const TTL_MS = 7 * EPOCH_MS;
const W = 7;
const OTHER_PASS = hexToBytes('ab'.repeat(32));
const book = (): GateBookEntry[] => [{ passId: ID1, pass: PASS.slice() }, { passId: ID2, pass: OTHER_PASS.slice() }];

class FakeStore implements GateDedupeStore {
  readonly live = new Map<string, number>();
  claims = 0;
  claim(key: string, nowEpoch: number, keepUntilEpoch: number): boolean {
    const until = this.live.get(key);
    if (until !== undefined && nowEpoch < until) return false;
    this.live.set(key, keepUntilEpoch);
    this.claims += 1;
    return true;
  }
}
const decide = (plaintext: unknown, nowEpoch = EPOCH, b: GateBookEntry[] = book(), store: GateDedupeStore = new FakeStore(), mailboxId = MBX) =>
  decideGated({ plaintext, mailboxId, nowEpoch, epochMs: EPOCH_MS, envelopeTtlMs: TTL_MS, book: b, dedupe: store });
const make = (epoch = EPOCH, nonce = NONCE, body = BODY, pass = PASS, mbx = MBX, passId = PASS_ID): Uint8Array => buildGatedPlaintext(pass, passId, mbx, epoch, nonce, body);
const dropReason = (d: ReturnType<typeof decide>): string => (d.accept ? 'ACCEPTED' : d.reason);

test('F1 known answer: the frame bytes and the whole plaintext equal the independent Python concatenation; the frame is 73 bytes; parse gives the parts back', () => {
  assert.equal(GATE_FRAME_VERSION, 1);
  assert.equal(GATE_FRAME_BYTES, 73);
  assert.equal(GATE_PASS_ID_BYTES, 16);
  const pt = make();
  assert.equal(bytesToHex(pt), KAT_PLAINTEXT);
  assert.equal(bytesToHex(pt.slice(0, 73)), KAT_FRAME);
  const p = parseGateFrame(pt);
  assert.ok(p.ok);
  assert.equal(bytesToHex(p.passId), ID1);
  assert.equal(p.epoch, EPOCH);
  assert.equal(bytesToHex(p.msgNonce), bytesToHex(NONCE));
  assert.equal(bytesToHex(p.mac), bytesToHex(gateInnerMac(PASS, MBX, EPOCH, NONCE, BODY)));
  assert.equal(bytesToHex(p.body), bytesToHex(BODY));
});

test('F2 strict parse: no frame, a short frame, a wrong version, or an epoch too large for a safe integer is a DROP with its own reason; parse never throws, on any input at all', () => {
  const good = make();
  assert.deepEqual(parseGateFrame(new Uint8Array(0)), { ok: false, reason: 'no-frame' });
  for (const n of [1, 8, 30, 56, 72]) assert.deepEqual(parseGateFrame(good.slice(0, n)), { ok: false, reason: 'short-frame' }, `${n} bytes`);
  for (const v of [0x00, 0x02, 0x10, 0x81, 0xff]) {
    const bad = good.slice();
    bad[0] = v;
    assert.deepEqual(parseGateFrame(bad), { ok: false, reason: 'bad-version' }, `version ${v}`);
  }
  const huge = good.slice();
  huge.set([0x00, 0x20, 0, 0, 0, 0, 0, 0], 17); // 2^53, after the version and the pass id
  assert.deepEqual(parseGateFrame(huge), { ok: false, reason: 'bad-epoch' });
  assert.equal(parseGateFrame(good.slice(0, 73)).ok, true, 'exactly the frame, an empty body, is fine');
  const junk: unknown[] = [undefined, null, 5, 'text', [], {}, new Array(100).fill(1), new Uint16Array(80), Buffer.from('x'), () => 1, Symbol('s')];
  for (const j of junk) assert.doesNotThrow(() => parseGateFrame(j), String(typeof j));
  for (const j of [undefined, null, 5, 'text', [], {}]) assert.equal(parseGateFrame(j).ok, false, 'a non-bytes input is no frame');
});

test('F3 an admitted pass in the book, in the current epoch: accepted with that pass id and the exact body (an empty body too)', () => {
  const d = decide(make());
  assert.ok(d.accept);
  assert.equal(d.passId, ID1);
  assert.equal(bytesToHex(d.body), bytesToHex(BODY));
  const e = decide(make(EPOCH, hexToBytes('11'.repeat(16)), new Uint8Array(0)));
  assert.ok(e.accept);
  assert.equal(e.body.length, 0);
  const second = decide(buildGatedPlaintext(OTHER_PASS, OTHER_ID, MBX, EPOCH, hexToBytes('22'.repeat(16)), BODY));
  assert.ok(second.accept);
  assert.equal(second.passId, ID2, 'the id of the pass that matched, not the first in the list');
});

test('F4 the BOOK decides: a pass that is not in it (a blocked or unknown sender, whatever the relay delivered) is dropped; the same message flips from shown to dropped when the pass leaves the book', () => {
  const pt = make();
  assert.equal(dropReason(decide(pt)), 'ACCEPTED');
  assert.equal(dropReason(decide(pt, EPOCH, [{ passId: ID2, pass: OTHER_PASS }])), 'unknown-pass', 'blocked: the pass id is no longer in the book');
  assert.equal(dropReason(decide(make(EPOCH, NONCE, BODY, hexToBytes('cd'.repeat(32))))), 'no-match', 'a sender nobody admitted');
  assert.equal(dropReason(decide(pt, EPOCH, [])), 'unknown-pass', 'no book at all: everything is dropped (fail closed)');
});

test('F5 the window: a message named 3 epochs ago is shown; the edges are exact (7 back, 1 ahead for skew); one more either way is dropped; the length of an epoch is passed in', () => {
  assert.equal(windowEpochs(EPOCH_MS, TTL_MS), W);
  const now = 20_500;
  for (const [e, want] of [[now - 3, 'ACCEPTED'], [now - W, 'ACCEPTED'], [now - W - 1, 'epoch-window'], [now + 1, 'ACCEPTED'], [now + 2, 'epoch-window'], [now, 'ACCEPTED']] as const) {
    assert.equal(dropReason(decide(make(e, hexToBytes(e.toString(16).padStart(2, '0').padEnd(32, '0').slice(0, 32))), now)), want, `epoch ${e - now >= 0 ? '+' : ''}${e - now}`);
  }
  assert.equal(dropReason(decide(make(0), 3)), 'ACCEPTED', 'near the start of time the lower edge does not go below 0');
  const unauth = make(now - W - 5).slice();
  unauth[30] ^= 1; // a wrong MAC AND an epoch outside the window
  assert.equal(dropReason(decide(unauth, now)), 'no-match', 'an unauthenticated epoch gets the MAC answer: the window is checked only on an epoch that has been authenticated');
  const unauthAhead = make(now + 9).slice();
  unauthAhead[30] ^= 1;
  assert.equal(dropReason(decide(unauthAhead, now)), 'no-match');
});

test('F6 bound to the mailbox and to the pass: a frame made for another mailbox is dropped; a forger who SAW the token (but has no pass) cannot make a MAC the book accepts', () => {
  assert.equal(dropReason(decide(make(EPOCH, NONCE, BODY, PASS, OTHER_MBX))), 'no-match', 'made for another mailbox id');
  assert.equal(dropReason(decide(make(), EPOCH, book(), new FakeStore(), OTHER_MBX)), 'no-match', 'delivered to another mailbox');
  const token = gateToken(PASS, MBX, EPOCH);
  const forged = make().slice();
  forged.set(gateInnerMac(token, MBX, EPOCH, NONCE, BODY), 41); // the relay keys the MAC with the token it saw
  assert.equal(dropReason(decide(forged)), 'no-match');
  const randomMac = make().slice();
  randomMac.set(hexToBytes('9c'.repeat(32)), 41);
  assert.equal(dropReason(decide(randomMac)), 'no-match');
});

test('F7 nothing in the frame or the body can be changed: ANY single bit flipped in the 72 bytes after the version, or in the body, turns accepted into dropped', () => {
  const good = make();
  assert.equal(dropReason(decide(good)), 'ACCEPTED');
  for (let bit = 8; bit < good.length * 8; bit++) {
    const bad = good.slice();
    bad[bit >> 3] ^= 1 << (bit & 7);
    assert.equal(decide(bad).accept, false, `bit ${bit} (byte ${bit >> 3})`);
  }
  assert.equal(dropReason(decide(new Uint8Array([...good, 0]))), 'no-match', 'a byte added to the body');
  assert.equal(dropReason(decide(good.slice(0, good.length - 1))), 'no-match', 'a byte taken from the body');
});

test('F8 replay: the same message twice is shown once; two DIFFERENT passes that reuse one nonce are both shown (the key includes the pass); two messages from one pass with different nonces are both shown', () => {
  const store = new FakeStore();
  const pt = make();
  assert.equal(dropReason(decide(pt, EPOCH, book(), store)), 'ACCEPTED');
  assert.equal(dropReason(decide(pt, EPOCH, book(), store)), 'duplicate');
  assert.equal(dropReason(decide(pt.slice(), EPOCH + 1, book(), store)), 'duplicate', 'still inside the window a day later');
  const s2 = new FakeStore();
  const first = buildGatedPlaintext(PASS, PASS_ID, MBX, EPOCH, NONCE, BODY);
  const second = buildGatedPlaintext(OTHER_PASS, OTHER_ID, MBX, EPOCH, NONCE, new TextEncoder().encode('other sender'));
  assert.equal(dropReason(decide(first, EPOCH, book(), s2)), 'ACCEPTED');
  assert.equal(dropReason(decide(second, EPOCH, book(), s2)), 'ACCEPTED', 'a second sender who reuses the nonce cannot suppress the first or be suppressed');
  const s3 = new FakeStore();
  assert.equal(dropReason(decide(make(EPOCH, hexToBytes('01'.repeat(16))), EPOCH, book(), s3)), 'ACCEPTED');
  assert.equal(dropReason(decide(make(EPOCH, hexToBytes('02'.repeat(16))), EPOCH, book(), s3)), 'ACCEPTED');
});

test('F9 the replay record outlives the window: a replay on the last day the window allows is a DUPLICATE; one day later it is refused by the WINDOW, not by a forgotten record', () => {
  const store = new FakeStore();
  const e = 20_000;
  const pt = make(e);
  assert.equal(dropReason(decide(pt, e, book(), store)), 'ACCEPTED');
  assert.equal(dropReason(decide(pt, e + W, book(), store)), 'duplicate', 'the last epoch the window still allows');
  assert.equal(dropReason(decide(pt, e + W + 1, book(), store)), 'epoch-window', 'one later: the window answers');
  assert.equal(store.live.get(`${ID1}.${bytesToHex(NONCE)}`), e + W + 1, 'the record is kept until the window can no longer admit that epoch');
});

test('F10 only a message that PASSED the MAC can take a replay slot; an empty or malformed book fails closed and never throws', () => {
  const store = new FakeStore();
  const bad = make().slice();
  bad[30] ^= 1;
  for (let i = 0; i < 5; i++) decide(bad, EPOCH, book(), store);
  decide(make(0), EPOCH, book(), store); // outside the window
  decide(new Uint8Array(10), EPOCH, book(), store);
  assert.equal(store.claims, 0, 'junk claims nothing');
  const s2 = new FakeStore();
  const forged = make().slice();
  forged[50] ^= 1; // the REAL message's nonce, a wrong MAC (a byte of m)
  assert.equal(dropReason(decide(forged, EPOCH, book(), s2)), 'no-match');
  assert.equal(s2.claims, 0, 'a forged envelope takes no replay slot');
  assert.equal(dropReason(decide(make(), EPOCH, book(), s2)), 'ACCEPTED', 'and a forged envelope that reused the real nonce did not pre-claim it: the real message is shown');
  assert.equal(dropReason(decide(make(), EPOCH, [{ passId: ID1, pass: new Uint8Array(5) }], store)), 'no-match', 'a malformed pass under the named id never matches and never throws');
  assert.equal(dropReason(decide(make(), EPOCH, [{ passId: 'zz', pass: 'nope' as unknown as Uint8Array }, ...book()], store)), 'ACCEPTED', 'a malformed entry for ANOTHER id is never consulted and does not stop the good ones');
  assert.equal(store.claims, 1);
});

test('F11 the decision never throws and changes none of its inputs, whatever it is handed', () => {
  for (const j of [undefined, null, 7, 'x', {}, [], new Uint8Array(0), new Uint8Array(57), new Uint8Array(5000)]) {
    const d = decide(j);
    assert.equal(d.accept, false);
  }
  const pt = make();
  const copy = pt.slice();
  const b = book();
  const bookCopy = b.map((x) => bytesToHex(x.pass));
  decide(pt, EPOCH, b);
  assert.equal(bytesToHex(pt), bytesToHex(copy), 'the plaintext is untouched');
  assert.deepEqual(b.map((x) => bytesToHex(x.pass)), bookCopy, 'the passes are untouched');
  const accepted = decide(pt);
  assert.ok(accepted.accept);
  accepted.body.fill(0);
  assert.equal(bytesToHex(pt), bytesToHex(copy), 'the returned body is a copy: changing it does not change the input');
});

test('F12 the arguments that are programmer errors THROW: no epoch length, no envelope life, an epoch or a time that is not a whole number, a book or a store that is missing', () => {
  const ok = { plaintext: make(), mailboxId: MBX, nowEpoch: EPOCH, epochMs: EPOCH_MS, envelopeTtlMs: TTL_MS, book: book(), dedupe: new FakeStore() };
  assert.doesNotThrow(() => decideGated(ok));
  for (const bad of [0, -1, 1.5, Number.NaN, undefined, '1000']) assert.throws(() => decideGated({ ...ok, epochMs: bad as number }), `epochMs ${String(bad)}`);
  for (const bad of [0, -1, 1.5, Number.NaN, undefined]) assert.throws(() => decideGated({ ...ok, envelopeTtlMs: bad as number }), `ttl ${String(bad)}`);
  for (const bad of [-1, 1.5, Number.NaN, undefined]) assert.throws(() => decideGated({ ...ok, nowEpoch: bad as number }), `nowEpoch ${String(bad)}`);
  assert.throws(() => decideGated({ ...ok, book: undefined as unknown as GateBookEntry[] }));
  assert.throws(() => decideGated({ ...ok, dedupe: undefined as unknown as GateDedupeStore }));
  assert.equal(windowEpochs(1000, 3000), 3);
  assert.equal(windowEpochs(1000, 3001), 4);
  assert.throws(() => windowEpochs(0, 3000));
});

test('F14 the LABEL decides which pass is tried: a valid MAC under pass A with the label of pass B is dropped; an unknown or blocked label is dropped before any MAC; one MAC per message, never a scan', () => {
  const underAWithLabelB = make(EPOCH, NONCE, BODY, PASS, MBX, OTHER_ID);
  assert.equal(dropReason(decide(underAWithLabelB)), 'no-match', 'the MAC is valid for pass A, but the label names pass B: B is tried, and fails');
  const underBWithLabelA = make(EPOCH, NONCE, BODY, OTHER_PASS, MBX, PASS_ID);
  assert.equal(dropReason(decide(underBWithLabelA)), 'no-match');
  assert.equal(dropReason(decide(make(EPOCH, NONCE, BODY, PASS, MBX, hexToBytes('cc'.repeat(16))))), 'unknown-pass', 'a label that is not in the book');
  assert.equal(dropReason(decide(make(), EPOCH, [{ passId: ID2, pass: OTHER_PASS }])), 'unknown-pass', 'a label of a pass that was removed (a block)');
  // zero work for an unknown label: a pass that counts every read of its bytes is never touched, and IS touched when its own label arrives (the control)
  const reads = { n: 0 };
  const counting = new Proxy(PASS.slice(), {
    get(t, k) {
      reads.n += 1;
      const v = Reflect.get(t, k, t) as unknown;
      return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(t) : v;
    },
  });
  decide(make(EPOCH, NONCE, BODY, PASS, MBX, hexToBytes('dd'.repeat(16))), EPOCH, [{ passId: ID1, pass: counting }, { passId: ID2, pass: OTHER_PASS }]);
  assert.equal(reads.n, 0, 'an unknown label computes nothing: no pass in the book was read');
  decide(make(EPOCH, NONCE, BODY, PASS, MBX, OTHER_ID), EPOCH, [{ passId: ID1, pass: counting }, { passId: ID2, pass: OTHER_PASS }]);
  assert.equal(reads.n, 0, 'a label that names ANOTHER pass reads only that pass, not this one');
  const viaLabel = decide(make(), EPOCH, [{ passId: ID1, pass: counting }]);
  assert.ok(reads.n > 0, 'control: the pass named by the label IS read');
  assert.ok(viaLabel.accept, 'and the counting pass works as a pass');
  for (let i = 0; i < 16 * 8; i++) {
    const bad = make().slice();
    bad[1 + (i >> 3)] ^= 1 << (i & 7);
    assert.equal(decide(bad).accept, false, `label bit ${i}`);
  }
  const code = noComments(source());
  const fn = /export function decideGated\([\s\S]*?\n\}\n/.exec(code);
  assert.ok(fn, 'decideGated found');
  assert.equal((fn[0].match(/verifyGateInnerMac\(/g) ?? []).length, 1, 'exactly one MAC check in the decision');
  assert.doesNotMatch(fn[0], /for\s*\([^)]*\bbook\b|\bbook\.(some|filter|map|forEach|reduce)\(/, 'the book is not walked to try each pass');
});

test('F15 the BOOK contract: every listed entry is live (the function reads only the id and the pass, never a state), a removal is how a block works, and with a duplicated id the FIRST entry wins', () => {
  const stateful = [
    { passId: ID1, pass: PASS.slice(), blocked: true, spare: true, state: 'blocked' },
    { passId: ID2, pass: OTHER_PASS.slice(), blocked: true },
  ] as unknown as GateBookEntry[];
  assert.equal(dropReason(decide(make(), EPOCH, stateful)), 'ACCEPTED', 'a property called blocked or spare on an entry is NOT read: the caller passes only live passes');
  assert.equal(dropReason(decide(buildGatedPlaintext(OTHER_PASS, OTHER_ID, MBX, EPOCH, hexToBytes('33'.repeat(16)), BODY), EPOCH, stateful)), 'ACCEPTED');
  assert.equal(dropReason(decide(make(), EPOCH, book().slice(1))), 'unknown-pass', 'the way to block is to take the entry out of the list');
  const dup: GateBookEntry[] = [{ passId: ID1, pass: PASS.slice() }, { passId: ID1, pass: OTHER_PASS.slice() }];
  assert.equal(dropReason(decide(make(), EPOCH, dup)), 'ACCEPTED', 'two entries with one id: the FIRST is the one tried');
  assert.equal(dropReason(decide(make(EPOCH, NONCE, BODY, OTHER_PASS), EPOCH, dup)), 'no-match', 'and the second is never tried (unique ids are the pass store\'s invariant, not this function\'s)');
  const code = noComments(source());
  const fn = /export function decideGated\([\s\S]*?\n\}\n/.exec(code);
  assert.ok(fn);
  assert.doesNotMatch(fn[0], /\b(blocked|spare|state|assigned|revoked)\b/, 'no state is read inside the decision');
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
const shipped = (): string[] => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  return files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f));
};

test('F13 dark and pure: no shipped file imports the module but the v2 transport, (4d-1) the v2 send planner, the roll-frame codec and the giver\'s set sender; it reads no clock, no environment, no storage, does no I/O, defines no domain string, and imports only the gate primitives, the noble hashes and the constant-time helper', () => {
  const importers = shipped().filter((f) => f.slice(REPO.length + 1) !== SRC && /gate-frame/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  // FLIPPED by 4d-1 (was ONE importer, the v2 transport): the pure v2 send planner builds the sender's frame with buildGatedPlaintext; nothing calls it yet
  // FLIPPED: the roll-frame codec is the third. It takes the gate part's sizes and parseGateFrame, so that it can refuse to seal a frame without a gate part; it decides nothing and nothing calls it yet
  // FLIPPED by M3: the sender of the giver's set is the fourth. It takes parseGateFrame only, to read back which pass its own frame names before it seals; it builds no frame itself
  assert.deepEqual(importers, ['src/lib/sync/mailbox-v2-transport.ts', 'src/lib/sync/roll-frame/roll-frame.ts', 'src/lib/sync/send-giver-set.ts', 'src/lib/sync/v2-send-plan.ts'], 'FOUR importers of the frame code, the roll-frame codec and: the v2 transport (receive) and, since 4d-1, the v2 send planner (dark: the flag is a constant false and nothing calls the planner)');
  assert.match(readFileSync(join(REPO, 'src/lib/sync/send-giver-set.ts'), 'utf8'), /^import \{ parseGateFrame \} from '\.\.\/crypto\/gate-frame';$/m, 'the giver\'s set sender takes the reader and nothing that builds a frame');
  const code = noComments(source());
  for (const banned of [/\bfetch\(/, /XMLHttpRequest/, /indexedDB/, /localStorage|sessionStorage/, /\bconsole\./, /process\.env/, /Date\.now\(|new Date\(/, /Math\.random|getRandomValues/, /(^|[^\w'-])window\b(?![\w'-])|\bdocument\b/]) assert.doesNotMatch(code, banned, String(banned));
  assert.doesNotMatch(code, /['"`]svrnty:/, 'it defines no domain string: the three domains live in gate-token.ts');
  const imports = [...code.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
  for (const i of imports) assert.match(i, /^(@noble\/hashes\/|\.\/ct-equal$|\.\/gate-token$)/, `import ${i}`);
  assert.match(code, /verifyGateInnerMac\(/, 'the MAC is checked with the primitives constant-time verify');
});
