// src/lib/trust/bond-crypto.test.ts
// Gate for the byte crypto of Trust's second phase: the transcript hash, the bond key, the two confirms and the 81-byte message.
// The known answers are pinned as hex AND recomputed here with node:crypto from the written formulas, without any helper of the app.
// Run: npx tsx --test src/lib/trust/bond-crypto.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, hkdfSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  BOND_CONFIRM_LABEL,
  BOND_G_MAX,
  BOND_KEY_LABEL,
  BOND_MSG_LEN,
  BOND_RANDOM_LEN,
  BOND_RID_LEN,
  TRANSCRIPT_LABEL,
  bondConfirm,
  bondRid,
  decodeBondMsg,
  deriveBondKey,
  encodeBondMsg,
  newBondRandom,
  transcriptHash,
  transcriptHashOf,
  verifyBondConfirm,
  type BondMsg,
} from './bond-crypto';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const seq = (from: number, n: number) => Uint8Array.from({ length: n }, (_, i) => (from + i) & 0xff);
const filled = (n: number, v: number) => new Uint8Array(n).fill(v);
const flip = (b: Uint8Array, at: number, bit = 0) => {
  const c = b.slice();
  c[at] ^= 1 << bit;
  return c;
};
const bad = <T>(v: unknown) => v as T;

// The fixed inputs of every known answer. The initiator has the HIGHER id on purpose: ordering the ids by value gives another hash.
const FP_INIT = 'fedcba9876543210'.repeat(4);
const FP_RESP = '0123456789abcdef'.repeat(4);
const FP_THIRD = '5a'.repeat(32);
const G = 0x01020304; // 16909060: four different bytes, so the byte order shows
const RUN_ID = seq(0x00, 32);
const SHARED = seq(0x20, 32);
const PAIR_KEY = seq(0x40, 32);
const R_INIT = seq(0x60, 32);
const R_RESP = seq(0x80, 32);

const KAT_TH = '0c2c5dfa042052ea16591f4f498e3737fc7e006dab1d6c6a0de1266e16d47b70';
const KAT_TH_G0 = '5508a47060175df0028082d8e6c9e72a1a9bc229ffa4a708a024e534bd218ebf';
const KAT_KEY = 'cf58172ddb86d34164ee896f1ff6c226c062f963a0ae37e0eb2adcb3921c26b1';
const KAT_CONFIRM_INIT = '6223d27eabf697415737894e617fe5190b38fc63a9706b966e3a20709e6e4044';
const KAT_CONFIRM_RESP = 'b437e7f9c050a711556fb3de48fbc938fe359a23336cf541fb6abaa0bb3ab4ab';

const T = { fpInitiator: FP_INIT, fpResponder: FP_RESP, g: G, runId: RUN_ID, shared: SHARED };
const TH = () => transcriptHash(T);
// The key as each phone asks for it: its own id and r first.
const asInit = () => ({ pairKey: PAIR_KEY, fpMine: FP_INIT, fpPeer: FP_RESP, rMine: R_INIT, rPeer: R_RESP, runId: RUN_ID, transcriptHash: TH(), g: G });
const asResp = () => ({ pairKey: PAIR_KEY, fpMine: FP_RESP, fpPeer: FP_INIT, rMine: R_RESP, rPeer: R_INIT, runId: RUN_ID, transcriptHash: TH(), g: G });
const KEY = () => deriveBondKey(asInit());

// The formulas again, with node:crypto and nothing of the app.
const lp = (b: Uint8Array) => {
  const l = Buffer.alloc(4);
  l.writeUInt32BE(b.length);
  return Buffer.concat([l, b]);
};
const s = (x: string) => Buffer.from(x, 'utf8');
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const u64 = (n: number) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const refTH = (label: string, g: number) =>
  createHash('sha256').update(Buffer.concat([s(label), lp(s(FP_INIT)), lp(s(FP_RESP)), u32(g), RUN_ID, SHARED])).digest();
const refKey = (label: string, th: Uint8Array) =>
  Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.concat([lp(PAIR_KEY), lp(R_RESP), lp(R_INIT)]), // the responder has the lower id here
      Buffer.alloc(0),
      Buffer.concat([lp(s(label)), lp(s(FP_RESP)), lp(s(FP_INIT)), lp(th), lp(RUN_ID), u64(G)]),
      32,
    ),
  );
const refConfirm = (label: string, key: Uint8Array, fp: string) =>
  createHmac('sha256', key).update(Buffer.concat([lp(s(label)), lp(s(fp)), u64(G)])).digest();

test('KAT: the transcript hash, pinned and recomputed', () => {
  assert.equal(TRANSCRIPT_LABEL, 'svrnty:trust-transcript:v1');
  assert.equal(hex(TH()), KAT_TH);
  assert.equal(hex(TH()), refTH('svrnty:trust-transcript:v1', G).toString('hex'));
  assert.equal(hex(transcriptHash({ ...T, g: 0 })), KAT_TH_G0);
  assert.equal(TH().length, 32);
});

test('KAT: the bond key, pinned and recomputed', () => {
  assert.equal(BOND_KEY_LABEL, 'svrnty:bond-key:v1');
  assert.equal(hex(KEY()), KAT_KEY);
  assert.equal(hex(KEY()), refKey('svrnty:bond-key:v1', Buffer.from(KAT_TH, 'hex')).toString('hex'));
  assert.equal(KEY().length, 32);
});

test('KAT: the two confirms, pinned and recomputed', () => {
  assert.equal(BOND_CONFIRM_LABEL, 'svrnty:bond-confirm:v1');
  const key = Buffer.from(KAT_KEY, 'hex');
  assert.equal(hex(bondConfirm(KEY(), FP_INIT, G)), KAT_CONFIRM_INIT);
  assert.equal(hex(bondConfirm(KEY(), FP_RESP, G)), KAT_CONFIRM_RESP);
  assert.equal(KAT_CONFIRM_INIT, refConfirm('svrnty:bond-confirm:v1', key, FP_INIT).toString('hex'));
  assert.equal(KAT_CONFIRM_RESP, refConfirm('svrnty:bond-confirm:v1', key, FP_RESP).toString('hex'));
  assert.equal(bondConfirm(KEY(), FP_INIT, G).length, 32);
});

test('ORDER: the transcript hash names the initiator first; swapping the two roles gives another hash and another key', () => {
  const swapped = transcriptHash({ ...T, fpInitiator: FP_RESP, fpResponder: FP_INIT });
  assert.notEqual(hex(swapped), KAT_TH);
  assert.notEqual(hex(deriveBondKey({ ...asInit(), transcriptHash: swapped })), KAT_KEY);
  assert.notEqual(hex(deriveBondKey({ ...asResp(), transcriptHash: swapped })), KAT_KEY);
});

test('ORDER: both phones compute one transcript hash from their own side of the match', () => {
  const onInitiator = transcriptHashOf({ peer: FP_RESP, g: G, runId: RUN_ID, shared: SHARED, role: 'initiator' }, FP_INIT);
  const onResponder = transcriptHashOf({ peer: FP_INIT, g: G, runId: RUN_ID, shared: SHARED, role: 'responder' }, FP_RESP);
  assert.equal(hex(onInitiator), KAT_TH);
  assert.equal(hex(onResponder), KAT_TH);
  // The same match read with the wrong role is the swapped hash, not this one.
  const wrongRole = transcriptHashOf({ peer: FP_RESP, g: G, runId: RUN_ID, shared: SHARED, role: 'responder' }, FP_INIT);
  assert.notEqual(hex(wrongRole), KAT_TH);
  assert.equal(hex(wrongRole), hex(transcriptHash({ ...T, fpInitiator: FP_RESP, fpResponder: FP_INIT })));
  for (const role of ['', 'Initiator', 'both', undefined, null, 1]) {
    assert.throws(() => transcriptHashOf({ peer: FP_RESP, g: G, runId: RUN_ID, shared: SHARED, role: bad(role) }, FP_INIT), /unknown role/);
  }
});

test('ORDER: either role, one key; the r values follow the ids, not the roles', () => {
  assert.equal(hex(deriveBondKey(asInit())), KAT_KEY);
  assert.equal(hex(deriveBondKey(asResp())), KAT_KEY);
  // Each r given to the other person is another key, and both phones would still agree on it: only the pinned value tells them apart.
  const crossed = deriveBondKey({ ...asInit(), rMine: R_RESP, rPeer: R_INIT });
  assert.notEqual(hex(crossed), KAT_KEY);
  // The other way round (the initiator has the LOWER id): the two phones still agree.
  const th = transcriptHash({ ...T, fpInitiator: FP_RESP, fpResponder: FP_INIT });
  const a = deriveBondKey({ ...asInit(), fpMine: FP_RESP, fpPeer: FP_INIT, transcriptHash: th });
  const b = deriveBondKey({ ...asResp(), fpMine: FP_INIT, fpPeer: FP_RESP, transcriptHash: th });
  assert.equal(hex(a), hex(b));
  assert.notEqual(hex(a), KAT_KEY);
});

test('BINDING: the transcript hash changes with every input', () => {
  const seen = new Set<string>([KAT_TH]);
  const add = (name: string, h: Uint8Array) => {
    assert.ok(!seen.has(hex(h)), `${name} did not change the hash`);
    seen.add(hex(h));
  };
  add('another initiator', transcriptHash({ ...T, fpInitiator: FP_THIRD }));
  add('another responder', transcriptHash({ ...T, fpResponder: FP_THIRD }));
  for (const g of [0, 1, 256, 65536, 2 ** 24, G + 1, BOND_G_MAX]) add(`g ${g}`, transcriptHash({ ...T, g }));
  for (const at of [0, 15, 16, 31]) add(`run id byte ${at}`, transcriptHash({ ...T, runId: flip(RUN_ID, at) }));
  for (const at of [0, 15, 16, 31]) add(`shared byte ${at}`, transcriptHash({ ...T, shared: flip(SHARED, at) }));
  add('run id and shared exchanged', transcriptHash({ ...T, runId: SHARED, shared: RUN_ID }));
});

test('BINDING: the bond key changes with every input', () => {
  const seen = new Set<string>([KAT_KEY]);
  const add = (name: string, k: Uint8Array) => {
    assert.ok(!seen.has(hex(k)), `${name} did not change the key`);
    seen.add(hex(k));
  };
  for (const at of [0, 31]) add(`pair key byte ${at}`, deriveBondKey({ ...asInit(), pairKey: flip(PAIR_KEY, at) }));
  for (const at of [0, 31]) add(`my r byte ${at}`, deriveBondKey({ ...asInit(), rMine: flip(R_INIT, at) }));
  for (const at of [0, 31]) add(`the other r byte ${at}`, deriveBondKey({ ...asInit(), rPeer: flip(R_RESP, at) }));
  for (const at of [0, 31]) add(`run id byte ${at}`, deriveBondKey({ ...asInit(), runId: flip(RUN_ID, at) }));
  for (const at of [0, 31]) add(`transcript hash byte ${at}`, deriveBondKey({ ...asInit(), transcriptHash: flip(TH(), at) }));
  for (const g of [0, 1, G + 1, BOND_G_MAX]) add(`g ${g}`, deriveBondKey({ ...asInit(), g }));
  add('another peer', deriveBondKey({ ...asInit(), fpPeer: FP_THIRD }));
  add('another me', deriveBondKey({ ...asInit(), fpMine: FP_THIRD }));
});

test('BINDING: a confirm changes with the key, the sender and the break counter', () => {
  const k = KEY();
  assert.notEqual(hex(bondConfirm(k, FP_INIT, G)), hex(bondConfirm(k, FP_RESP, G)), 'the two people never have the same confirm');
  assert.notEqual(hex(bondConfirm(k, FP_INIT, G)), hex(bondConfirm(k, FP_INIT, G + 1)));
  assert.notEqual(hex(bondConfirm(k, FP_INIT, G)), hex(bondConfirm(k, FP_INIT, 0)));
  assert.notEqual(hex(bondConfirm(k, FP_INIT, G)), hex(bondConfirm(flip(k, 0), FP_INIT, G)));
  assert.notEqual(hex(bondConfirm(k, FP_INIT, G)), hex(bondConfirm(flip(k, 31, 7), FP_INIT, G)));
});

test('SEPARATION: the hash, the key and the two confirms of one exchange are four different values, each under its own label', () => {
  const values = [KAT_TH, KAT_KEY, KAT_CONFIRM_INIT, KAT_CONFIRM_RESP];
  assert.equal(new Set(values).size, 4);
  const labels = [TRANSCRIPT_LABEL, BOND_KEY_LABEL, BOND_CONFIRM_LABEL];
  assert.equal(new Set(labels).size, 3);
  const th = Buffer.from(KAT_TH, 'hex');
  const key = Buffer.from(KAT_KEY, 'hex');
  // Each value computed under another purpose's label is not the value this module gives.
  for (const other of [BOND_KEY_LABEL, BOND_CONFIRM_LABEL]) assert.notEqual(refTH(other, G).toString('hex'), hex(TH()));
  for (const other of [TRANSCRIPT_LABEL, BOND_CONFIRM_LABEL]) assert.notEqual(refKey(other, th).toString('hex'), hex(KEY()));
  for (const other of [TRANSCRIPT_LABEL, BOND_KEY_LABEL]) {
    assert.notEqual(refConfirm(other, key, FP_INIT).toString('hex'), hex(bondConfirm(KEY(), FP_INIT, G)));
    assert.notEqual(refConfirm(other, key, FP_RESP).toString('hex'), hex(bondConfirm(KEY(), FP_RESP, G)));
  }
  // The key is not a confirm of the pair key, and a confirm is not the key derivation run on the bond key.
  assert.notEqual(hex(bondConfirm(PAIR_KEY, FP_INIT, G)), KAT_KEY);
  assert.notEqual(hex(deriveBondKey({ ...asInit(), pairKey: KEY() })), KAT_CONFIRM_INIT);
});

test('GUARD: ids must be two different 64-character lower-case hex strings', () => {
  const wrong = ['', 'ab', FP_INIT.slice(1), FP_INIT + '0', FP_INIT.toUpperCase(), 'g' + FP_INIT.slice(1), ' ' + FP_INIT.slice(1), FP_INIT + '\n'];
  // The last one is a list holding a good id: as text it reads like the id itself, and it is still refused.
  for (const id of [...wrong, undefined, null, 7, seq(0, 32), [FP_INIT]]) {
    assert.throws(() => transcriptHash({ ...T, fpInitiator: bad(id) }), /64-hex id/);
    assert.throws(() => transcriptHash({ ...T, fpResponder: bad(id) }), /64-hex id/);
    assert.throws(() => deriveBondKey({ ...asInit(), fpMine: bad(id) }), /64-hex id/);
    assert.throws(() => deriveBondKey({ ...asInit(), fpPeer: bad(id) }), /64-hex id/);
    assert.throws(() => bondConfirm(KEY(), bad(id), G), /64-hex id/);
    assert.throws(() => transcriptHashOf({ peer: FP_RESP, g: G, runId: RUN_ID, shared: SHARED, role: 'initiator' }, bad(id)), /64-hex id/);
    assert.throws(() => transcriptHashOf({ peer: bad(id), g: G, runId: RUN_ID, shared: SHARED, role: 'initiator' }, FP_INIT), /64-hex id/);
  }
  assert.throws(() => transcriptHash({ ...T, fpResponder: FP_INIT }), /the same/);
  assert.throws(() => deriveBondKey({ ...asInit(), fpPeer: FP_INIT }), /the same/);
  assert.throws(() => transcriptHashOf({ peer: FP_INIT, g: G, runId: RUN_ID, shared: SHARED, role: 'responder' }, FP_INIT), /the same/);
});

// Fault this catches: the id check made looser (capitals let through, the length not checked) or an id tidied up instead of refused. Two
// spellings of one person must never both be taken: they would hash to different values, or hide a caller that skipped its own check.
test('GUARD: an id in another spelling is refused in either place, never tidied up; the canonical form is accepted', () => {
  const match = { g: G, runId: RUN_ID, shared: SHARED };
  const takesTwoIds: Array<[string, (first: string, second: string) => Uint8Array]> = [
    ['transcriptHash', (first, second) => transcriptHash({ ...T, fpInitiator: first, fpResponder: second })],
    ['transcriptHashOf, initiator', (first, second) => transcriptHashOf({ ...match, peer: second, role: 'initiator' }, first)],
    ['transcriptHashOf, responder', (first, second) => transcriptHashOf({ ...match, peer: second, role: 'responder' }, first)],
    ['deriveBondKey', (first, second) => deriveBondKey({ ...asInit(), fpMine: first, fpPeer: second })],
  ];
  const spellings: Array<[string, (id: string) => string]> = [
    ['capitals', (id) => id.toUpperCase()],
    ['colons', (id) => id.replace(/..(?=.)/g, '$&:')],
    ['63 characters', (id) => id.slice(0, 63)],
    ['65 characters', (id) => id + '0'],
    ['a character that is not hex', (id) => id.slice(0, 40) + 'g' + id.slice(41)],
  ];
  assert.equal(spellings[1][1](FP_INIT).length, 95, '32 pairs and 31 colons');
  for (const [name, call] of takesTwoIds) {
    assert.equal(call(FP_INIT, FP_RESP).length, 32, `${name}: the canonical form is accepted`);
    for (const [what, respell] of spellings) {
      assert.throws(() => call(respell(FP_INIT), FP_RESP), /is not a 64-hex id/, `${name}: first id, ${what}`);
      assert.throws(() => call(FP_INIT, respell(FP_RESP)), /is not a 64-hex id/, `${name}: second id, ${what}`);
    }
  }
});

test('GUARD: the break counter is a whole number from 0 to 2^31', () => {
  assert.equal(BOND_G_MAX, 2147483648);
  for (const g of [0, 1, BOND_G_MAX]) {
    assert.equal(transcriptHash({ ...T, g }).length, 32);
    assert.equal(deriveBondKey({ ...asInit(), g }).length, 32);
    assert.equal(bondConfirm(KEY(), FP_INIT, g).length, 32);
  }
  for (const g of [-1, 0.5, BOND_G_MAX + 1, 2 ** 32, 2 ** 32 + G, NaN, Infinity, '1', null, undefined, BigInt(1)]) {
    assert.throws(() => transcriptHash({ ...T, g: bad(g) }), /bad break counter/);
    assert.throws(() => deriveBondKey({ ...asInit(), g: bad(g) }), /bad break counter/);
    assert.throws(() => bondConfirm(KEY(), FP_INIT, bad(g)), /bad break counter/);
  }
});

test('GUARD: every byte field has exactly its length', () => {
  for (const n of [0, 16, 31, 33, 64]) {
    const b = filled(n, 1);
    assert.throws(() => transcriptHash({ ...T, runId: b }), /the run id is not 32 bytes/);
    assert.throws(() => transcriptHash({ ...T, shared: b }), /the shared value is not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), pairKey: b }), /the pair key is not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), rMine: b }), /my random value is not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), rPeer: b }), /the other random value is not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), runId: b }), /the run id is not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), transcriptHash: b }), /the transcript hash is not 32 bytes/);
    assert.throws(() => bondConfirm(b, FP_INIT, G), /the bond key is not 32 bytes/);
    assert.throws(() => bondRid(b), /the run id is not 32 bytes/);
  }
  // Not bytes at all: a hex string or a plain array of the right length is refused too.
  for (const v of [KAT_TH, Array.from(RUN_ID), null, undefined]) {
    assert.throws(() => transcriptHash({ ...T, runId: bad(v) }), /not 32 bytes/);
    assert.throws(() => transcriptHash({ ...T, shared: bad(v) }), /not 32 bytes/);
    assert.throws(() => deriveBondKey({ ...asInit(), pairKey: bad(v) }), /not 32 bytes/);
    assert.throws(() => bondConfirm(bad(v), FP_INIT, G), /not 32 bytes/);
  }
});

test('VERIFY: a confirm passes only for the right key, sender and counter', () => {
  const k = KEY();
  const fromInit = bondConfirm(k, FP_INIT, G);
  const fromResp = bondConfirm(k, FP_RESP, G);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, fromInit), true);
  assert.equal(verifyBondConfirm(k, FP_RESP, G, fromResp), true);
  // A phone checks with the OTHER person's id, so its own confirm sent back to it does not pass.
  assert.equal(verifyBondConfirm(k, FP_RESP, G, fromInit), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, fromResp), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G + 1, fromInit), false);
  assert.equal(verifyBondConfirm(flip(k, 5), FP_INIT, G, fromInit), false);
  assert.equal(verifyBondConfirm(k, FP_THIRD, G, fromInit), false);
  for (let at = 0; at < 32; at++) {
    for (let bit = 0; bit < 8; bit++) assert.equal(verifyBondConfirm(k, FP_INIT, G, flip(fromInit, at, bit)), false, `byte ${at} bit ${bit}`);
  }
  assert.equal(verifyBondConfirm(k, FP_INIT, G, new Uint8Array(32)), false);
});

test('VERIFY: anything malformed is false, never a throw', () => {
  const k = KEY();
  const good = bondConfirm(k, FP_INIT, G);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, good.subarray(0, 31)), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, Uint8Array.from([...good, 0])), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, new Uint8Array(0)), false);
  // The same 32 numbers, but not bytes: refused.
  assert.equal(verifyBondConfirm(k, FP_INIT, G, bad(Array.from(good))), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, bad(hex(good))), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, bad(null)), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, G, bad(undefined)), false);
  assert.equal(verifyBondConfirm(k.subarray(0, 31), FP_INIT, G, good), false);
  assert.equal(verifyBondConfirm(bad(null), FP_INIT, G, good), false);
  assert.equal(verifyBondConfirm(k, 'nobody', G, good), false);
  assert.equal(verifyBondConfirm(k, FP_INIT, -1, good), false);
});

test('GUARD: confirms are compared with the shared constant-time helper; the length prefix comes through trust-fill; nothing is signed', () => {
  const src = readFileSync(new URL('./bond-crypto.ts', import.meta.url), 'utf8');
  assert.match(src, /import \{ ctEqual \} from '\.\.\/crypto\/ct-equal';/);
  assert.match(src, /return ctEqual\(bondConfirm\(kAB, fpSender, g\), confirm\);/);
  assert.equal(src.split('ctEqual(').length - 1, 1, 'one comparison of secret-dependent bytes, the shared helper');
  assert.doesNotMatch(src, /\^ \w+\[i\]|function (ctEqual|bytesEq|sameBytes)\(/, 'no private byte compare');
  assert.match(src, /import \{ FILL_BODY_LEN, fillBody, lpBin, lpStr \} from '\.\/trust-fill';/);
  assert.doesNotMatch(src, /lp(Bin|Str)[^;]*from '\.\.\/crypto\/lp-tlv'/, 'the length prefix is taken through trust-fill only');
  assert.doesNotMatch(src, /function lp/, 'no private length prefix');
  assert.doesNotMatch(src, /Math\.random/);
  assert.doesNotMatch(src, /@noble\/curves|\.sign\(|\bverify\(|subtle\./, 'no signature and no curve operation');
});

const RID = filled(16, 0xa1);
const R = filled(32, 0xb2);
const CONFIRM = filled(32, 0xc3);
const EVERY: BondMsg[] = [
  { type: 0 },
  { type: 1, rid: RID, r: R },
  { type: 2, rid: RID, r: R, confirm: CONFIRM },
  { type: 3, rid: RID, confirm: CONFIRM },
  { type: 4 },
];

test('CODEC: every type is 81 bytes, starts with its type byte and reads back as itself', () => {
  assert.equal(BOND_MSG_LEN, 81);
  assert.equal(BOND_RID_LEN, 16);
  for (const m of EVERY) {
    const b = encodeBondMsg(m);
    assert.ok(b instanceof Uint8Array);
    assert.equal(b.length, 81, `type ${m.type}`);
    assert.equal(b[0], m.type);
    assert.deepEqual(decodeBondMsg(b), m, `type ${m.type}`);
  }
  // A filler and a break read back as the bare type: no field of the random bytes is handed up.
  assert.deepEqual(Object.keys(decodeBondMsg(encodeBondMsg({ type: 0 }))), ['type']);
  assert.deepEqual(Object.keys(decodeBondMsg(encodeBondMsg({ type: 4 }))), ['type']);
});

test('CODEC: the layout is type 1 | rid 16 | a 32 | b 32, pinned byte for byte', () => {
  const A1 = 'a1'.repeat(16);
  const B2 = 'b2'.repeat(32);
  const C3 = 'c3'.repeat(32);
  assert.equal(hex(encodeBondMsg({ type: 2, rid: RID, r: R, confirm: CONFIRM })), '02' + A1 + B2 + C3);
  assert.equal(hex(encodeBondMsg({ type: 1, rid: RID, r: R })).slice(0, 98), '01' + A1 + B2);
  assert.equal(hex(encodeBondMsg({ type: 3, rid: RID, confirm: CONFIRM })).slice(0, 98), '03' + A1 + C3);
  // Reading: the same places, whatever the writer did.
  const raw = Uint8Array.from([2, ...seq(0x10, 16), ...seq(0x30, 32), ...seq(0x70, 32)]);
  assert.deepEqual(decodeBondMsg(raw), { type: 2, rid: seq(0x10, 16), r: seq(0x30, 32), confirm: seq(0x70, 32) });
  raw[0] = 1;
  assert.deepEqual(decodeBondMsg(raw), { type: 1, rid: seq(0x10, 16), r: seq(0x30, 32) });
  raw[0] = 3;
  assert.deepEqual(decodeBondMsg(raw), { type: 3, rid: seq(0x10, 16), confirm: seq(0x30, 32) });
  raw[0] = 4;
  assert.deepEqual(decodeBondMsg(raw), { type: 4 });
});

test('CODEC: 10,000 fillers all differ', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 10000; i++) seen.add(hex(encodeBondMsg({ type: 0 })));
  assert.equal(seen.size, 10000);
});

test('CODEC: every byte a message does not use is fresh random', () => {
  // [type, first unused byte, end of the unused range]
  const unused: Array<[BondMsg, number, number]> = [
    [{ type: 0 }, 1, 81],
    [{ type: 1, rid: RID, r: R }, 49, 81],
    [{ type: 3, rid: RID, confirm: CONFIRM }, 49, 81],
    [{ type: 4 }, 1, 81],
  ];
  for (const [m, from, to] of unused) {
    const samples = Array.from({ length: 64 }, () => encodeBondMsg(m));
    for (let i = from; i < to; i++) {
      assert.ok(new Set(samples.map((x) => x[i])).size > 1, `type ${m.type}: byte ${i} never changes`);
    }
    assert.equal(new Set(samples.map(hex)).size, 64, `type ${m.type}: two encodings were equal`);
  }
  // A break is a type byte and random bytes: nothing of the run, no counter, no time.
  const twoBreaks = [encodeBondMsg({ type: 4 }), encodeBondMsg({ type: 4 })];
  assert.notEqual(hex(twoBreaks[0].subarray(1, 17)), hex(twoBreaks[1].subarray(1, 17)));
});

test('CODEC: a wrong length reads as a filler, with bytes cut off or bytes added', () => {
  for (const m of EVERY) {
    const b = encodeBondMsg(m);
    for (let n = 0; n <= 200; n++) {
      if (n === 81) continue;
      const other = new Uint8Array(n);
      other.set(b.subarray(0, Math.min(n, 81)));
      assert.deepEqual(decodeBondMsg(other), { type: 0 }, `type ${m.type} at length ${n}`);
    }
  }
  const key = encodeBondMsg({ type: 1, rid: RID, r: R });
  assert.deepEqual(decodeBondMsg(Uint8Array.from([...key, 0])), { type: 0 }, 'one trailing byte');
  assert.deepEqual(decodeBondMsg(Uint8Array.from([...key, ...key])), { type: 0 }, 'two messages in one body');
  assert.deepEqual(decodeBondMsg(key.subarray(0, 80)), { type: 0 }, 'one byte short');
  assert.deepEqual(decodeBondMsg(key.subarray(0, 49)), { type: 0 }, 'cut after the used fields');
  assert.deepEqual(decodeBondMsg(new Uint8Array(0)), { type: 0 });
});

test('CODEC: the reserved types 5 and 6 and every unknown type read as a filler', () => {
  const b = encodeBondMsg({ type: 2, rid: RID, r: R, confirm: CONFIRM });
  for (let t = 0; t < 256; t++) {
    b[0] = t;
    const m = decodeBondMsg(b);
    if (t >= 1 && t <= 4) assert.equal(m.type, t);
    else assert.deepEqual(m, { type: 0 }, `type byte ${t}`);
  }
});

test('CODEC: reading never throws, whatever it is given', () => {
  class Hostile extends Uint8Array {
    subarray(): never {
      throw new Error('boom');
    }
  }
  const hostile = new Hostile(81);
  hostile[0] = 1;
  assert.deepEqual(decodeBondMsg(hostile), { type: 0 });
  // 81 numbers that are not bytes: not a message.
  const numbers = Array.from(encodeBondMsg({ type: 1, rid: RID, r: R }));
  assert.deepEqual(decodeBondMsg(bad(numbers)), { type: 0 });
  // The same for a break, which has no field to read: 81 numbers starting with 4 are still not a message.
  assert.deepEqual(decodeBondMsg(bad(Array.from(encodeBondMsg({ type: 4 })))), { type: 0 });
  assert.deepEqual(decodeBondMsg(bad({ length: 81, 0: 4 })), { type: 0 });
  for (const v of [null, undefined, 0, 81, '', '\u0001'.repeat(81), {}, { length: 81, 0: 1 }, [], new ArrayBuffer(81), new Uint16Array(81)]) {
    assert.deepEqual(decodeBondMsg(bad(v)), { type: 0 });
  }
});

test('CODEC: what is read is a copy of the body, not a view of it', () => {
  const b = encodeBondMsg({ type: 2, rid: RID, r: R, confirm: CONFIRM });
  const m = decodeBondMsg(b);
  b.fill(0);
  assert.deepEqual(m, { type: 2, rid: RID, r: R, confirm: CONFIRM });
  const b3 = encodeBondMsg({ type: 3, rid: RID, confirm: CONFIRM });
  const m3 = decodeBondMsg(b3);
  b3.fill(0);
  assert.deepEqual(m3, { type: 3, rid: RID, confirm: CONFIRM });
  const b1 = encodeBondMsg({ type: 1, rid: RID, r: R });
  const m1 = decodeBondMsg(b1);
  b1.fill(0);
  assert.deepEqual(m1, { type: 1, rid: RID, r: R });
  // A Node Buffer hands out views when sliced: its fields are still copies, and plain byte arrays.
  const buf = Buffer.from(encodeBondMsg({ type: 2, rid: RID, r: R, confirm: CONFIRM }));
  const mb = decodeBondMsg(buf);
  assert.equal(mb.type, 2);
  if (mb.type === 2) for (const f of [mb.rid, mb.r, mb.confirm]) assert.equal(Object.getPrototypeOf(f), Uint8Array.prototype);
  buf.fill(0);
  assert.deepEqual(mb, { type: 2, rid: RID, r: R, confirm: CONFIRM });
});

test('CODEC: writing refuses a field of the wrong length and a type it does not know', () => {
  for (const n of [0, 15, 17, 32]) {
    const rid = filled(n, 1);
    assert.throws(() => encodeBondMsg({ type: 1, rid, r: R }), /the run tag is not 16 bytes/);
    assert.throws(() => encodeBondMsg({ type: 2, rid, r: R, confirm: CONFIRM }), /the run tag is not 16 bytes/);
    assert.throws(() => encodeBondMsg({ type: 3, rid, confirm: CONFIRM }), /the run tag is not 16 bytes/);
  }
  for (const n of [0, 16, 31, 33]) {
    const x = filled(n, 1);
    assert.throws(() => encodeBondMsg({ type: 1, rid: RID, r: x }), /the random value is not 32 bytes/);
    assert.throws(() => encodeBondMsg({ type: 2, rid: RID, r: x, confirm: CONFIRM }), /the random value is not 32 bytes/);
    assert.throws(() => encodeBondMsg({ type: 2, rid: RID, r: R, confirm: x }), /the confirm is not 32 bytes/);
    assert.throws(() => encodeBondMsg({ type: 3, rid: RID, confirm: x }), /the confirm is not 32 bytes/);
  }
  assert.throws(() => encodeBondMsg(bad({ type: 1, rid: RID })), /the random value is not 32 bytes/);
  assert.throws(() => encodeBondMsg(bad({ type: 3, rid: RID, r: R })), /the confirm is not 32 bytes/);
  for (const t of [5, 6, 7, 255, -1, 0.5, '1', undefined]) {
    assert.throws(() => encodeBondMsg(bad({ type: t, rid: RID, r: R, confirm: CONFIRM })), /unknown message type/, `type ${String(t)}`);
  }
  assert.throws(() => encodeBondMsg(bad(null)));
  // The fields handed in are not changed.
  encodeBondMsg({ type: 2, rid: RID, r: R, confirm: CONFIRM });
  assert.equal(hex(RID), 'a1'.repeat(16));
  assert.equal(hex(R), 'b2'.repeat(32));
  assert.equal(hex(CONFIRM), 'c3'.repeat(32));
});

test('RID: the run tag is the first 16 bytes of the run id, as a copy', () => {
  assert.equal(hex(bondRid(RUN_ID)), '000102030405060708090a0b0c0d0e0f');
  const runId = seq(0x40, 32);
  const rid = bondRid(runId);
  runId.fill(0);
  assert.equal(hex(rid), '404142434445464748494a4b4c4d4e4f');
  const fromBuffer = Buffer.from(seq(0x40, 32));
  const rid2 = bondRid(fromBuffer);
  fromBuffer.fill(0);
  assert.equal(hex(rid2), '404142434445464748494a4b4c4d4e4f');
  assert.equal(Object.getPrototypeOf(rid2), Uint8Array.prototype);
});

test('RANDOM: a fresh 32 bytes every time', () => {
  assert.equal(BOND_RANDOM_LEN, 32);
  const seen = new Set<string>();
  const samples: Uint8Array[] = [];
  for (let i = 0; i < 1000; i++) {
    const r = newBondRandom();
    assert.ok(r instanceof Uint8Array);
    assert.equal(r.length, 32);
    seen.add(hex(r));
    if (i < 64) samples.push(r);
  }
  assert.equal(seen.size, 1000);
  for (let i = 0; i < 32; i++) assert.ok(new Set(samples.map((x) => x[i])).size > 1, `byte ${i} never changes`);
  const src = readFileSync(new URL('./bond-crypto.ts', import.meta.url), 'utf8');
  assert.match(src, /return crypto\.getRandomValues\(new Uint8Array\(BOND_RANDOM_LEN\)\);/);
});
