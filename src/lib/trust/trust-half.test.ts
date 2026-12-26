import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import ts from 'typescript';
import { lpBin } from '../crypto/lp-tlv';
import { knowSlotKey, myKnowSlot } from './know-slot';
import { trustLineKey } from './trust-line-slot';
import {
  TRUST_FIELD_BYTES, TrustHalfError, type TrustHalfErrorCode,
  makeTrustField, newRestoreNumber, newTrustShare, readTrustField, trustBondKey, trustHalfFits,
} from './trust-half';

// Fixed inputs and answers from python3 scripts/trust-half-kat.py.
const K = hexToBytes('1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100');
const lo = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f';
const hi = '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f';
const other = '45'.repeat(32);
const lowShare = hexToBytes('c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf');
const highShare = hexToBytes('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f');
const own = hexToBytes('808182838485868788898a8b8c8d8e8f');
const echo = hexToBytes('909192939495969798999a9b9c9d9e9f');
const low = { K, myFp: lo, peerFp: hi, g: 1, share: lowShare, fits: true, own, echo };
const high = { K, myFp: hi, peerFp: lo, g: 1, share: highShare, fits: true, own: echo, echo: own };

function send(args: Parameters<typeof makeTrustField>[0]) {
  return readTrustField(makeTrustField(args));
}

function bond(sender: typeof low, peerShare: Uint8Array) {
  return trustBondKey({ ...sender, myShare: sender.share, peerShare });
}

const answers = [
  {
    sender: low, g: 0,
    half: 'd997e80128f87126078f72d97fee0c093d051b70123acb661a9ef1a18cebdeb9',
    field: '00000000c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfd997e80128f87126078f72d97fee0c093d051b70123acb661a9ef1a18cebdeb9808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
    bond: 'e0abda929cf4127fe44208ea4fab1353ab4f8f59b34a463b749deca193a30ebe',
  },
  {
    sender: high, g: 0,
    half: '3a3a3a3562d7a0b5c60a22e8561668c4d2823ca0c43b5fc59418b5ccd792f7d8',
    field: '00000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f3a3a3a3562d7a0b5c60a22e8561668c4d2823ca0c43b5fc59418b5ccd792f7d8909192939495969798999a9b9c9d9e9f808182838485868788898a8b8c8d8e8f',
    bond: 'e0abda929cf4127fe44208ea4fab1353ab4f8f59b34a463b749deca193a30ebe',
  },
  {
    sender: low, g: 1,
    half: '4b104dbfdef6c382c616e8a5e2145e0d68fb118ff6b037a0dff2e376a182de82',
    field: '00000001c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf4b104dbfdef6c382c616e8a5e2145e0d68fb118ff6b037a0dff2e376a182de82808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
    bond: '77c60ebf11ae7fee1230661afccf6e6f69cac22b6c145ae013315054ea9ad83d',
  },
  {
    sender: high, g: 1,
    half: '03f3dea00c84fb12210a9f2dff40550ac9212418ba7d03da5e2d74df2528e289',
    field: '00000001404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f03f3dea00c84fb12210a9f2dff40550ac9212418ba7d03da5e2d74df2528e289909192939495969798999a9b9c9d9e9f808182838485868788898a8b8c8d8e8f',
    bond: '77c60ebf11ae7fee1230661afccf6e6f69cac22b6c145ae013315054ea9ad83d',
  },
  {
    sender: low, g: 4294967295,
    half: 'cf3f4cd4b97e842b917ebbb8b77aed9fa05566b1c6ef37986127f2f66d330641',
    field: 'ffffffffc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfcf3f4cd4b97e842b917ebbb8b77aed9fa05566b1c6ef37986127f2f66d330641808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
    bond: 'cd92dccbc286dcdf0d7d7994076883103d4a68cf65b849540e2f31252ba45c76',
  },
  {
    sender: high, g: 4294967295,
    half: '682f3b63621fc15cc3734177df0a763d285eaa15c592a0ff68d255db0d73d1ad',
    field: 'ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f682f3b63621fc15cc3734177df0a763d285eaa15c592a0ff68d255db0d73d1ad909192939495969798999a9b9c9d9e9f808182838485868788898a8b8c8d8e8f',
    bond: 'cd92dccbc286dcdf0d7d7994076883103d4a68cf65b849540e2f31252ba45c76',
  },
];

test('independent known answers for both senders and three counters', () => {
  for (const { sender, g, half, field, bond: key } of answers) {
    const args = { ...sender, g };
    const bytes = makeTrustField(args);
    assert.equal(bytesToHex(bytes), field);
    const parsed = readTrustField(bytes);
    assert.equal(parsed.g, g);
    assert.equal(bytesToHex(parsed.half), half);
    assert.equal(bytesToHex(bond(args, sender === low ? highShare : lowShare)), key);
  }
});

test('both phones accept the peer and derive the same bond key', () => {
  const a = send(low);
  const b = send(high);
  assert.ok(trustHalfFits({ ...high, field: a }));
  assert.ok(trustHalfFits({ ...low, field: b }));
  assert.deepEqual(bond(low, b.share), bond(high, a.share));
});

test('a reflected half fails', () => {
  for (const phone of [low, high]) assert.equal(trustHalfFits({ ...phone, field: send(phone) }), false);
});

test('higher and lower counters fail even after relabeling a real half', () => {
  const field = send(low);
  for (const g of [0, 2]) {
    assert.equal(trustHalfFits({ ...high, g, field }), false);
    assert.equal(trustHalfFits({ ...high, g, field: { ...field, g } }), false);
  }
});

test('another key, another pair or one changed bit fails', () => {
  const field = send(low);
  const key = K.slice();
  key[0] ^= 1;
  assert.equal(trustHalfFits({ ...high, K: key, field }), false);
  assert.equal(trustHalfFits({ ...high, myFp: other, field }), false);
  assert.equal(trustHalfFits({ ...high, peerFp: other, field }), false);
  for (const part of ['share', 'half'] as const) {
    for (const i of [0, 16, 31]) {
      const changed = field[part].slice();
      changed[i] ^= 1;
      assert.equal(trustHalfFits({ ...high, field: { ...field, [part]: changed } }), false);
    }
  }
});

test('without a yes, 200 fields have fresh shares and halves and none fits', () => {
  const shares = new Set<string>();
  const halves = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const field = send({ ...low, share: null, fits: false });
    assert.equal(trustHalfFits({ ...high, field }), false);
    shares.add(bytesToHex(field.share));
    halves.add(bytesToHex(field.half));
  }
  assert.equal(shares.size, 200);
  assert.equal(halves.size, 200);
});

test('unchecked keys keep the share but send fresh random halves', () => {
  const halves = new Set<string>();
  for (let i = 0; i < 200; i++) {
    const field = send({ ...low, fits: false });
    assert.deepEqual(field.share, lowShare);
    assert.equal(trustHalfFits({ ...high, field }), false);
    halves.add(bytesToHex(field.half));
  }
  assert.equal(halves.size, 200);
});

function refuses(code: TrustHalfErrorCode, call: () => unknown) {
  assert.throws(call, (err: unknown) => {
    assert.ok(err instanceof TrustHalfError);
    assert.equal(err.code, code);
    assert.equal(err.message, `trust-half: ${code}`);
    return true;
  });
}

function malformed(size: number): Uint8Array[] {
  return [new Uint8Array(size - 1), new Uint8Array(size + 1), new Uint16Array(size),
    Array(size), undefined, 'x'.repeat(size)] as Uint8Array[];
}

test('missing share and malformed inputs throw typed errors', () => {
  const field = send(low);
  const shares = { myShare: lowShare, peerShare: highShare };
  function rejectPair(code: TrustHalfErrorCode, changes: Partial<typeof low>) {
    const args = { ...low, ...changes };
    refuses(code, () => makeTrustField(args));
    refuses(code, () => makeTrustField({ ...args, share: null, fits: false }));
    refuses(code, () => trustHalfFits({ ...args, field }));
    refuses(code, () => trustBondKey({ ...args, ...shares }));
  }
  refuses('missing-share', () => makeTrustField({ ...low, share: null }));
  for (const fits of [1, 0, 'false', undefined, null] as unknown as boolean[]) {
    refuses('bad-fits', () => makeTrustField({ ...low, fits }));
  }
  for (const key of [...malformed(32), null!]) rejectPair('bad-key', { K: key });
  rejectPair('self-pair', { peerFp: lo });
  for (const fp of [lo.slice(1), hi + '0', lo.toUpperCase(), lo + '\n', 'g'.repeat(64), null!, undefined!]) {
    rejectPair('bad-fingerprint', { myFp: fp });
    rejectPair('bad-fingerprint', { peerFp: fp });
  }
  for (const g of [-1, 2 ** 32, 0.1, NaN, Infinity, '1', null, undefined] as number[]) {
    rejectPair('bad-g', { g });
    refuses('bad-g', () => trustHalfFits({ ...high, field: { ...field, g } }));
  }
  refuses('bad-field', () => trustHalfFits({ ...high, field: null! }));
  for (const bad of [...malformed(32), null!]) {
    if (bad !== null) refuses('bad-share', () => makeTrustField({ ...low, share: bad, fits: false }));
    refuses('bad-share', () => trustBondKey({ ...low, ...shares, myShare: bad }));
    refuses('bad-share', () => trustBondKey({ ...low, ...shares, peerShare: bad }));
    refuses('bad-share', () => trustHalfFits({ ...high, field: { ...field, share: bad } }));
    refuses('bad-half', () => trustHalfFits({ ...high, field: { ...field, half: bad } }));
  }
  for (const bad of malformed(16)) {
    for (const name of ['own', 'echo'] as const) {
      refuses(`bad-${name}`, () => makeTrustField({ ...low, [name]: bad }));
      refuses(`bad-${name}`, () => trustHalfFits({ ...high, field: { ...field, [name]: bad } }));
    }
  }
});

test('every choice uses exactly 100 bytes', () => {
  assert.equal(TRUST_FIELD_BYTES, 100);
  for (const choice of [low, { ...low, fits: false }, { ...low, fits: false, share: null }]) {
    for (const a of [own, null]) for (const b of [echo, null]) {
      assert.equal(makeTrustField({ ...choice, own: a, echo: b }).length, 100);
    }
  }
  for (const bad of [...malformed(100), null!]) refuses('bad-field', () => readTrustField(bad));
});

test('the reader copies every part even from a Buffer at an offset', () => {
  const expected = send(low);
  for (const bytes of [new Uint8Array(102), Buffer.alloc(102)]) {
    bytes.set(makeTrustField(low), 1);
    const field = readTrustField(bytes.subarray(1, 101));
    bytes.fill(0);
    assert.deepEqual(field, expected);
  }
});

test('restore numbers travel, zeros mean none and fresh numbers skip zeros', t => {
  const field = send(low);
  assert.deepEqual(field.own, own);
  assert.deepEqual(field.echo, echo);
  for (const none of [null, new Uint8Array(16)]) {
    const empty = send({ ...low, own: none, echo: none });
    assert.equal(empty.own, null);
    assert.equal(empty.echo, null);
  }
  assert.equal(newTrustShare().length, 32);
  assert.notDeepEqual(newTrustShare(), newTrustShare());
  let draws = 0;
  t.mock.method(globalThis.crypto, 'getRandomValues', (bytes: Uint8Array) => {
    assert.equal(bytes.length, 16);
    bytes[15] = Math.max(0, ++draws - 2);
    return bytes;
  });
  assert.deepEqual(newRestoreNumber(), hexToBytes('00'.repeat(15) + '01'));
  assert.equal(draws, 3);
});

test('Know slots and trust-line keys stay separate from halves and bond keys', () => {
  for (const sender of [low, high]) {
    const { myFp, peerFp } = sender;
    const { half } = send(sender);
    const key = bond(sender, sender === low ? highShare : lowShare);
    const slot = myKnowSlot({ K, myFp, peerFp, viewerFp: other });
    for (const value of [slot, trustLineKey(K, lo, hi, 'alpha'), trustLineKey(K, lo, hi, 'beta')]) {
      assert.notDeepEqual(half, value);
      assert.notDeepEqual(key, value);
    }
    // Reusing the Know label would reuse its key even though the outputs differ.
    const input = concatBytes(lpBin(hexToBytes(myFp)), lpBin(Uint8Array.of(0, 0, 0, 1)), lpBin(sender.share));
    assert.notDeepEqual(half, hmac(sha256, knowSlotKey(K, lo, hi), input));
  }
});

test('a standing yes repeats share and half while an absent share repeats neither', () => {
  for (const share of [lowShare, null]) {
    const args = { ...low, share, fits: share !== null };
    const first = send(args);
    const second = send({ ...args, own: null, echo: null });
    const compare: (a: Uint8Array, b: Uint8Array) => void = share ? assert.deepEqual : assert.notDeepEqual;
    compare(first.share, second.share);
    compare(first.half, second.half);
  }
});

test('only the Trust field derives the bond key and it imports only crypto helpers and Noble', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const source = readFileSync(new URL('./trust-half.ts', import.meta.url), 'utf8');
  for (const { fileName } of ts.preProcessFile(source, true, true).importedFiles) {
    assert.match(fileName, /^(?:\.\.\/crypto\/|@noble\/)/);
    assert.ok(!fileName.split('/').slice(1).includes('..'));
  }
  for (const path of readdirSync(root, { recursive: true, encoding: 'utf8' })) {
    if (path === join('lib', 'trust', 'trust-half.ts') || /\.test\.[^.]+$/.test(path)) continue;
    const file = join(root, path);
    if (!statSync(file).isFile()) continue;
    const text = readFileSync(file, 'utf8');
    assert.doesNotMatch(text, /trust-half-bond/, path);
    assert.doesNotMatch(text, /export\s+(?:default\s+)?(?:async\s+)?(?:(?:function|const|let|var)\s+|\{[^}]*?)\w*bondKey\b/i, path);
  }
});
