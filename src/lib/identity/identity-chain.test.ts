import { readFileSync } from 'node:fs';
import {
  encodeFirst, encodeChange, readFirst, readFirstKeys, readChange, safetyNumberInput,
  type Answer, type First,
} from './identity-chain';

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { sealToMailbox } from '../crypto/mailbox-envelope';

const join = (...parts: Uint8Array[]) => Buffer.concat(parts);
function framed(label: string) {
  const bytes = Buffer.from(label);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(bytes.length);
  return join(length, bytes);
}
function hash(bytes: Uint8Array, label?: string) {
  const digest = createHash('sha256');
  if (label) digest.update(framed(label));
  return digest.update(bytes).digest();
}
function keys(n: number) {
  const sign = ed25519.keygen(Buffer.alloc(32, n));
  const enc = x25519.keygen(Buffer.alloc(32, n + 1));
  const kem = ml_kem1024.keygen(Buffer.alloc(64, n + 2));
  const sig = ml_dsa87.keygen(Buffer.alloc(32, n + 3));
  return {
    pubs: join(sign.publicKey, sig.publicKey),
    keys: join(sign.publicKey, enc.publicKey, kem.publicKey, sig.publicKey),
    secret: { sign: sign.secretKey, sig: sig.secretKey },
    mailbox: { x25519Pub: enc.publicKey, mlkem1024Pub: kem.publicKey },
  };
}
const root = keys(1), daily = keys(5), next = keys(9), authority = keys(13);
function signature(role: string, body: Uint8Array, signer: Pick<typeof root, 'secret'>) {
  const message = join(framed(`svrnty:identity-${role}:v1`), body);
  return join(ed25519.sign(message, signer.secret.sign),
    ml_dsa87.sign(message, signer.secret.sig));
}
const did = hash(root.keys), fp = hash(daily.keys);
const commitment = hash(authority.pubs, 'svrnty:identity-authority:v1');
const state = (body: Uint8Array) => hash(body, 'svrnty:identity-state:v1');
const genesis = join(Buffer.of(1, 0), root.keys, fp, commitment);
function changeBody(count: number) {
  return join(Buffer.of(1, 1), did, Buffer.of(0, 0, 0, 1), state(genesis), next.keys,
    authority.pubs, commitment, Buffer.of(count),
    ...Array.from({ length: count }, (_, i) => join(Buffer.alloc(32, i), Buffer.of(1 + i % 2))));
}
function signed(body: Buffer, signer: Pick<typeof root, 'secret'> = next) {
  return join(body, signature('change-authority', body, authority), signature('change-new', body, signer),
    body[1] === 1 ? signature('change-before', body, daily) : Buffer.alloc(0));
}
function value<T>(result: { ok: true; value: T } | { ok: false; reason: string }) {
  assert.ok(result.ok, result.ok ? '' : result.reason);
  return result.value;
}
function flip(bytes: Uint8Array, at: number) {
  const copy = Buffer.from(bytes);
  copy[at] ^= 1;
  return copy;
}
const initial = {
  rootKeys: root.keys, rootSecret: root.secret, everydayKeys: daily.keys,
  everydaySecret: daily.secret, authorityPubs: authority.pubs,
};
const packet = value(encodeFirst(initial));
const first = value(readFirst(packet.first));
const context = { first, beforeKeys: daily.keys };
const changeInput = {
  ...context, kind: 1 as const, number: 1, before: first.stateHash, newKeys: next.keys,
  newSecret: next.secret, authorityPubs: authority.pubs, authoritySecret: authority.secret,
  beforeSecret: daily.secret, handover: first.authorityHash, answers: [] as Answer[],
};
const both = value(encodeChange(changeInput));
const words = value(encodeChange({ ...changeInput, kind: 2 }));
const read = (bytes: Uint8Array) => readChange(bytes, context);
const documents = [
  { bytes: packet.first, parse: readFirst },
  { bytes: packet.firstKeys, parse: (bytes: Uint8Array) => readFirstKeys(bytes, first) },
  { bytes: both, parse: read }, { bytes: words, parse: read },
];

test('sealed documents fit the mailbox budget', async () => {
  for (const count of [0, 16]) {
    const answers = Array.from({ length: count }, (_, i): Answer => ({ hash: Buffer.alloc(32, i), verb: i % 2 ? 2 : 1 }));
    const change = value(encodeChange({ ...changeInput, answers }));
    const raw = join(packet.first, change);
    const blob = JSON.stringify(await sealToMailbox(raw, daily.mailbox));
    const size = Buffer.byteLength(JSON.stringify({ r: Buffer.alloc(32).toString('base64'), blob }));
    console.log({ count, first: packet.first.length, change: change.length, raw: raw.length, sealed: Buffer.byteLength(blob), size });
    assert.ok(size <= 49152);
  }
});

test('exact lengths', () => {
  for (const { bytes, parse } of documents) {
    assert.ok(parse(bytes).ok);
    for (const altered of [bytes.slice(0, -1), join(bytes, Buffer.of(0))]) {
      assert.deepEqual(parse(altered), { ok: false, reason: 'length' });
    }
  }
});

test('every field is bound', () => {
  const answered = signed(changeBody(1));
  const offsets = [[0, 1, 2, 34, 66, 1634, 4226, 4258, 4290], [0, 32, 64, 1632, 4224],
    [0, 1, 2, 37, 38, 70, 102, 134, 1702, 4294, 4326, 6918, 6950, 6951, 6983, 6984, 11675, 16366]];
  for (const [i, { bytes, parse }] of [...documents.slice(0, 2), { bytes: answered, parse: read }].entries()) {
    assert.ok(parse(bytes).ok);
    for (const at of offsets[i]) assert.equal(parse(flip(bytes, at)).ok, false, `document ${i} offset ${at}`);
  }
  for (const n of [0, 0x80000000, 0xffffffff]) {
    const body = changeBody(0);
    body.writeUInt32BE(n, 34);
    assert.deepEqual(read(signed(body)), { ok: false, reason: 'number' });
  }
  assert.ok(encodeChange({ ...changeInput, number: 0x7fffffff }).ok);
  for (const signer of [daily, root]) {
    assert.deepEqual(encodeChange({ ...changeInput, newKeys: signer.keys, newSecret: signer.secret }),
      { ok: false, reason: 'keys' });
  }
  assert.deepEqual(encodeFirst({ ...initial, everydayKeys: root.keys, everydaySecret: root.secret }),
    { ok: false, reason: 'keys' });
});

test('both signature halves are mandatory', () => {
  for (const [i, start] of [4290, 4224, 6951, 11642, 16333].entries()) {
    const { bytes, parse } = documents[Math.min(i, 2)];
    for (const half of [0, 64]) {
      assert.deepEqual(parse(flip(bytes, start + half)), { ok: false, reason: 'signature' });
    }
  }
});

const roles = [
  { role: 'first-root', signer: root, doc: documents[0], offset: 4290, body: genesis },
  { role: 'first-everyday', signer: daily, doc: documents[1], offset: 4224, body: genesis },
  { role: 'change-authority', signer: authority, doc: documents[2], offset: 6951, body: changeBody(0) },
  { role: 'change-new', signer: next, doc: documents[2], offset: 11642, body: changeBody(0) },
  { role: 'change-before', signer: daily, doc: documents[2], offset: 16333, body: changeBody(0) },
];
for (const { role, signer, doc, offset, body } of roles) {
  test(`${role} rejects every other domain`, () => {
    for (const other of roles) {
      if (other.role === role) continue;
      const replaced = Buffer.from(doc.bytes);
      replaced.set(signature(other.role, body, signer), offset);
      assert.deepEqual(doc.parse(replaced), { ok: false, reason: 'signature' }, other.role);
    }
  });
}

const parts = [
  ['sign', 0, 32], ['enc', 32, 64], ['kem', 64, 1632], ['sig', 1632, 4224],
] as const;
for (const [part, start, end] of parts) {
  function reuse(source: typeof root) {
    const mixed = Buffer.from(next.keys);
    source.keys.copy(mixed, start, start, end);
    const secret = {
      sign: part === 'sign' ? source.secret.sign : next.secret.sign,
      sig: part === 'sig' ? source.secret.sig : next.secret.sig,
    };
    return { keys: mixed, secret };
  }

  if (part === 'sign' || part === 'sig') {
    const mixed = reuse(authority);
    test(`new keys reject authority ${part}`, () => {
      const body = changeBody(0);
      mixed.keys.copy(body, 70);
      assert.deepEqual(read(signed(body, mixed)), { ok: false, reason: 'keys' });
    });

    test(`everyday keys reject authority ${part}`, () => {
      const result = encodeFirst({ ...initial, everydayKeys: mixed.keys, everydaySecret: mixed.secret });
      assert.deepEqual(result, { ok: false, reason: 'keys' });
    });

    test(`root keys reject authority ${part}`, () => {
      const result = encodeFirst({ ...initial, rootKeys: mixed.keys, rootSecret: mixed.secret });
      assert.deepEqual(result, { ok: false, reason: 'keys' });
    });
  }

  test(`first keys reject reused root ${part}`, () => {
    const mixed = reuse(root);
    const body = join(Buffer.of(1, 0), root.keys, hash(mixed.keys), commitment);
    const parsed = value(readFirst(join(body, signature('first-root', body, root))));
    const proof = join(mixed.keys, signature('first-everyday', body, mixed));
    assert.deepEqual(readFirstKeys(proof, parsed), { ok: false, reason: 'keys' });
  });

  for (const [name, source] of [['root', root], ['previous', daily]] as const) {
    test(`change rejects reused ${name} ${part}`, () => {
      const mixed = reuse(source);
      const body = changeBody(0);
      mixed.keys.copy(body, 70);
      assert.deepEqual(read(signed(body, mixed)), { ok: false, reason: 'keys' });
    });
  }
}

test('a change can retire everyday keys shared with the authority', () => {
  const previous = join(authority.pubs.subarray(0, 32), daily.keys.subarray(32, 1632), authority.pubs.subarray(32));
  const origin = join(Buffer.of(1, 0), root.keys, hash(previous), commitment);
  const legacy = value(readFirst(join(origin, signature('first-root', origin, root))));
  const proof = join(previous, signature('first-everyday', origin, authority));
  const beforeKeys = value(readFirstKeys(proof, legacy)).currentKeys;
  const body = changeBody(0);
  state(origin).copy(body, 38);
  const bytes = join(body, signature('change-authority', body, authority),
    signature('change-new', body, next), signature('change-before', body, authority));
  const result = readChange(bytes, { first: legacy, beforeKeys });
  assert.equal(result.ok && result.value.weight, 'both');
});

for (const kind of [1, 2]) {
  test(`kind ${kind} requires the authority committed by first`, () => {
    const other = keys(21);
    const body = changeBody(0);
    body[1] = kind;
    other.pubs.copy(body, 4294);
    const bytes = join(body, signature('change-authority', body, other), signature('change-new', body, next),
      kind === 1 ? signature('change-before', body, daily) : Buffer.alloc(0));
    assert.deepEqual(read(bytes), { ok: false, reason: 'authority' });
  });
}

test('first rejects the root fingerprint as the everyday fingerprint', () => {
  const body = join(Buffer.of(1, 0), root.keys, did, commitment);
  const bytes = join(body, signature('first-root', body, root));
  assert.deepEqual(readFirst(bytes), { ok: false, reason: 'keys' });
});

for (const [name, doc] of [
  ['first', documents[0]], ['first keys', documents[1]],
  ['change', { bytes: signed(changeBody(2)), parse: read }],
] as const) {
  test(`${name} retains every field after the input is erased`, () => {
    const input = new Uint8Array(doc.bytes);
    const result = doc.parse(input);
    assert.ok(result.ok);
    const snapshot = structuredClone(result);
    input.fill(0);
    assert.deepEqual(result, snapshot);
  });
}

test('kind swaps fail in both directions', () => {
  const shortened = Buffer.from(both.slice(0, -4691));
  shortened[1] = 2;
  const extended = join(words, both.slice(-4691));
  extended[1] = 1;
  for (const bytes of [shortened, extended]) assert.deepEqual(read(bytes), { ok: false, reason: 'signature' });
});

test('old cosigner cannot replace the previous keys', () => {
  const body = changeBody(0);
  body.writeUInt32BE(2, 34);
  state(changeBody(0)).copy(body, 38);
  const successor = keys(17);
  successor.keys.copy(body, 70);
  const stale = join(body, signature('change-authority', body, authority),
    signature('change-new', body, successor), signature('change-before', body, daily));
  assert.deepEqual(readChange(stale, { first, beforeKeys: next.keys }), { ok: false, reason: 'signature' });
});

test('missing previous keys reduce weight', () => {
  const result = value(readChange(both, { first, beforeKeys: null }));
  assert.equal(result.weight, 'words');
  assert.equal(result.cosigned, 'unchecked');
  assert.equal(value(read(both)).weight, 'both');
});

test('unrelated identity is refused', () => {
  const other = value(encodeFirst({ ...initial, rootKeys: next.keys, rootSecret: next.secret }));
  const foreign = value(encodeChange({ ...changeInput, first: value(readFirst(other.first)),
    newKeys: root.keys, newSecret: root.secret, before: state(other.first.slice(0, 4290)) }));
  assert.deepEqual(read(foreign), { ok: false, reason: 'did' });
});

test('distinct first states can share an identity', () => {
  const second = value(encodeFirst({ ...initial, everydayKeys: next.keys, everydaySecret: next.secret }));
  const parsed = value(readFirst(second.first));
  assert.deepEqual(first.did, parsed.did);
  assert.notDeepEqual(first.stateHash, parsed.stateHash);
});

test('zero predecessor is recovery only', () => {
  const body = changeBody(0);
  body.fill(0, 38, 70);
  assert.deepEqual(read(signed(body)), { ok: false, reason: 'before' });
  body[1] = 2;
  assert.equal(value(read(signed(body))).weight, 'words');
});

test('changed handover is unsupported', () => {
  assert.deepEqual(read(signed(flip(changeBody(0), 6918))), { ok: false, reason: 'unsupported' });
});

test('answer count order uniqueness and verbs', () => {
  for (const count of [0, 16]) assert.equal(value(read(signed(changeBody(count)))).answers.length, count);
  const invalid = [changeBody(17), changeBody(1), changeBody(1), changeBody(2), changeBody(2), changeBody(1)];
  invalid[1][6983] = 0;
  invalid[2][6983] = 3;
  invalid[3].fill(0, 6984, 7016);
  invalid[4][6951] = 2;
  invalid[5][1] = 2;
  for (const body of invalid) assert.deepEqual(read(signed(body)), { ok: false, reason: 'answers' });
});

test('shared prefixes do not bind identities or keys', () => {
  assert.deepEqual(read(signed(flip(changeBody(0), 33))), { ok: false, reason: 'did' });
  const body = flip(genesis, 4257);
  const parsed = value(readFirst(join(body, signature('first-root', body, root))));
  const proof = join(daily.keys, signature('first-everyday', body, daily));
  assert.deepEqual(readFirstKeys(proof, parsed), { ok: false, reason: 'fingerprint' });
});

test('first alone has no current keys', () => {
  const absent: 'currentKeys' extends keyof First ? false : true = true;
  assert.ok(absent && !('currentKeys' in first));
  // @ts-expect-error A verified key bundle is required.
  assert.equal(safetyNumberInput(first.did).ok, false);
});

test('safety input binds identity and current keys', () => {
  const input = value(safetyNumberInput(did, daily.keys));
  assert.deepEqual(input, value(safetyNumberInput(first.did, value(readFirstKeys(packet.firstKeys, first)).currentKeys)));
  assert.notDeepEqual(input, value(safetyNumberInput(did, next.keys)));
  assert.notDeepEqual(input, value(safetyNumberInput(flip(did, 31), daily.keys)));
});

test('public keys alone do not prove possession', () => {
  const forged = join(daily.keys, signature('first-everyday', genesis, root));
  assert.deepEqual(readFirstKeys(forged, first), { ok: false, reason: 'signature' });
  const body = changeBody(0);
  const fake = join(both.slice(0, 11642), signature('change-new', body, daily), both.slice(16333));
  assert.deepEqual(read(fake), { ok: false, reason: 'signature' });
});

test('fixed seeds match independent byte encoding', () => {
  const same = (actual: Uint8Array, expected: Uint8Array) => assert.deepEqual(Buffer.from(actual), expected);
  assert.equal(packet.first.length, 4290 + 4691);
  assert.equal(packet.firstKeys.length, 4224 + 4691);
  same(packet.first.subarray(0, 4290), genesis);
  same(packet.firstKeys.subarray(0, 4224), daily.keys);
  same(first.did, did);
  same(first.fingerprint, fp);
  same(first.authorityHash, commitment);
  same(first.stateHash, state(genesis));
  const answers: Answer[] = [{ hash: Buffer.alloc(32), verb: 1 }, { hash: Buffer.alloc(32, 1), verb: 2 }];
  const encoded = value(encodeChange({ ...changeInput, answers }));
  const body = changeBody(2);
  assert.equal(encoded.length, body.length + 3 * 4691);
  same(encoded.subarray(0, body.length), body);
  for (const { role, signer, doc, offset } of roles) {
    const change = doc === documents[2];
    const start = change ? body.length + offset - 6951 : offset;
    const sig = (change ? encoded : doc.bytes).subarray(start, start + 4691);
    const message = join(framed(`svrnty:identity-${role}:v1`), change ? body : genesis);
    assert.ok(ed25519.verify(sig.subarray(0, 64), message, signer.pubs.subarray(0, 32)), role);
    assert.ok(ml_dsa87.verify(sig.subarray(64), message, signer.pubs.subarray(32)), role);
  }
  const parsed = value(read(encoded));
  same(parsed.did, did);
  same(hash(parsed.newKeys), hash(next.keys));
  same(hash(parsed.authorityPubs, 'svrnty:identity-authority:v1'), commitment);
  same(parsed.stateHash, state(changeBody(2)));
});

test('random signatures preserve the state hash', () => {
  const again = value(encodeChange(changeInput));
  const a = value(read(both)), b = value(read(again));
  assert.ok(!Buffer.from(both.subarray(6951)).equals(again.subarray(6951)) &&
    Buffer.from(a.stateHash).equals(b.stateHash));
});

test('pure imports and confined authority secret', () => {
  const source = readFileSync('src/lib/identity/identity-chain.ts', 'utf8');
  assert.deepEqual(Array.from(source.matchAll(/from '([^']+)'/g), match => match[1]), [
    '@noble/curves/ed25519.js', '@noble/post-quantum/ml-dsa.js', '@noble/hashes/sha2.js',
    '@noble/hashes/utils.js', '@noble/curves/utils.js', '../format/envelope', '../crypto/lp-tlv', './fingerprint',
  ]);
  assert.equal(source.match(/\bimport\b/g)?.length, 8);
  assert.doesNotMatch(source, /\b(?:console|fetch|XMLHttpRequest|WebSocket|require|import\s*\()/);
  assert.deepEqual(source.split('\n').filter(line => line.includes('authoritySecret')).map(line => line.trim()), [
    'authoritySecret: Secret; newSecret: Secret; beforeSecret?: Secret;',
    'const bytes = concatBytes(body, sign(DOMAIN_CHANGE_AUTHORITY, body, input.authoritySecret),',
  ]);
  assert.deepEqual(Object.keys(encodeChange(changeInput)), ['ok', 'value']);
});
