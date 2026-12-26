// src/lib/trust/giver-set-wire.test.ts
// The giver's set as it travels: one fixed-size body, a MAC under the set's pair key over every field (both fingerprints and the relay origin included), and a reader that checks the
// length before it parses and takes exactly one spelling. Pure: no store, no network (W1b runs the receive path over a stub relay to show where an
// unrouted body of this type ends).
// Run: npx tsx --test src/lib/trust/giver-set-wire.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { generateKey, readKey } from 'openpgp';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { isFutureWireType } from '@/lib/sync/future-type';
import { consumeInboundContactUpdates, type ConsumeDeps, type DeadLetterSink } from '@/lib/sync/consume-mailbox';
import { parseContactUpdateWire } from '@/lib/sync/contact-update-envelope';
import { parseNoteWire } from '@/lib/messaging/seal';
import { parseReceiptWireV1 } from '@/lib/messaging/receipt-wire-v1';
import { HANDLED_WIRE_TYPES } from '@/lib/sync/wire-types';
import { JOINER_PAD_FLOOR } from './joiner-response';
import {
  GIVER_SET_MAC_DOMAIN, GIVER_SET_V1_TYPE, GIVER_SET_WIRE_BYTES, GiverSetBuildError, RELAY_ORIGIN_MAX,
  encodeGiverSet, giverSetMacOk, isRelayOrigin, ownRelayOrigin, parseGiverSetBytes, parseGiverSetWire, type GiverSetBody,
} from './giver-set-wire';

const K = '1f'.repeat(32);
const OTHER_K = '2e'.repeat(32);
const ORIGIN = 'https://relay.example';
/** The longest origin a body carries: four 61-character labels, RELAY_ORIGIN_MAX characters in all. */
const LONGEST_ORIGIN = 'https://' + ('a'.repeat(61) + '.').repeat(4).slice(0, -1);
const body = (over: Partial<GiverSetBody> = {}): GiverSetBody => ({
  setPassId: 'a1'.repeat(16), giverPassId: 'b2'.repeat(16), giverPass: 'c3'.repeat(32), giverPassSeq: 1_766_000_000,
  giverMailboxId: 'mbx2_' + 'd4'.repeat(32), relayOrigin: ORIGIN, giverFingerprint: 'e5'.repeat(32), joinerFingerprint: 'f6'.repeat(32), ...over,
});
const enc = new TextEncoder();
/** A body with one JSON-level change, kept at the fixed size by the pad, so only the change itself can be what refuses it. */
function reshaped(change: (o: Record<string, unknown>) => Record<string, unknown>): string {
  const o = change(JSON.parse(encodeGiverSet(body(), K)) as Record<string, unknown>);
  const bare = JSON.stringify({ ...o, pad: '' });
  return JSON.stringify({ ...o, pad: '0'.repeat(GIVER_SET_WIRE_BYTES - bare.length) });
}

test('W1 the type is the first thing inside the body, carries the version, and is not routed by this build: a quiet non-message for the receive path', () => {
  const wire = encodeGiverSet(body(), K);
  assert.ok(wire.startsWith(`{"type":"${GIVER_SET_V1_TYPE}",`));
  assert.equal(GIVER_SET_V1_TYPE, 'svrnty-giver-set-v1');
  assert.equal(GIVER_SET_MAC_DOMAIN, 'svrnty:giver-set-mac:v1');
  assert.equal(HANDLED_WIRE_TYPES.has(GIVER_SET_V1_TYPE), false, 'routed on the v2 mailbox only (V2_ONLY_SEAMS)');
  assert.equal(isFutureWireType(JSON.parse(wire)), true, 'elsewhere the catch-all records it as a non-message, never as a message that failed');
});

test('W1b through the receive path of this build, which has no route for it: every typed seam passes it on, and it ends as ONE quiet non-message row, never a message that could not be opened', async () => {
  const inner = encodeGiverSet(body(), K);
  // The poll is signed with the owner's key before anything is fetched, so the owner is a real (throwaway) key.
  const passphrase = 'pw-giver-set';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'joiner', email: 'joiner@x.test' }],
    passphrase,
    format: 'armored',
  });
  const owner = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
  const asked: string[] = [];
  const accepted: string[] = [];
  const reasons: string[] = [];
  const fetchImpl = (async (url: string) => {
    if (String(url).includes('/queue')) return new Response(JSON.stringify([{ envelope_id: 'e0', blob: inner }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (String(url).includes('/ack')) return new Response(JSON.stringify({ deleted: 1 }), { status: 200 });
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const sink: DeadLetterSink = { record: async (row) => { reasons.push(row.reason); return row; }, clear: async () => {} };
  // The seams' REAL type gates over the opened body (the opening itself is not what is shown here).
  const seam = (name: string, parse: (inner: string) => unknown) => ({ verify: async (b: string) => { asked.push(name); return parse(b); }, accept: async () => { accepted.push(name); return null; } });
  const summary = await consumeInboundContactUpdates({
    owner,
    decrypt: async (b: string) => parseContactUpdateWire(b),
    store: { lookup: async () => null, persist: async () => {} },
    relayBase: 'http://relay.test/api/relay', now: () => '2026-12-24T12:00:00.000Z', deadLetter: sink, fetchImpl,
    note: seam('note', parseNoteWire), receipt: seam('receipt', parseReceiptWireV1),
  } as unknown as ConsumeDeps);
  assert.deepEqual(asked, ['note', 'receipt'], 'both typed seams saw it');
  assert.deepEqual(accepted, [], 'and neither took it');
  assert.deepEqual(reasons, ['future-type']);
  assert.equal(summary.applied, 0);
});

test('W2 one fixed size, whatever the fields: the size the joiner\'s answer pads its envelope to, in BYTES, with the shortest and the longest sequence and relay origin', () => {
  assert.equal(GIVER_SET_WIRE_BYTES, JOINER_PAD_FLOOR);
  for (const seq of [0, 9, 10, 4_294_967_295]) {
    const wire = encodeGiverSet(body({ giverPassSeq: seq }), K);
    assert.equal(wire.length, GIVER_SET_WIRE_BYTES, `seq ${seq}: characters`);
    assert.equal(enc.encode(wire).length, GIVER_SET_WIRE_BYTES, `seq ${seq}: bytes`);
    assert.deepEqual(parseGiverSetWire(wire)?.giverPassSeq, seq);
  }
  assert.equal(LONGEST_ORIGIN.length, RELAY_ORIGIN_MAX);
  for (const relayOrigin of ['http://a', ORIGIN, LONGEST_ORIGIN]) {
    const wire = encodeGiverSet(body({ relayOrigin, giverPassSeq: 4_294_967_295 }), K);
    assert.equal(wire.length, GIVER_SET_WIRE_BYTES, `an origin of ${relayOrigin.length} characters: characters`);
    assert.equal(enc.encode(wire).length, GIVER_SET_WIRE_BYTES, `an origin of ${relayOrigin.length} characters: bytes`);
    assert.deepEqual(parseGiverSetWire(wire)?.relayOrigin, relayOrigin);
  }
});

test('W3 round trip: every field comes back as sent, and the tag verifies under the set\'s key only', () => {
  const b = body();
  const wire = parseGiverSetWire(encodeGiverSet(b, K));
  assert.ok(wire);
  const { mac, ...fields } = wire;
  assert.deepEqual(fields, b);
  assert.match(mac, /^[0-9a-f]{64}$/);
  assert.equal(giverSetMacOk(wire, K), true);
  assert.equal(giverSetMacOk(wire, OTHER_K), false, 'another set\'s key');
  assert.equal(giverSetMacOk(wire, K.toUpperCase()), false, 'a key that is not the store\'s spelling');
  assert.equal(giverSetMacOk(wire, 'zz'), false);
  assert.deepEqual(parseGiverSetBytes(enc.encode(encodeGiverSet(b, K))), wire, 'the bytes reader gives the same body');
});

test('W4 the tag is HMAC-SHA256 under HKDF(pair key, the domain string) over the nine fields in wire order, the relay origin among them (independent computation)', () => {
  const b = body();
  const wire = parseGiverSetWire(encodeGiverSet(b, K));
  assert.ok(wire);
  const k = hkdf(sha256, hexToBytes(K), undefined, utf8ToBytes('svrnty:giver-set-mac:v1'), 32);
  const covered = JSON.stringify({
    type: 'svrnty-giver-set-v1', set_pass_id: b.setPassId, giver_pass_id: b.giverPassId, giver_pass: b.giverPass, giver_pass_seq: b.giverPassSeq,
    giver_mailbox_id: b.giverMailboxId, relay_origin: b.relayOrigin, giver_fingerprint: b.giverFingerprint, joiner_fingerprint: b.joinerFingerprint,
  });
  assert.equal(wire.mac, bytesToHex(hmac(sha256, k, utf8ToBytes(covered))));
  assert.ok(covered.includes(`"relay_origin":"${ORIGIN}"`), 'control: the origin is in what the tag covers');
  assert.notEqual(wire.mac, bytesToHex(hmac(sha256, hexToBytes(K), utf8ToBytes(covered))), 'the pair key itself is never the MAC key');
});

test('W4b the tag key\'s label is this message\'s own: it is spelled in one shipped file, and no other domain string in the source equals it, extends it or is a prefix of it', () => {
  const ROOT = join(__dirname, '..', '..', '..');
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(name) && !/\.(test|spec)\.[a-z]+$/.test(name)) out.push(p);
    }
    return out;
  };
  const files = [...walk(join(ROOT, 'src')), ...walk(join(ROOT, 'app'))];
  assert.ok(files.length > 100, `the scan sees the shipped source (${files.length} files)`);
  const where = new Map<string, Set<string>>();
  for (const f of files) {
    for (const m of readFileSync(f, 'utf8').matchAll(/['"`](svrnty:[A-Za-z0-9_:.-]+)['"`]/g)) where.set(m[1], (where.get(m[1]) ?? new Set()).add(relative(ROOT, f)));
  }
  assert.deepEqual([...(where.get(GIVER_SET_MAC_DOMAIN) ?? [])], ['src/lib/trust/giver-set-wire.ts']);
  assert.ok(where.size > 20, `control: the scan finds the other domain strings (${where.size})`);
  for (const other of where.keys()) {
    if (other === GIVER_SET_MAC_DOMAIN) continue;
    assert.equal(other.startsWith(GIVER_SET_MAC_DOMAIN), false, `${other} must not extend it`);
    assert.equal(GIVER_SET_MAC_DOMAIN.startsWith(other), false, `${other} must not be a prefix of it`);
  }
});

test('W5 the tag covers EVERY field: changing any one of them, both fingerprints and the relay origin included, no longer verifies', () => {
  const sent = parseGiverSetWire(encodeGiverSet(body(), K));
  assert.ok(sent);
  const changes: Array<Partial<GiverSetBody>> = [
    { setPassId: '0a'.repeat(16) }, { giverPassId: '0b'.repeat(16) }, { giverPass: '0c'.repeat(32) }, { giverPassSeq: 1_766_000_001 },
    { giverMailboxId: 'mbx2_' + '0d'.repeat(32) }, { giverFingerprint: '0e'.repeat(32) }, { joinerFingerprint: '0f'.repeat(32) },
    { relayOrigin: 'https://other.example' }, { relayOrigin: 'http://relay.example' }, { relayOrigin: ORIGIN + ':8443' },
  ];
  assert.equal(changes.length, 10);
  for (const change of changes) assert.equal(giverSetMacOk({ ...sent, ...change }, K), false, `changed ${Object.keys(change)[0]}`);
  assert.equal(giverSetMacOk({ ...sent, mac: '00'.repeat(32) }, K), false, 'another tag');
  // The WHOLE tag is compared: one character changed anywhere in it, in the first half or the second, no longer verifies.
  for (const at of [0, 31, 32, 63]) {
    const flipped: string = sent.mac.slice(0, at) + (sent.mac[at] === '0' ? '1' : '0') + sent.mac.slice(at + 1);
    assert.equal(giverSetMacOk({ ...sent, mac: flipped }, K), false, `tag character ${at} changed`);
  }
  assert.equal(giverSetMacOk(sent, K), true, 'control');
});

test('W6 the writer refuses a bad field by NAME and never puts a value into the error', () => {
  const bad: Array<[Partial<GiverSetBody>, string]> = [
    [{ setPassId: 'A1'.repeat(16) }, 'setPassId'], [{ giverPassId: 'b2'.repeat(15) }, 'giverPassId'], [{ giverPass: 'c3'.repeat(31) }, 'giverPass'],
    [{ giverPassSeq: -1 }, 'giverPassSeq'], [{ giverPassSeq: 4_294_967_296 }, 'giverPassSeq'], [{ giverPassSeq: 1.5 }, 'giverPassSeq'],
    [{ giverMailboxId: 'mbx_' + 'd4'.repeat(32) }, 'giverMailboxId'], [{ giverFingerprint: 'E5'.repeat(32) }, 'giverFingerprint'], [{ joinerFingerprint: 'f6'.repeat(20) }, 'joinerFingerprint'],
    [{ relayOrigin: ORIGIN + '/' }, 'relayOrigin'], [{ relayOrigin: 'relay.example' }, 'relayOrigin'], [{ relayOrigin: '' }, 'relayOrigin'], [{ relayOrigin: undefined as never }, 'relayOrigin'],
  ];
  for (const [over, field] of bad) {
    assert.throws(() => encodeGiverSet(body(over), K), (e: unknown) => e instanceof GiverSetBuildError && e.field === field, field);
  }
  const secretPass = '9c'.repeat(31) + 'zz';
  for (const attempt of [() => encodeGiverSet(body({ giverPass: secretPass }), K), () => encodeGiverSet(body(), K.slice(2))]) {
    try { attempt(); assert.fail('refused'); } catch (e) {
      const text = `${(e as Error).message} ${JSON.stringify(e)}`;
      assert.equal(text.includes(secretPass), false, 'no pass in the error');
      assert.equal(text.includes(K.slice(2)), false, 'no key in the error');
    }
  }
});

test('F1 a wrong LENGTH is refused before anything is parsed: one byte short, one byte long, empty, and far over the size', () => {
  const wire = encodeGiverSet(body(), K);
  const realParse = JSON.parse;
  let parsed = 0;
  JSON.parse = ((...a: Parameters<typeof JSON.parse>) => { parsed += 1; return realParse(...a); }) as typeof JSON.parse;
  try {
    for (const candidate of [wire.slice(0, -1), wire + ' ', '', wire + wire, 'x'.repeat(4 * 1024 * 1024)]) assert.equal(parseGiverSetWire(candidate), null);
    assert.equal(parsed, 0, 'the parser never ran');
    assert.ok(parseGiverSetWire(wire), 'control: the right size is parsed');
    assert.equal(parsed, 1);
  } finally { JSON.parse = realParse; }
  const realDecode = TextDecoder.prototype.decode;
  let decoded = 0;
  TextDecoder.prototype.decode = function (this: TextDecoder, ...a: Parameters<TextDecoder['decode']>) { decoded += 1; return realDecode.apply(this, a); };
  try {
    assert.equal(parseGiverSetBytes(new Uint8Array(GIVER_SET_WIRE_BYTES + 1)), null, 'bytes: one too many');
    assert.equal(parseGiverSetBytes(new Uint8Array(GIVER_SET_WIRE_BYTES - 1)), null, 'bytes: one too few');
    assert.equal(parseGiverSetBytes(new Uint8Array(64 * 1024 * 1024)), null, 'bytes: far over the size, refused on its length');
    assert.equal(parseGiverSetBytes('not bytes' as never), null);
    assert.equal(decoded, 0, 'no wrong-size buffer was decoded');
    assert.ok(parseGiverSetBytes(enc.encode(wire)), 'control: the right size is decoded');
    assert.equal(decoded, 1);
  } finally { TextDecoder.prototype.decode = realDecode; }
});

test('F2 truncated and trailing bytes at the RIGHT length: a pad cut short to hide a trailing byte, a body cut and refilled; each refused, none throws', () => {
  const wire = encodeGiverSet(body(), K);
  const trailing = wire.slice(0, -3) + '"} '; // one pad character fewer, one trailing space: still the fixed size
  assert.equal(trailing.length, GIVER_SET_WIRE_BYTES);
  assert.equal(parseGiverSetWire(trailing), null, 'a trailing byte');
  assert.equal(parseGiverSetWire(' ' + wire.slice(0, -3) + '"}'), null, 'a leading byte');
  assert.equal(parseGiverSetWire(wire.slice(0, 4000) + '0'.repeat(GIVER_SET_WIRE_BYTES - 4000)), null, 'cut in the pad: not closed');
  assert.equal(parseGiverSetWire(wire.slice(0, 120) + '0'.repeat(GIVER_SET_WIRE_BYTES - 120)), null, 'cut in a field');
  assert.equal(parseGiverSetWire('0'.repeat(GIVER_SET_WIRE_BYTES)), null, 'all padding');
  assert.equal(parseGiverSetWire(wire.replace('0000000000"}', '000000000x"}')), null, 'a pad that is not all zeros');
  const multi = wire.slice(0, -4) + 'é"}'; // right character count, a two-byte character in the pad
  assert.equal(parseGiverSetWire(multi), null);
  assert.equal(parseGiverSetBytes(enc.encode(multi).slice(0, GIVER_SET_WIRE_BYTES)), null, 'bytes cut inside the closing of the body');
});

test('F3 an unknown type or a later version is refused exactly like a malformed body: null, the same answer', () => {
  for (const type of ['svrnty-giver-set-v2', 'svrnty-giver-set-v0', 'svrnty-receipt-v1', 'svrnty-note-v0', '', 1, null]) {
    assert.equal(parseGiverSetWire(reshaped((o) => ({ ...o, type }))), null, `type ${String(type)}`);
  }
  assert.ok(parseGiverSetWire(reshaped((o) => o)), 'control: the reshaping itself keeps a good body good');
});

test('F4 exactly one spelling: an extra key, a missing key, another key order, a wrong width, a number spelled another way, a non-object', () => {
  const refused: Array<[string, string]> = [
    ['an extra key', reshaped((o) => ({ ...o, extra: 1 }))],
    ['a missing key', reshaped((o) => { const { giver_mailbox_id: _gone, ...rest } = o; void _gone; return rest; })],
    ['another key order', reshaped((o) => { const { type, set_pass_id, ...rest } = o; return { set_pass_id, type, ...rest }; })],
    ['an upper-case pass', reshaped((o) => ({ ...o, giver_pass: 'C3'.repeat(32) }))],
    ['a short set id', reshaped((o) => ({ ...o, set_pass_id: 'a1'.repeat(15) }))],
    ['a v1 mailbox id', reshaped((o) => ({ ...o, giver_mailbox_id: 'mbx_' + 'd4'.repeat(32) }))],
    ['a sequence as a string', reshaped((o) => ({ ...o, giver_pass_seq: '5' }))],
    ['a sequence over 2^32-1', reshaped((o) => ({ ...o, giver_pass_seq: 4_294_967_296 }))],
    ['a negative sequence', reshaped((o) => ({ ...o, giver_pass_seq: -1 }))],
    ['a short tag', reshaped((o) => ({ ...o, mac: 'ab'.repeat(31) }))],
    ['a fingerprint in capitals', reshaped((o) => ({ ...o, joiner_fingerprint: 'F6'.repeat(32) }))],
    ['no relay origin', reshaped((o) => { const { relay_origin: _gone, ...rest } = o; void _gone; return rest; })],
    ['a relay origin with a path', reshaped((o) => ({ ...o, relay_origin: ORIGIN + '/' }))],
    ['a relay origin in capitals', reshaped((o) => ({ ...o, relay_origin: 'https://RELAY.example' }))],
    ['a relay origin that is not a string', reshaped((o) => ({ ...o, relay_origin: 443 }))],
    ['the relay origin after the fingerprints', reshaped((o) => { const { relay_origin, giver_fingerprint, joiner_fingerprint, ...rest } = o; const { mac, pad, ...head } = rest; return { ...head, giver_fingerprint, joiner_fingerprint, relay_origin, mac, pad }; })],
    ['a pad that is not a string', reshaped((o) => o).replace(/"pad":"0+"\}$/, (m) => `"pad":${'1'.repeat(m.length - 7)}}`)],
  ];
  for (const [what, wire] of refused) {
    assert.equal(wire.length, GIVER_SET_WIRE_BYTES, `${what}: the fixture has the fixed size, so the length is not what refuses it`);
    assert.equal(parseGiverSetWire(wire), null, what);
  }
  // The same number in another spelling (1e3 for 1000): the value is equal, the bytes are not.
  const thousand = encodeGiverSet(body({ giverPassSeq: 1000 }), K);
  const respelled = thousand.replace('"giver_pass_seq":1000,', '"giver_pass_seq":1e3,').replace(/"\}$/, '0"}');
  assert.equal(respelled.length, GIVER_SET_WIRE_BYTES);
  assert.equal(parseGiverSetWire(respelled), null, 'another spelling of the same number');
  const filler = (lead: string, tail: string) => lead + '0'.repeat(GIVER_SET_WIRE_BYTES - lead.length - tail.length) + tail;
  assert.equal(parseGiverSetWire(filler('["', '"]')), null, 'an array');
  assert.equal(parseGiverSetWire(filler('"', '"')), null, 'a string');
  assert.equal(parseGiverSetWire('null' + ' '.repeat(GIVER_SET_WIRE_BYTES - 4)), null, 'null');
});

test('W7 the relay origin has ONE spelling (scheme, host and port as an origin is written, lower case, bounded) and sits in the body after the mailbox id', () => {
  assert.deepEqual(Object.keys(JSON.parse(encodeGiverSet(body(), K)) as Record<string, unknown>), [
    'type', 'set_pass_id', 'giver_pass_id', 'giver_pass', 'giver_pass_seq', 'giver_mailbox_id', 'relay_origin', 'giver_fingerprint', 'joiner_fingerprint', 'mac', 'pad',
  ]);
  for (const good of [ORIGIN, 'http://a', 'http://localhost:3000', 'https://relay.example:8443', 'https://[::1]:3000', LONGEST_ORIGIN]) {
    assert.equal(isRelayOrigin(good), true, good);
    assert.equal(parseGiverSetWire(encodeGiverSet(body({ relayOrigin: good }), K))?.relayOrigin, good, `${good} travels as it is`);
  }
  const bad: unknown[] = [
    ORIGIN + '/', ORIGIN + '/api/relay', ORIGIN + '?x=1', ORIGIN + '#x', ' ' + ORIGIN, ORIGIN + ' ', 'https://user@relay.example', 'HTTPS://relay.example', 'https://Relay.example',
    'https://relay.example:443', 'http://relay.example:80', 'https://relay.example:08443', 'https://relay.example:', 'https://relay.example:x', 'https://1.2.3', 'relay.example', '//relay.example',
    'wss://relay.example', 'ftp://relay.example', 'https://', '', LONGEST_ORIGIN + 'a', 'https://relay.example\n', null, undefined, 7, {}, [ORIGIN],
  ];
  for (const b of bad) {
    assert.equal(isRelayOrigin(b), false, `refused: ${JSON.stringify(b)}`);
    assert.throws(() => encodeGiverSet(body({ relayOrigin: b as never }), K), (e: unknown) => e instanceof GiverSetBuildError && e.field === 'relayOrigin');
  }
  // A device's own origin comes from the function its caller passes: the value when it is in the one spelling, otherwise none; a source that throws is none.
  assert.equal(ownRelayOrigin(() => ORIGIN), ORIGIN);
  for (const b of bad) assert.equal(ownRelayOrigin(() => b as never), null, `own origin ${JSON.stringify(b)}`);
  assert.equal(ownRelayOrigin(() => { throw new Error('no window'); }), null);
});

test('F5 the bytes are the same whatever carries them: the body is made by one function with no transport argument, and equal inputs give equal bytes', () => {
  assert.equal(encodeGiverSet.length, 2, 'body and key, nothing about the transport');
  assert.equal(encodeGiverSet(body(), K), encodeGiverSet(body(), K));
});
