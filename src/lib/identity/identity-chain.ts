import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes } from '@noble/hashes/utils.js';
import { equalBytes } from '@noble/curves/utils.js';
import {
  DOMAIN_FIRST_ROOT, DOMAIN_FIRST_EVERYDAY,
  DOMAIN_CHANGE_AUTHORITY, DOMAIN_CHANGE_NEW, DOMAIN_CHANGE_BEFORE,
} from '../format/envelope';
import { lpStr } from '../crypto/lp-tlv';
import { deriveCanonicalFingerprintHex } from './fingerprint';

type Bytes = Uint8Array;
type Secret = { sign: Bytes; sig: Bytes };
type Reason = 'length' | 'version' | 'kind' | 'keys' | 'signature' | 'fingerprint' |
  'did' | 'authority' | 'unsupported' | 'number' | 'before' | 'answers';
type Result<T> = { ok: true; value: T } | { ok: false; reason: Reason };
const fail = (reason: Reason) => ({ ok: false as const, reason });
const pass = <T>(value: T) => ({ ok: true as const, value });

const KEYS = 4224;
const SIG = 4691;
const PUBS = 2624;
const FIRST = 2 + KEYS + 64;
const COUNT = 2 + 32 + 4 + 32 + KEYS + PUBS + 32;
const ZERO = new Uint8Array(32);
const authorityHash = (pubs: Bytes) => sha256(concatBytes(lpStr('svrnty:identity-authority:v1'), pubs));
const stateHash = (body: Bytes) => sha256(concatBytes(lpStr('svrnty:identity-state:v1'), body));

function reusesKey(a: Bytes, b: Bytes) {
  return equalBytes(a.subarray(0, 32), b.subarray(0, 32)) ||
    equalBytes(a.subarray(32, 64), b.subarray(32, 64)) ||
    equalBytes(a.subarray(64, 1632), b.subarray(64, 1632)) ||
    equalBytes(a.subarray(1632), b.subarray(1632));
}

function sharesAuthorityKey(keys: Bytes, pubs: Bytes) {
  return equalBytes(keys.subarray(0, 32), pubs.subarray(0, 32)) ||
    equalBytes(keys.subarray(1632), pubs.subarray(32));
}

function fingerprint(keys: Bytes) {
  return hexToBytes(deriveCanonicalFingerprintHex(
    keys.subarray(0, 32), keys.subarray(32, 64), keys.subarray(64, 1632), keys.subarray(1632),
  ));
}

function sign(domain: string, body: Bytes, secret: Secret) {
  const message = concatBytes(lpStr(domain), body);
  return concatBytes(ed25519.sign(message, secret.sign),
    ml_dsa87.sign(message, secret.sig));
}

// Both public layouts start with the classical key and end with the lattice key.
function verify(domain: string, body: Bytes, signature: Bytes, pubs: Bytes) {
  const message = concatBytes(lpStr(domain), body);
  return ed25519.verify(signature.subarray(0, 64), message, pubs.subarray(0, 32), { zip215: false }) &&
    ml_dsa87.verify(signature.subarray(64), message, pubs.subarray(-2592));
}

export type First = {
  did: Bytes;
  rootKeys: Bytes;
  fingerprint: Bytes;
  authorityHash: Bytes;
  stateHash: Bytes;
};

function firstBody(root: Bytes, fp: Bytes, commitment: Bytes) {
  return concatBytes(Uint8Array.of(1, 0), root, fp, commitment);
}

// The little-endian coordinate must be below 2^255 - 19 before it identifies a key.
function canonicalX(keys: Bytes) {
  if (keys[63] !== 0x7f) return keys[63] < 0x7f;
  for (let i = 62; i > 32; --i) if (keys[i] !== 0xff) return true;
  return keys[32] < 0xed;
}

export function readFirst(bytes: Bytes): Result<First> {
  try {
    if (bytes.length !== FIRST + SIG) return fail('length');
    if (bytes[0] !== 1) return fail('version');
    if (bytes[1] !== 0) return fail('kind');
    const body = new Uint8Array(bytes.subarray(0, FIRST));
    const rootKeys = body.subarray(2, FIRST - 64);
    if (!canonicalX(rootKeys)) return fail('keys');
    const did = fingerprint(rootKeys);
    const fp = body.subarray(FIRST - 64, FIRST - 32);
    if (equalBytes(did, fp)) return fail('keys');
    if (!verify(DOMAIN_FIRST_ROOT, body, bytes.subarray(FIRST), rootKeys)) return fail('signature');
    return pass({ did, rootKeys, fingerprint: fp, authorityHash: body.subarray(-32), stateHash: stateHash(body) });
  } catch {
    return fail('signature');
  }
}

export function readFirstKeys(bytes: Bytes, first: First): Result<{ currentKeys: Bytes }> {
  try {
    if (bytes.length !== KEYS + SIG) return fail('length');
    const currentKeys = new Uint8Array(bytes.subarray(0, KEYS));
    if (!canonicalX(currentKeys) || reusesKey(currentKeys, first.rootKeys)) return fail('keys');
    if (!equalBytes(fingerprint(currentKeys), first.fingerprint)) return fail('fingerprint');
    const body = firstBody(first.rootKeys, first.fingerprint, first.authorityHash);
    if (!verify(DOMAIN_FIRST_EVERYDAY, body, bytes.subarray(KEYS), currentKeys)) return fail('signature');
    return pass({ currentKeys });
  } catch {
    return fail('signature');
  }
}

export function encodeFirst(input: {
  rootKeys: Bytes; rootSecret: Secret; everydayKeys: Bytes; everydaySecret: Secret; authorityPubs: Bytes;
}): Result<{ first: Bytes; firstKeys: Bytes }> {
  try {
    const { rootKeys, everydayKeys, authorityPubs } = input;
    if (rootKeys.length !== KEYS || everydayKeys.length !== KEYS || authorityPubs.length !== PUBS) return fail('length');
    if (sharesAuthorityKey(rootKeys, authorityPubs) || sharesAuthorityKey(everydayKeys, authorityPubs)) {
      return fail('keys');
    }
    const body = firstBody(rootKeys, fingerprint(everydayKeys), authorityHash(authorityPubs));
    const first = concatBytes(body, sign(DOMAIN_FIRST_ROOT, body, input.rootSecret));
    const parsed = readFirst(first);
    if (!parsed.ok) return parsed;
    const firstKeys = concatBytes(everydayKeys, sign(DOMAIN_FIRST_EVERYDAY, body, input.everydaySecret));
    const checked = readFirstKeys(firstKeys, parsed.value);
    return checked.ok ? pass({ first, firstKeys }) : checked;
  } catch {
    return fail('signature');
  }
}

export type Answer = { hash: Bytes; verb: 1 | 2 };
type Context = { first: First; beforeKeys: Bytes | null };
type Fields = {
  kind: 1 | 2; number: number; before: Bytes; newKeys: Bytes; authorityPubs: Bytes;
  handover: Bytes; answers: readonly Answer[];
};
export type Change = Fields & {
  did: Bytes; stateHash: Bytes;
} & ({ weight: 'both'; cosigned: 'checked' } | { weight: 'words'; cosigned: 'unchecked' | 'absent' });

function increasing(a: Bytes, b: Bytes) {
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

export function readChange(bytes: Bytes, { first, beforeKeys }: Context): Result<Change> {
  try {
    if (bytes.length <= COUNT) return fail('length');
    if (bytes[0] !== 1) return fail('version');
    const kind = bytes[1];
    if (kind !== 1 && kind !== 2) return fail('kind');
    const count = bytes[COUNT];
    if (count > 16 || (kind === 2 && count !== 0)) return fail('answers');
    const end = COUNT + 1 + count * 33;
    if (bytes.length !== end + (kind === 1 ? 3 : 2) * SIG) return fail('length');
    const body = new Uint8Array(bytes.subarray(0, end));
    let offset = 2;
    function take(length: number) {
      const start = offset;
      offset += length;
      return body.subarray(start, offset);
    }
    const did = take(32);
    if (!equalBytes(did, first.did)) return fail('did');
    const sequence = take(4);
    const number = new DataView(sequence.buffer, sequence.byteOffset).getUint32(0, false);
    if (number < 1 || number > 0x7fffffff) return fail('number');
    const before = take(32);
    if (kind === 1 && equalBytes(before, ZERO)) return fail('before');
    const newKeys = take(KEYS);
    if (!canonicalX(newKeys)) return fail('keys'); // before any signature: a set top bit or a value from 2^255-19 up is the same key with another fingerprint
    if (beforeKeys && beforeKeys.length !== KEYS) return fail('length');
    if (reusesKey(newKeys, first.rootKeys) || (beforeKeys && reusesKey(newKeys, beforeKeys))) return fail('keys');
    const authorityPubs = take(PUBS);
    if (!equalBytes(authorityHash(authorityPubs), first.authorityHash)) return fail('authority');
    // Check only the new keys here so a change can retire previously shared signing keys.
    if (sharesAuthorityKey(newKeys, authorityPubs)) return fail('keys');
    const handover = take(32);
    if (!equalBytes(handover, first.authorityHash)) return fail('unsupported');
    take(1);
    const answers: Answer[] = [];
    for (let i = 0; i < count; i++) {
      const hash = take(32);
      const verb = take(1)[0];
      if (verb !== 1 && verb !== 2) return fail('answers');
      if (i && !increasing(answers[i - 1].hash, hash)) return fail('answers');
      answers.push({ hash, verb });
    }
    if (!verify(DOMAIN_CHANGE_AUTHORITY, body, bytes.subarray(end, end + SIG), authorityPubs) ||
        !verify(DOMAIN_CHANGE_NEW, body, bytes.subarray(end + SIG, end + 2 * SIG), newKeys)) return fail('signature');
    const fields: Fields = { kind, number, before, newKeys, authorityPubs, handover, answers };
    const change = { ...fields, did, stateHash: stateHash(body) };
    if (kind === 1 && beforeKeys) {
      if (!verify(DOMAIN_CHANGE_BEFORE, body, bytes.subarray(end + 2 * SIG), beforeKeys)) return fail('signature');
      return pass({ ...change, weight: 'both', cosigned: 'checked' } as const);
    }
    return pass({ ...change, weight: 'words', cosigned: kind === 1 ? 'unchecked' : 'absent' } as const);
  } catch {
    return fail('signature');
  }
}

export function encodeChange(input: Fields & Context & {
  authoritySecret: Secret; newSecret: Secret; beforeSecret?: Secret;
}): Result<Bytes> {
  try {
    const { first, kind, number, before, newKeys, authorityPubs, handover, answers } = input;
    if (kind !== 1 && kind !== 2) return fail('kind');
    if (kind === 1 && (!input.beforeKeys || !input.beforeSecret)) return fail('before');
    if (!Number.isInteger(number) || number < 1 || number > 0x7fffffff) return fail('number');
    if (before.length !== 32 || newKeys.length !== KEYS || authorityPubs.length !== PUBS ||
        handover.length !== 32 || first.did.length !== 32) return fail('length');
    if (answers.length > 16 || answers.some(a => a.hash.length !== 32 || (a.verb !== 1 && a.verb !== 2))) {
      return fail('answers');
    }
    const sequence = new Uint8Array(4);
    new DataView(sequence.buffer).setUint32(0, number, false);
    const body = concatBytes(Uint8Array.of(1, kind), first.did, sequence, before, newKeys,
      authorityPubs, handover, Uint8Array.of(answers.length),
      ...answers.map(a => concatBytes(a.hash, Uint8Array.of(a.verb))));
    const bytes = concatBytes(body, sign(DOMAIN_CHANGE_AUTHORITY, body, input.authoritySecret),
      sign(DOMAIN_CHANGE_NEW, body, input.newSecret),
      kind === 1 && input.beforeSecret ? sign(DOMAIN_CHANGE_BEFORE, body, input.beforeSecret) : new Uint8Array());
    const checked = readChange(bytes, input);
    return checked.ok ? pass(bytes) : checked;
  } catch {
    return fail('signature');
  }
}

export function safetyNumberInput(did: Bytes, currentKeys: Bytes): Result<Bytes> {
  if (did?.length !== 32 || currentKeys?.length !== KEYS) return fail('length');
  return pass(concatBytes(did, currentKeys));
}
