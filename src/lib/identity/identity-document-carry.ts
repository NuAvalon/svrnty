import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { base64ToUint8, uint8ToBase64 } from '../crypto/pq';
import { canonicalPubsFromArmoredPublicKey } from './fingerprint';
import { readFirst, readFirstKeys, type First } from './identity-chain';

export interface DocumentFields { identity_first: string; identity_first_sig: string }
export interface CarriedFirst extends DocumentFields { identity_first_hash: string }
type Refusal = { refused: string };
export type DocumentResult = 'absent' | { bad: string } | { first: Uint8Array; firstKeys: Uint8Array; parsed: First };

// Explicit undefined is a malformed field. Only a missing property yields this sentinel.
export const NO_HASH = Symbol('absent');
export function signedHash(value: object, name = 'identity_first_hash'): unknown {
  return name in value ? (value as Record<string, unknown>)[name] : NO_HASH;
}

function length(bytes: Uint8Array) {
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, bytes.length);
  return n;
}

function digest(first: Uint8Array, signature: Uint8Array) {
  return bytesToHex(sha256(concatBytes(utf8ToBytes('svrnty:identity-first:v1'),
    length(first), first, length(signature), signature)));
}

export function carryFirst(first: Uint8Array, firstKeys: Uint8Array): CarriedFirst | Refusal {
  try {
    const parsed = readFirst(first);
    if (!parsed.ok) return { refused: parsed.reason };
    const keys = readFirstKeys(firstKeys, parsed.value);
    if (!keys.ok) return { refused: keys.reason };
    const signature = firstKeys.subarray(4224);
    return { identity_first: uint8ToBase64(first), identity_first_sig: uint8ToBase64(signature),
      identity_first_hash: digest(first, signature) };
  } catch {
    return { refused: 'document' };
  }
}

export async function messageKeys(armor: string, kem: string, sig: string) {
  const p = await canonicalPubsFromArmoredPublicKey(armor, kem, sig);
  return concatBytes(p.signPub, p.encPub, p.kemPub, p.sigPub);
}

function decode(value: unknown) {
  if (typeof value !== 'string' || !value) return null;
  const bytes = base64ToUint8(value);
  return uint8ToBase64(bytes) === value ? bytes : null;
}

export function readCarriedFirst(hash: unknown, fields: object, keys: Uint8Array): DocumentResult | Refusal {
  try {
    if (hash === NO_HASH && !('identity_first' in fields) && !('identity_first_sig' in fields)) return 'absent';
    const f = fields as Partial<DocumentFields>;
    const first = decode(f.identity_first);
    const signature = decode(f.identity_first_sig);
    if (!first || !signature) return { refused: 'encoding' };
    if (hash !== digest(first, signature)) return { refused: 'hash' };
    if (signature.length !== 4691 || keys.length !== 4224) return { bad: 'length' };
    const parsed = readFirst(first);
    if (!parsed.ok) return { bad: parsed.reason };
    const firstKeys = concatBytes(keys, signature);
    const current = readFirstKeys(firstKeys, parsed.value);
    if (!current.ok) return { bad: current.reason };
    return { first, firstKeys, parsed: parsed.value };
  } catch {
    return { refused: 'document' };
  }
}

export function attachments(doc?: CarriedFirst): Partial<DocumentFields> {
  return doc ? { identity_first: doc.identity_first, identity_first_sig: doc.identity_first_sig } : {};
}

/** Before signing: the document must be good, and about the keys of the message it goes with. A receiver would drop it without a word, so it fails here. */
export async function mustBeOwn(doc: CarriedFirst | undefined, armor: string, kem: string, sig: string): Promise<void> {
  if (!doc) return;
  const own = await checkDocument(doc.identity_first_hash, doc, armor, kem, sig);
  if (own === 'absent' || !('parsed' in own)) throw new Error('the document is not about the keys of this message; nothing was signed');
}

export async function checkDocument(hash: unknown, fields: object, armor: string, kem: string, sig: string) {
  if (hash === NO_HASH && !('identity_first' in fields) && !('identity_first_sig' in fields)) return 'absent' as const;
  try {
    return readCarriedFirst(hash, fields, await messageKeys(armor, kem, sig));
  } catch {
    return { refused: 'keys' };
  }
}
