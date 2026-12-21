// Experimental BLE carrier for fleet-owned signed identity cards. This module only chunks,
// reassembles, and routes cards through the existing classifier; it implements no cryptography.

import {
  buildSignedIdentityCard as buildFleetSignedIdentityCard,
  classifyImportedCard,
  type ClassifyOptions,
  type ImportDisposition,
  type SignedIdentityCard,
} from '@/lib/identity/identity-card-sign';
import type { ContactRecord } from '@/lib/identity/client-store';

export { buildFleetSignedIdentityCard as buildSignedIdentityCard };

export const BLE_CARD_CHUNK_MAGIC = [0x53, 0x43, 0x30, 0x31] as const;
export const MAX_CARD_BYTES = 65_536;
const HEADER_BYTES = 8;
const MAX_WIRE_CHUNK_BYTES = 512;

const utf8 = new TextEncoder();
const utf8Decode = new TextDecoder();

function assertChunkSize(maxChunkBytes: number): void {
  if (!Number.isInteger(maxChunkBytes) || maxChunkBytes < 32 || maxChunkBytes > MAX_WIRE_CHUNK_BYTES) {
    throw new Error(`maxChunkBytes must be an integer between 32 and ${MAX_WIRE_CHUNK_BYTES}`);
  }
}

function writeHeader(out: Uint8Array, seq: number, total: number): void {
  out.set(BLE_CARD_CHUNK_MAGIC, 0);
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint16(4, seq, false);
  new DataView(out.buffer, out.byteOffset, out.byteLength).setUint16(6, total, false);
}

function readHeader(chunk: Uint8Array): { seq: number; total: number } {
  if (chunk.length < HEADER_BYTES) throw new Error('invalid SC01 chunk: shorter than 8-byte header');
  if (chunk.length > MAX_WIRE_CHUNK_BYTES) throw new Error(`invalid SC01 chunk: exceeds ${MAX_WIRE_CHUNK_BYTES} bytes`);
  for (let i = 0; i < 4; i++) {
    if (chunk[i] !== BLE_CARD_CHUNK_MAGIC[i]) throw new Error('invalid SC01 chunk: bad magic');
  }
  const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  const seq = view.getUint16(4, false);
  const total = view.getUint16(6, false);
  if (total === 0) throw new Error('invalid SC01 chunk: total is zero');
  if (seq >= total) throw new Error('invalid SC01 chunk: sequence out of range');
  return { seq, total };
}

export function readBleCardChunkHeader(chunk: Uint8Array): { seq: number; total: number } {
  return readHeader(chunk);
}

export function packSignedCardForBle(card: SignedIdentityCard, maxChunkBytes = 480): Uint8Array[] {
  assertChunkSize(maxChunkBytes);
  const json = utf8.encode(JSON.stringify(card));
  if (json.length === 0) throw new Error('cannot pack an empty signed card');
  if (json.length > MAX_CARD_BYTES) throw new Error(`signed card too large for BLE exchange: ${json.length}B > ${MAX_CARD_BYTES}B`);
  const payloadPerChunk = maxChunkBytes - HEADER_BYTES;
  const total = Math.ceil(json.length / payloadPerChunk);
  if (total > 0xffff) throw new Error('signed card requires too many BLE chunks');
  const chunks: Uint8Array[] = [];
  for (let seq = 0; seq < total; seq++) {
    const start = seq * payloadPerChunk;
    const end = Math.min(start + payloadPerChunk, json.length);
    const chunk = new Uint8Array(HEADER_BYTES + (end - start));
    writeHeader(chunk, seq, total);
    chunk.set(json.subarray(start, end), HEADER_BYTES);
    chunks.push(chunk);
  }
  return chunks;
}

export function unpackSignedCardFromBle(chunks: Uint8Array[]): SignedIdentityCard {
  if (!chunks.length) throw new Error('cannot unpack signed card: no BLE chunks');
  let expectedTotal = -1;
  const bySeq: Array<Uint8Array | undefined> = [];
  let cardBytes = 0;
  for (const chunk of chunks) {
    const { seq, total } = readHeader(chunk);
    if (expectedTotal === -1) expectedTotal = total;
    if (total !== expectedTotal) throw new Error('invalid SC01 chunk series: inconsistent total');
    if (bySeq[seq]) throw new Error(`invalid SC01 chunk series: duplicate sequence ${seq}`);
    const payload = chunk.subarray(HEADER_BYTES);
    if (payload.length === 0) throw new Error(`invalid SC01 chunk series: empty payload at sequence ${seq}`);
    bySeq[seq] = payload;
    cardBytes += payload.length;
    if (cardBytes > MAX_CARD_BYTES) throw new Error(`invalid SC01 chunk series: card exceeds ${MAX_CARD_BYTES} bytes`);
  }
  if (bySeq.length !== expectedTotal) throw new Error('invalid SC01 chunk series: sequence count does not match total');
  for (let seq = 0; seq < expectedTotal; seq++) {
    if (!bySeq[seq]) throw new Error(`invalid SC01 chunk series: missing sequence ${seq}`);
  }
  const whole = new Uint8Array(cardBytes);
  let offset = 0;
  for (let seq = 0; seq < expectedTotal; seq++) {
    const payload = bySeq[seq]!;
    whole.set(payload, offset);
    offset += payload.length;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode.decode(whole));
  } catch {
    throw new Error('invalid SC01 card: JSON parse failed');
  }
  const card = parsed as SignedIdentityCard;
  if (
    !card || typeof card !== 'object' ||
    !card.identity ||
    typeof card.identity.fingerprint !== 'string' || card.identity.fingerprint.length === 0 ||
    typeof card.identity.public_key !== 'string' || card.identity.public_key.length === 0
  ) {
    throw new Error('invalid SC01 card: missing identity fingerprint or public key');
  }
  return card;
}

export interface BleCardVerifyResult {
  ok: boolean;
  card: SignedIdentityCard;
  disposition: ImportDisposition;
  tamperAlarm: boolean;
  reason: string;
}


function refusedDisposition(): ImportDisposition {
  return {
    importClassical: false,
    pq: null,
    alarm: 'reject',
    branch: 1,
    deviceMailbox: null,
    authorityPin: null,
    beaconKey: null,
    beaconKeySigner: null,
  };
}

function result(card: SignedIdentityCard, disposition: ImportDisposition, ok: boolean, tamperAlarm: boolean, reason: string): BleCardVerifyResult {
  return { ok, card, disposition, tamperAlarm, reason };
}

export async function verifyBleReceivedCard(
  card: SignedIdentityCard,
  opts: ClassifyOptions & { ownFingerprint?: string; existingBlocked?: boolean } = {},
): Promise<BleCardVerifyResult> {
  const { ownFingerprint, existingBlocked, ...classifyOpts } = opts;
  const cardFp = card?.identity?.fingerprint ?? '';
  if (ownFingerprint && cardFp.trim().toLowerCase() === ownFingerprint.trim().toLowerCase()) {
    return result(card, refusedDisposition(), false, false, 'refused: cannot import own identity card');
  }
  if (existingBlocked === true) {
    return result(card, refusedDisposition(), false, false, 'refused: contact is blocked');
  }

  let disposition: ImportDisposition;
  try {
    disposition = await classifyImportedCard(card, classifyOpts);
  } catch {
    return result(card, refusedDisposition(), false, false, 'rejected: signed-card classification failed closed');
  }

  if (!disposition.importClassical) {
    return result(card, disposition, false, false, 'rejected: fingerprint does not bind to public key (branch 1)');
  }
  if (disposition.alarm === 'loud') {
    return result(card, disposition, false, true, 'TAMPER ALARM: invalid card signature (branch 3)');
  }
  if (disposition.branch === 2) {
    return result(card, disposition, false, false, 'refused: unsigned card rejected on BLE signed-card exchange (branch 2)');
  }
  if (disposition.branch === '4a' || disposition.branch === '4b' || disposition.branch === '4c') {
    const suite = disposition.suite ? ` · ${disposition.suite}` : '';
    return result(card, disposition, true, false, `verified signed card (branch ${disposition.branch}${suite})`);
  }
  return result(card, disposition, false, false, `rejected: unexpected signed-card classification branch ${String(disposition.branch)}`);
}

export function buildContactRecordFromVerifiedBleCard(
  result: BleCardVerifyResult,
): Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'> {
  if (!result.ok) throw new Error('cannot build a contact record from an unverified BLE card');
  const identity = result.card.identity;
  return {
    trust_level: 'known',
    name: identity.display_name || '',
    email: identity.email || '',
    fingerprint: identity.fingerprint,
    public_key: identity.public_key,
    ...(result.disposition.pq ? {
      pq_kem_public_key: result.disposition.pq.pq_kem_public_key,
      pq_sig_public_key: result.disposition.pq.pq_sig_public_key,
    } : {}),
    ...(result.disposition.deviceMailbox ? { device_mailbox: result.disposition.deviceMailbox } : {}),
    ...(result.disposition.authorityPin ? { next_authority_commitment: result.disposition.authorityPin } : {}),
  };
}
