import { concatBytes, hexToBytes, bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import type { LineSlotItem, VisibilityLevel } from './types';

// The carrier frames a body with a 2-byte length, so a line cell is the letter class's 1,024-byte body less those two bytes.
export const LINE_CELL_BYTES = 1022;
/** How long one ask for a full set counts. At most one ask per sender goes out in it; the publisher answers a contact at most once in it. */
export const RESYNC_WINDOW_MS = 10 * 60_000;
const MAX_PAYLOAD_BYTES = LINE_CELL_BYTES - 2;
const KINDS = ['filler', 'delta', 'full-chunk', 'resync-req'] as const;
const LEVELS: VisibilityLevel[] = ['private', 'know-trust', 'trust-trust'];

export interface LineCellPayload {
  v: 2;
  kind: 'filler' | 'delta' | 'full-chunk' | 'resync-req';
  classId: string;
  fullEpoch: number;
  chunkIndex: number;
  chunkCount: number;
  cut?: boolean;
  eBumps?: Array<{ peer: string; e: number }>;
  levelConfirms?: Array<{ peer: string; level: VisibilityLevel }>;
  adds?: LineSlotItem[];
  removes?: Uint8Array[];
}


function u16(n: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, n, false);
  return out;
}

function u32(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n >>> 0, false);
  return out;
}

function canonicalFp(fp: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('peer must be 64 lowercase hex');
  return hexToBytes(fp);
}

function validateU16(name: string, n: number): void {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error(`${name} must fit u16`);
}

function validateU32(name: string, n: number): void {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`${name} must fit u32`);
}

function binaryPayload(p: LineCellPayload): Uint8Array {
  const kind = KINDS.indexOf(p.kind);
  if (p.v !== 2 || kind < 0) throw new Error('unsupported line cell');
  validateU32('fullEpoch', p.fullEpoch);
  validateU16('chunkIndex', p.chunkIndex);
  validateU16('chunkCount', p.chunkCount);
  if (p.chunkCount < 1 || p.chunkIndex >= p.chunkCount) throw new Error('invalid chunk coordinates');
  const classBytes = utf8ToBytes(p.classId);
  if (classBytes.length > 0xffff) throw new Error('classId too long');
  if ((p.kind === 'filler' || p.kind === 'resync-req') && p.classId !== '') throw new Error('control cells use an empty classId');
  const eBumps = p.eBumps ?? [];
  const confirms = p.levelConfirms ?? [];
  const removes = p.removes ?? [];
  const adds = p.adds ?? [];
  if (eBumps.length > 0xffff || confirms.length > 0xffff || removes.length > 0xffff || adds.length > 0xffff) throw new Error('too many entries');
  const parts: Uint8Array[] = [
    new Uint8Array([2, kind, p.cut ? 1 : 0]),
    u32(p.fullEpoch),
    u16(p.chunkIndex),
    u16(p.chunkCount),
    u16(classBytes.length),
    classBytes,
    u16(eBumps.length),
  ];
  for (const bump of eBumps) {
    validateU32('e', bump.e);
    parts.push(canonicalFp(bump.peer), u32(bump.e));
  }
  parts.push(u16(confirms.length));
  for (const confirm of confirms) {
    const level = LEVELS.indexOf(confirm.level);
    if (level < 0) throw new Error('bad visibility level');
    parts.push(canonicalFp(confirm.peer), new Uint8Array([level]));
  }
  parts.push(u16(removes.length));
  for (const slot of removes) {
    if (!(slot instanceof Uint8Array) || slot.length !== 24) throw new Error('removes must be 24-byte slots');
    parts.push(slot);
  }
  parts.push(u16(adds.length));
  for (const item of adds) {
    if (!(item.slot instanceof Uint8Array) || item.slot.length !== 24) throw new Error('adds must use 24-byte slots');
    if (!(item.litStamp instanceof Uint8Array) || item.litStamp.length > 0xffff) throw new Error('litStamp must fit u16 length');
    parts.push(item.slot, u16(item.litStamp.length), item.litStamp, new Uint8Array([item.trialOptIn ? 1 : 0]));
  }
  return concatBytes(...parts);
}

function packCell(p: LineCellPayload): Uint8Array {
  const body = binaryPayload(p);
  if (body.length > MAX_PAYLOAD_BYTES) throw new Error('line cell payload exceeds capacity');
  const out = new Uint8Array(LINE_CELL_BYTES);
  new DataView(out.buffer).setUint16(0, body.length, false);
  out.set(body, 2);
  out.set(randomBytes(LINE_CELL_BYTES - 2 - body.length), 2 + body.length);
  return out;
}

export function encodeLineCell(payload: LineCellPayload): Uint8Array {
  return packCell(payload);
}

function fits(p: LineCellPayload): boolean {
  return binaryPayload(p).length <= MAX_PAYLOAD_BYTES;
}

/** Split large item sets across same-length cells. A modified app can retain old halves; the fixed-size wire shape only
 *  limits what a current honest sender publishes now, not what old software stored. */
export function encodeLineCells(payload: LineCellPayload): Uint8Array[] {
  const normalized: LineCellPayload = { ...payload, chunkIndex: 0, chunkCount: 1 };
  if (fits(normalized)) return [packCell(normalized)];
  type Unit = { kind: 'add'; item: LineSlotItem } | { kind: 'remove'; item: Uint8Array };
  const units: Unit[] = [
    ...(payload.removes ?? []).map((item) => ({ kind: 'remove' as const, item })),
    ...(payload.adds ?? []).map((item) => ({ kind: 'add' as const, item })),
  ];
  const chunks: Array<{ adds: LineSlotItem[]; removes: Uint8Array[] }> = [];
  let adds: LineSlotItem[] = [];
  let removes: Uint8Array[] = [];
  const current = () => ({ ...normalized, adds, removes });
  for (const unit of units) {
    const nextAdds = unit.kind === 'add' ? [...adds, unit.item as LineSlotItem] : adds;
    const nextRemoves = unit.kind === 'remove' ? [...removes, unit.item as Uint8Array] : removes;
    const trial = { ...normalized, adds: nextAdds, removes: nextRemoves };
    if (!fits(trial) && (adds.length + removes.length > 0)) {
      chunks.push({ adds, removes });
      adds = [];
      removes = [];
    }
    if (unit.kind === 'add') adds.push(unit.item as LineSlotItem);
    else removes.push(unit.item as Uint8Array);
    if (!fits(current())) throw new Error('one line item exceeds cell capacity');
  }
  if (adds.length + removes.length > 0 || chunks.length === 0) chunks.push({ adds, removes });
  return chunks.map((chunk, i) => packCell({
    ...normalized,
    adds: chunk.adds,
    removes: chunk.removes,
    chunkIndex: i,
    chunkCount: chunks.length,
  }));
}

export function decodeLineCell(bytes: Uint8Array): LineCellPayload {
  if (!(bytes instanceof Uint8Array) || bytes.length !== LINE_CELL_BYTES) throw new Error(`line cell must be exactly ${LINE_CELL_BYTES} bytes`);
  const len = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(0, false);
  if (len > MAX_PAYLOAD_BYTES) throw new Error('line cell length prefix out of range');
  const b = bytes.slice(2, 2 + len);
  let at = 0;
  const take = (n: number) => {
    if (at + n > b.length) throw new Error('truncated line cell');
    const out = b.slice(at, at + n);
    at += n;
    return out;
  };
  const readU16 = () => new DataView(take(2).buffer).getUint16(0, false);
  const readU32 = () => new DataView(take(4).buffer).getUint32(0, false);
  const v = take(1)[0];
  const kind = KINDS[take(1)[0]];
  const flags = take(1)[0];
  if (v !== 2 || !kind || (flags & ~1) !== 0) throw new Error('unsupported line cell');
  const fullEpoch = readU32();
  const chunkIndex = readU16();
  const chunkCount = readU16();
  const classLen = readU16();
  const classId = new TextDecoder().decode(take(classLen));
  if (chunkCount < 1 || chunkIndex >= chunkCount) throw new Error('invalid chunk coordinates');
  if ((kind === 'filler' || kind === 'resync-req') && classId !== '') throw new Error('control cells use an empty classId');
  const eBumps: Array<{ peer: string; e: number }> = [];
  for (let i = readU16(); i > 0; i--) eBumps.push({ peer: bytesToHex(take(32)), e: readU32() });
  const levelConfirms: Array<{ peer: string; level: VisibilityLevel }> = [];
  for (let i = readU16(); i > 0; i--) {
    const peer = bytesToHex(take(32));
    const level = LEVELS[take(1)[0]];
    if (!level) throw new Error('bad visibility level');
    levelConfirms.push({ peer, level });
  }
  const removes: Uint8Array[] = [];
  for (let i = readU16(); i > 0; i--) removes.push(take(24));
  const adds: LineSlotItem[] = [];
  for (let i = readU16(); i > 0; i--) {
    const slot = take(24);
    const stampLen = readU16();
    const litStamp = take(stampLen);
    const trial = take(1)[0];
    if (trial > 1) throw new Error('bad trial flag');
    adds.push({ slot, litStamp, trialOptIn: trial === 1 });
  }
  if (at !== b.length) throw new Error('trailing line cell bytes');
  return {
    v: 2,
    kind,
    classId,
    fullEpoch,
    chunkIndex,
    chunkCount,
    ...(flags & 1 ? { cut: true } : {}),
    ...(eBumps.length ? { eBumps } : {}),
    ...(levelConfirms.length ? { levelConfirms } : {}),
    ...(adds.length ? { adds } : {}),
    ...(removes.length ? { removes } : {}),
  };
}

export function encodeFillerCell(): Uint8Array {
  return packCell({ v: 2, kind: 'filler', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1 });
}

/**
 * The carrier's question about a letter that waits on this phone (CarrierDeps.replaceable): a set, a small change and a filler may make way for
 * a newer set, and the filler stands in for one with no successor. A cut and an ask for a full set are said once, so they always go.
 */
export function replaceableLineLetter(feature: string, body: Uint8Array): Uint8Array | null {
  if (feature !== 'line') return null;
  const cell = decodeLineCell(body);
  return cell.cut || cell.kind === 'resync-req' ? null : encodeFillerCell();
}
