// src/lib/messaging/lw2-experimental/epoch-drip.ts
// Clean-room experimental transport/framing carrier for piggybacked LW2 epoch
// distribution. This module was written from the local experimental contract
// only (MIT/Apache-2.0-style implementation; zero AGPLv3 code). It is a PoC
// loss-tolerant carrier, not a formally proved replacement for ML-KEM Braid,
// SPQR SCKA, or any fleet-owned ratchet/key-agreement construction.

export const DEFAULT_SLICE_BYTES = 64;
export const MAX_DRIP_EPOCH_BYTES = 16_384;
export const MAX_NACK_MISSING = 16;
export const MAX_CONCURRENT_RECEIVE_BUFFERS = 8;
export const MAX_COMPLETED_DRIPS = 32;

export interface EpochSlice {
  epochId: Uint8Array;
  seq: number;
  total: number;
  data: Uint8Array;
}

export interface EpochSliceNack {
  epochId: Uint8Array;
  receivedCount: number;
  total: number;
  missing: number[];
}

export interface DripPayload {
  userData: Uint8Array;
  slice?: EpochSlice;
  nack?: EpochSliceNack;
  epochAck?: Uint8Array;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function keyOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function bytesFromHex(hex: unknown, name: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) throw new Error(`malformed ${name}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function validSeqArray(value: unknown, max: number, name: string): number[] {
  if (!Array.isArray(value)) throw new Error(`malformed ${name}`);
  const out: number[] = [];
  for (const seq of value) {
    if (!Number.isInteger(seq) || seq < 0 || seq >= max || out.includes(seq)) throw new Error(`malformed ${name}`);
    out.push(seq);
  }
  return out;
}

export interface EpochDripSenderState {
  version: 1;
  epochId: string | null;
  slices: string[];
  normalQueue: number[];
  missingQueue: number[];
}

export interface EpochDripReceiverState {
  version: 1;
  buffers: { epochId: string; total: number; highestSeenSeq: number; chunks: [number, string][] }[];
  completed: string[];
}

function assertU16(n: number, name: string): void {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error(`${name} out of u16 range`);
}

function validateEpochId(epochId: Uint8Array): void {
  if (!(epochId instanceof Uint8Array) || epochId.length !== 8) throw new Error('epochId must be exactly 8 bytes');
}

function validateSlice(slice: EpochSlice): void {
  validateEpochId(slice.epochId);
  assertU16(slice.seq, 'slice seq');
  assertU16(slice.total, 'slice total');
  if (slice.total === 0) throw new Error('slice total must be nonzero');
  if (slice.total > MAX_DRIP_EPOCH_BYTES) throw new Error('slice total exceeds drip cap');
  if (slice.seq >= slice.total) throw new Error('slice seq out of range');
  if (!(slice.data instanceof Uint8Array) || slice.data.length === 0) throw new Error('slice data must be nonempty');
  assertU16(slice.data.length, 'slice data length');
}

function validateNack(nack: EpochSliceNack): void {
  validateEpochId(nack.epochId);
  assertU16(nack.receivedCount, 'nack receivedCount');
  assertU16(nack.total, 'nack total');
  if (nack.total === 0) throw new Error('nack total must be nonzero');
  if (nack.total > MAX_DRIP_EPOCH_BYTES) throw new Error('nack total exceeds drip cap');
  if (nack.receivedCount > nack.total) throw new Error('nack receivedCount exceeds total');
  if (!Array.isArray(nack.missing) || nack.missing.length > MAX_NACK_MISSING) throw new Error('nack missing count out of range');
  for (const seq of nack.missing) {
    assertU16(seq, 'nack missing seq');
    if (seq >= nack.total) throw new Error('nack missing seq out of range');
  }
}

export function encodeDripPayload(p: DripPayload): Uint8Array {
  if (!(p.userData instanceof Uint8Array)) throw new Error('userData must be bytes');
  assertU16(p.userData.length, 'userData length');
  let flags = 0;
  if (p.slice) {
    validateSlice(p.slice);
    flags |= 0x01;
  }
  if (p.nack) {
    validateNack(p.nack);
    flags |= 0x02;
  }
  if (p.epochAck) {
    if (!(p.epochAck instanceof Uint8Array) || p.epochAck.length === 0) throw new Error('epochAck must be nonempty bytes');
    assertU16(p.epochAck.length, 'epochAck length');
    flags |= 0x04;
  }
  let size = 1 + 2 + p.userData.length;
  if (p.slice) size += 8 + 2 + 2 + 2 + p.slice.data.length;
  if (p.nack) size += 8 + 2 + 2 + 1 + 2 * p.nack.missing.length;
  if (p.epochAck) size += 2 + p.epochAck.length;
  const out = new Uint8Array(size);
  const view = new DataView(out.buffer);
  let o = 0;
  out[o++] = flags;
  if (p.slice) {
    out.set(p.slice.epochId, o); o += 8;
    view.setUint16(o, p.slice.seq); o += 2;
    view.setUint16(o, p.slice.total); o += 2;
    view.setUint16(o, p.slice.data.length); o += 2;
    out.set(p.slice.data, o); o += p.slice.data.length;
  }
  if (p.nack) {
    out.set(p.nack.epochId, o); o += 8;
    view.setUint16(o, p.nack.receivedCount); o += 2;
    view.setUint16(o, p.nack.total); o += 2;
    out[o++] = p.nack.missing.length;
    for (const seq of p.nack.missing) {
      view.setUint16(o, seq); o += 2;
    }
  }
  if (p.epochAck) {
    view.setUint16(o, p.epochAck.length); o += 2;
    out.set(p.epochAck, o); o += p.epochAck.length;
  }
  view.setUint16(o, p.userData.length); o += 2;
  out.set(p.userData, o);
  return out;
}

class Reader {
  private view: DataView;
  constructor(private bytes: Uint8Array, private offset = 0) {
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  }
  remaining(): number { return this.bytes.length - this.offset; }
  u8(): number {
    if (this.remaining() < 1) throw new Error('truncated drip payload');
    return this.bytes[this.offset++];
  }
  u16(): number {
    if (this.remaining() < 2) throw new Error('truncated drip payload');
    const n = this.view.getUint16(this.offset);
    this.offset += 2;
    return n;
  }
  bytesN(n: number): Uint8Array {
    if (n < 0 || this.remaining() < n) throw new Error('truncated drip payload');
    const out = this.bytes.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
}

export function decodeDripPayload(bytes: Uint8Array): DripPayload {
  if (!(bytes instanceof Uint8Array) || bytes.length < 3) throw new Error('truncated drip payload');
  const r = new Reader(bytes);
  const flags = r.u8();
  if ((flags & ~0x07) !== 0) throw new Error('unknown drip flags');
  let slice: EpochSlice | undefined;
  let nack: EpochSliceNack | undefined;
  let epochAck: Uint8Array | undefined;
  if ((flags & 0x01) !== 0) {
    const epochId = r.bytesN(8);
    const seq = r.u16();
    const total = r.u16();
    const len = r.u16();
    const data = r.bytesN(len);
    slice = { epochId, seq, total, data };
    validateSlice(slice);
  }
  if ((flags & 0x02) !== 0) {
    const epochId = r.bytesN(8);
    const receivedCount = r.u16();
    const total = r.u16();
    const count = r.u8();
    const missing: number[] = [];
    for (let i = 0; i < count; i++) missing.push(r.u16());
    nack = { epochId, receivedCount, total, missing };
    validateNack(nack);
  }
  if ((flags & 0x04) !== 0) {
    const len = r.u16();
    if (len === 0) throw new Error('epochAck must be nonempty');
    epochAck = r.bytesN(len);
  }
  const userLen = r.u16();
  const userData = r.bytesN(userLen);
  if (r.remaining() !== 0) throw new Error('trailing bytes in drip payload');
  return { userData, ...(slice ? { slice } : {}), ...(nack ? { nack } : {}), ...(epochAck ? { epochAck } : {}) };
}

export class EpochDripSender {
  private epochId: Uint8Array | null = null;
  private slices: Uint8Array[] = [];
  private normalQueue: number[] = [];
  private missingQueue: number[] = [];

  startEpoch(epochId: Uint8Array, epochFrameBytes: Uint8Array, sliceBytes = DEFAULT_SLICE_BYTES): void {
    validateEpochId(epochId);
    if (!(epochFrameBytes instanceof Uint8Array) || epochFrameBytes.length === 0) throw new Error('epoch frame must be nonempty bytes');
    if (epochFrameBytes.length > MAX_DRIP_EPOCH_BYTES) throw new Error('epoch frame exceeds drip cap');
    if (!Number.isInteger(sliceBytes) || sliceBytes < 1 || sliceBytes > MAX_DRIP_EPOCH_BYTES) throw new Error('invalid slice size');
    this.epochId = epochId.slice();
    this.slices = [];
    for (let at = 0; at < epochFrameBytes.length; at += sliceBytes) {
      this.slices.push(epochFrameBytes.slice(at, at + sliceBytes));
    }
    this.normalQueue = this.slices.map((_, i) => i);
    this.missingQueue = [];
  }

  isActive(): boolean {
    return this.epochId !== null;
  }

  currentEpochId(): Uint8Array | null {
    return this.epochId ? this.epochId.slice() : null;
  }

  totalSlices(): number {
    return this.slices.length;
  }

  remainingInQueue(): number {
    return this.normalQueue.length + this.missingQueue.length;
  }

  nextSlice(): EpochSlice | null {
    if (!this.epochId) return null;
    const seq = this.missingQueue.length ? this.missingQueue.shift()! : this.normalQueue.shift();
    if (seq === undefined) return null;
    return { epochId: this.epochId.slice(), seq, total: this.slices.length, data: this.slices[seq].slice() };
  }

  applyNack(nack: EpochSliceNack): number {
    if (!this.epochId || !bytesEqual(nack.epochId, this.epochId)) return 0;
    if (!Number.isInteger(nack.total) || nack.total !== this.slices.length) return 0;
    if (!Array.isArray(nack.missing) || nack.missing.length > MAX_NACK_MISSING) return 0;
    let queued = 0;
    for (const seq of nack.missing) {
      if (!Number.isInteger(seq) || seq < 0 || seq >= this.slices.length) continue;
      if (this.normalQueue.includes(seq) || this.missingQueue.includes(seq)) continue;
      this.missingQueue.push(seq);
      queued++;
    }
    return queued;
  }

  onEpochAck(epochId: Uint8Array): boolean {
    if (!this.epochId || !bytesEqual(epochId, this.epochId)) return false;
    this.epochId = null;
    this.slices = [];
    this.normalQueue = [];
    this.missingQueue = [];
    return true;
  }

  exportState(): EpochDripSenderState {
    return {
      version: 1,
      epochId: this.epochId ? hexOf(this.epochId) : null,
      slices: this.slices.map(hexOf),
      normalQueue: this.normalQueue.slice(),
      missingQueue: this.missingQueue.slice(),
    };
  }

  importState(state: EpochDripSenderState): void {
    const restored = EpochDripSender.fromState(state);
    this.epochId = restored.epochId;
    this.slices = restored.slices;
    this.normalQueue = restored.normalQueue;
    this.missingQueue = restored.missingQueue;
  }

  static fromState(state: EpochDripSenderState): EpochDripSender {
    if (!state || state.version !== 1) throw new Error('malformed sender snapshot');
    const out = new EpochDripSender();
    if (state.epochId === null) {
      if (!Array.isArray(state.slices) || state.slices.length !== 0 || !Array.isArray(state.normalQueue) || state.normalQueue.length !== 0 || !Array.isArray(state.missingQueue) || state.missingQueue.length !== 0)
        throw new Error('malformed sender snapshot');
      return out;
    }
    const epochId = bytesFromHex(state.epochId, 'sender epochId');
    validateEpochId(epochId);
    if (!Array.isArray(state.slices) || state.slices.length === 0 || state.slices.length > MAX_DRIP_EPOCH_BYTES) throw new Error('malformed sender slices');
    const slices = state.slices.map((hex, i) => {
      const part = bytesFromHex(hex, `sender slice ${i}`);
      if (part.length === 0) throw new Error('malformed sender slice');
      return part;
    });
    if (slices.reduce((n, part) => n + part.length, 0) > MAX_DRIP_EPOCH_BYTES) throw new Error('sender snapshot exceeds drip cap');
    out.epochId = epochId;
    out.slices = slices;
    out.normalQueue = validSeqArray(state.normalQueue, slices.length, 'sender normalQueue');
    out.missingQueue = validSeqArray(state.missingQueue, slices.length, 'sender missingQueue');
    if (out.missingQueue.some((seq) => out.normalQueue.includes(seq))) throw new Error('sender snapshot queues overlap');
    return out;
  }
}

interface ReceiverBuffer {
  epochId: Uint8Array;
  total: number;
  chunks: Map<number, Uint8Array>;
  bytes: number;
  highestSeenSeq: number;
}

export class EpochDripReceiver {
  private buffers = new Map<string, ReceiverBuffer>();
  private completed = new Set<string>();

  private result(buf: ReceiverBuffer | null, epochId: Uint8Array, accepted: boolean, total: number): { accepted: boolean; complete: boolean; receivedCount: number; total: number; gapDetected: boolean } {
    if (!buf) {
      return { accepted, complete: this.completed.has(keyOf(epochId)), receivedCount: 0, total, gapDetected: false };
    }
    let gapDetected = false;
    for (let i = 0; i < buf.highestSeenSeq; i++) {
      if (!buf.chunks.has(i)) {
        gapDetected = true;
        break;
      }
    }
    return { accepted, complete: buf.chunks.size === buf.total, receivedCount: buf.chunks.size, total: buf.total, gapDetected };
  }

  ingestSlice(slice: EpochSlice): { accepted: boolean; complete: boolean; receivedCount: number; total: number; gapDetected: boolean } {
    const total = Number.isInteger(slice?.total) ? slice.total : 0;
    try {
      validateSlice(slice);
    } catch {
      return this.result(null, slice?.epochId ?? new Uint8Array(0), false, total);
    }
    const key = keyOf(slice.epochId);
    if (this.completed.has(key)) {
      return { accepted: true, complete: true, receivedCount: slice.total, total: slice.total, gapDetected: false };
    }
    let buf = this.buffers.get(key);
    if (buf && buf.total !== slice.total) return this.result(buf, slice.epochId, false, slice.total);
    if (!buf) {
      buf = { epochId: slice.epochId.slice(), total: slice.total, chunks: new Map(), bytes: 0, highestSeenSeq: -1 };
      this.buffers.set(key, buf);
      if (this.buffers.size > MAX_CONCURRENT_RECEIVE_BUFFERS) {
        const oldest = this.buffers.keys().next().value;
        if (oldest !== undefined) this.buffers.delete(oldest);
      }
    }
    if (buf.chunks.has(slice.seq)) return this.result(buf, slice.epochId, true, slice.total);
    if (buf.bytes + slice.data.length > MAX_DRIP_EPOCH_BYTES) return this.result(buf, slice.epochId, false, slice.total);
    buf.chunks.set(slice.seq, slice.data.slice());
    buf.bytes += slice.data.length;
    buf.highestSeenSeq = Math.max(buf.highestSeenSeq, slice.seq);
    return this.result(buf, slice.epochId, true, slice.total);
  }

  missingSeqs(epochId: Uint8Array): number[] {
    const buf = this.buffers.get(keyOf(epochId));
    if (!buf) return [];
    const out: number[] = [];
    for (let i = 0; i < buf.total; i++) if (!buf.chunks.has(i)) out.push(i);
    return out;
  }

  buildNack(epochId: Uint8Array, maxMissing = MAX_NACK_MISSING): EpochSliceNack | null {
    if (!Number.isInteger(maxMissing) || maxMissing < 1 || maxMissing > MAX_NACK_MISSING) throw new Error('invalid maxMissing');
    const buf = this.buffers.get(keyOf(epochId));
    if (!buf || buf.chunks.size === buf.total) return null;
    return {
      epochId: epochId.slice(),
      receivedCount: buf.chunks.size,
      total: buf.total,
      missing: this.missingSeqs(epochId).slice(0, maxMissing),
    };
  }

  tryAssemble(epochId: Uint8Array): Uint8Array | null {
    const key = keyOf(epochId);
    const buf = this.buffers.get(key);
    if (!buf || buf.chunks.size !== buf.total) return null;
    let len = 0;
    for (let i = 0; i < buf.total; i++) len += buf.chunks.get(i)!.length;
    if (len > MAX_DRIP_EPOCH_BYTES) {
      this.buffers.delete(key);
      return null;
    }
    const out = new Uint8Array(len);
    let at = 0;
    for (let i = 0; i < buf.total; i++) {
      const part = buf.chunks.get(i)!;
      out.set(part, at);
      at += part.length;
    }
    this.buffers.delete(key);
    this.completed.add(key);
    if (this.completed.size > MAX_COMPLETED_DRIPS) {
      const oldest = this.completed.values().next().value;
      if (oldest !== undefined) this.completed.delete(oldest);
    }
    return out;
  }

  exportState(): EpochDripReceiverState {
    const buffers = Array.from(this.buffers.values()).sort((a, b) => hexOf(a.epochId).localeCompare(hexOf(b.epochId))).map((buf) => ({
      epochId: hexOf(buf.epochId),
      total: buf.total,
      highestSeenSeq: buf.highestSeenSeq,
      chunks: Array.from(buf.chunks.entries())
        .sort((a, b) => a[0] - b[0])
        .map(([seq, data]): [number, string] => [seq, hexOf(data)]),
    }));
    return { version: 1, buffers, completed: Array.from(this.completed) };
  }

  importState(state: EpochDripReceiverState): void {
    const restored = EpochDripReceiver.fromState(state);
    this.buffers = restored.buffers;
    this.completed = restored.completed;
  }

  static fromState(state: EpochDripReceiverState): EpochDripReceiver {
    if (!state || state.version !== 1 || !Array.isArray(state.buffers) || !Array.isArray(state.completed)) throw new Error('malformed receiver snapshot');
    if (state.buffers.length > MAX_CONCURRENT_RECEIVE_BUFFERS || state.completed.length > MAX_COMPLETED_DRIPS) throw new Error('receiver snapshot exceeds state caps');
    const out = new EpochDripReceiver();
    const seen = new Set<string>();
    for (const snap of state.buffers) {
      const epochId = bytesFromHex(snap.epochId, 'receiver epochId');
      validateEpochId(epochId);
      if (!Number.isInteger(snap.total) || snap.total < 1 || snap.total > MAX_DRIP_EPOCH_BYTES) throw new Error('malformed receiver total');
      if (!Number.isInteger(snap.highestSeenSeq) || snap.highestSeenSeq < -1 || snap.highestSeenSeq >= snap.total) throw new Error('malformed receiver high-water mark');
      if (!Array.isArray(snap.chunks)) throw new Error('malformed receiver chunks');
      const key = keyOf(epochId);
      if (seen.has(key)) throw new Error('duplicate receiver snapshot buffer');
      seen.add(key);
      const chunks = new Map<number, Uint8Array>();
      let bytes = 0;
      let highest = -1;
      for (const entry of snap.chunks) {
        if (!Array.isArray(entry) || entry.length !== 2) throw new Error('malformed receiver chunk entry');
        const [seq, hex] = entry;
        if (!Number.isInteger(seq) || seq < 0 || seq >= snap.total || chunks.has(seq)) throw new Error('malformed receiver chunk seq');
        const data = bytesFromHex(hex, 'receiver chunk data');
        if (data.length === 0) throw new Error('malformed receiver chunk data');
        bytes += data.length;
        if (bytes > MAX_DRIP_EPOCH_BYTES) throw new Error('receiver snapshot exceeds drip cap');
        chunks.set(seq, data);
        highest = Math.max(highest, seq);
      }
      if (highest !== snap.highestSeenSeq) throw new Error('receiver snapshot high-water mismatch');
      out.buffers.set(key, { epochId, total: snap.total, chunks, bytes, highestSeenSeq: snap.highestSeenSeq });
    }
    for (const hex of state.completed) {
      const epochId = bytesFromHex(hex, 'completed epochId');
      validateEpochId(epochId);
      const key = keyOf(epochId);
      if (out.buffers.has(key)) throw new Error('receiver buffer also marked complete');
      out.completed.add(key);
    }
    return out;
  }
}
