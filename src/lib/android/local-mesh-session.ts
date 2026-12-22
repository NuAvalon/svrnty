// src/lib/android/local-mesh-session.ts — experimental Android local-mesh PoC glue.
// This module is explicitly a branch-local harness: pocCrypto is a stand-in for
// the production TripleRatchet, and the demo card verifier accepts the shaped
// demo card legs. Never import this from production identity/message paths.

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  Lw2Session,
  pocCrypto,
  type Ingress,
  type Lw2Card,
  type Lw2Crypto,
  type Lw2EpochCfg,
} from '@/lib/messaging/lw2-experimental/lw2-session';
import {
  encodeFrame,
  decodeFrame,
  chunkFrame,
  ChunkReassembler,
  LW2_VERSION,
  Lw2Type,
} from '@/lib/messaging/lw2-experimental/lw2-frame';
import {
  chainBoot,
  chainStep,
  deriveMeshAlias,
  frameMac,
  bytesToHex,
  hexToBytes,
} from '@/lib/messaging/mesh-alias-poc/mesh-alias-web';

export { chunkFrame, ChunkReassembler, bytesToHex, hexToBytes };

export type PresencePosture = 'off' | 'contacts' | 'event';

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Deterministic event-ring root for demos/tests only. */
export function deriveEventRoot(passphrase: string): Uint8Array {
  return sha256(utf8ToBytes(`svrnty:event-psk-root:v1:${passphrase}`));
}

/** Deterministic LW2 session secret for demos/tests only.
 *  This is an experimental PoC stand-in for the production TripleRatchet
 *  bootstrap — NOT production key agreement and NOT a production PSK design. */
export function deriveEventSessionSecret(passphrase: string): Uint8Array {
  return sha256(utf8ToBytes(`svrnty:event-psk-lw2:v1:${passphrase}`));
}

export function currentWindow(nowMs = Date.now(), windowMs = 300_000): number {
  return Math.floor(nowMs / windowMs);
}

/** Derive the current rotating alias for one member fingerprint. */
export function deriveWindowAlias(root32: Uint8Array, memberFp32: Uint8Array, win: number): Uint8Array {
  const chain = chainBoot(root32, win);
  return deriveMeshAlias(chain.key, memberFp32, win);
}

export interface AliasRecognition {
  memberFp32: Uint8Array;
  window: number;
}

/** UTC-day boot window for Event PSK demos. Both phones independently boot at
 *  the same window-epoch boundary and catch up forward through the one-way
 *  chain; at 5-minute windows this is at most 288 HKDF steps per day. */
export function eventBootWindow(nowMs = Date.now(), windowMs = 300_000): number {
  const dayMs = 86_400_000;
  const dayStartMs = Math.floor(nowMs / dayMs) * dayMs;
  return Math.floor(dayStartMs / windowMs);
}

/** Forward-only rotating-alias ratchet. The root is used only during
 *  construction and is not retained. Chain positions older than the accept
 *  span {w-1, w, w+1} are zeroed and erased as the ratchet advances. */
export class MeshAliasRatchet {
  private readonly chain = new Map<number, Uint8Array>();
  private current: number;

  constructor(root32: Uint8Array, bootWindow: number) {
    if (!Number.isSafeInteger(bootWindow) || bootWindow < 0) throw new Error('invalid boot window');
    const boot = chainBoot(root32, bootWindow);
    this.current = bootWindow;
    this.chain.set(boot.window, boot.key);
    const next = chainStep(boot);
    this.chain.set(next.window, next.key);
  }

  get currentWindow(): number {
    return this.current;
  }

  advanceTo(targetWindow: number): void {
    if (targetWindow < this.current) throw new Error('cannot step backward');
    let highest = Math.max(...this.chain.keys());
    let cursor = { key: this.chain.get(highest)!, window: highest };
    while (cursor.window < targetWindow + 1) {
      cursor = chainStep(cursor);
      this.chain.set(cursor.window, cursor.key);
    }
    this.current = targetWindow;
    for (const [win, key] of [...this.chain.entries()]) {
      if (win < targetWindow - 1) {
        key.fill(0);
        this.chain.delete(win);
      }
    }
  }

  private keyFor(win: number): Uint8Array {
    if (win < this.current - 1 || win > this.current + 1) throw new Error('window outside retained accept span');
    const key = this.chain.get(win);
    if (!key) throw new Error('window key is not retained');
    return key;
  }

  aliasFor(memberFp32: Uint8Array, win: number): Uint8Array {
    return deriveMeshAlias(this.keyFor(win), memberFp32, win);
  }

  macFor(win: number, invariantBytes: Uint8Array): Uint8Array {
    return frameMac(this.keyFor(win), invariantBytes);
  }

  /** Derive aliases for a contiguous future window span without advancing or
   *  erasing this live ratchet's retained accept span. Used only to hand a
   *  bounded schedule to the native advertiser. */
  futureAliases(memberFp32: Uint8Array, firstWindow: number, count: number): Uint8Array[] {
    if (!Number.isSafeInteger(firstWindow) || firstWindow < 0 || !Number.isSafeInteger(count) || count < 1) {
      throw new Error('invalid future alias span');
    }
    const retained = [...this.chain.keys()].sort((a, b) => a - b);
    let baseWindow = retained.filter((win) => win <= firstWindow).pop();
    if (baseWindow === undefined) baseWindow = retained[0];
    if (baseWindow === undefined) throw new Error('ratchet has no chain state');
    let cursor: { key: Uint8Array; window: number } = { key: new Uint8Array(this.chain.get(baseWindow)!), window: baseWindow };
    while (cursor.window < firstWindow) {
      const prior = cursor.key;
      cursor = chainStep(cursor);
      prior.fill(0);
    }
    const out: Uint8Array[] = [];
    for (let i = 0; i < count; i++) {
      out.push(deriveMeshAlias(cursor.key, memberFp32, cursor.window));
      const prior = cursor.key;
      cursor = chainStep(cursor);
      prior.fill(0);
    }
    cursor.key.fill(0);
    return out;
  }

  recognize(candidateFp32s: Uint8Array[], alias8: Uint8Array, nowWindow: number): AliasRecognition | null {
    if (alias8.length !== 8) return null;
    this.advanceTo(nowWindow);
    for (const win of [nowWindow - 1, nowWindow, nowWindow + 1]) {
      if (win < 0) continue;
      const key = this.chain.get(win);
      if (!key) continue;
      for (const fp of candidateFp32s) {
        if (bytesEqual(deriveMeshAlias(key, fp, win), alias8)) return { memberFp32: fp, window: win };
      }
    }
    return null;
  }

  retainedWindows(): number[] {
    return [...this.chain.keys()].sort((a, b) => a - b);
  }
}

/** Recognize an alias in the spec §2/§3 accept span {w-1, w, w+1}. */
export function recognizeAlias(
  root32: Uint8Array,
  candidateFp32s: Uint8Array[],
  alias8: Uint8Array,
  nowMs = Date.now(),
  windowMs = 300_000,
): AliasRecognition | null {
  if (alias8.length !== 8) return null;
  const w = currentWindow(nowMs, windowMs);
  for (const win of [w - 1, w, w + 1]) {
    if (win < 0) continue;
    for (const fp of candidateFp32s) {
      if (bytesEqual(deriveWindowAlias(root32, fp, win), alias8)) return { memberFp32: fp, window: win };
    }
  }
  return null;
}

/** Compact BLE wire envelope: magic 'SM' ‖ rotating alias(8) ‖ LW2 frame bytes. */
export function packMeshBlePacket(alias8: Uint8Array, lw2Bytes: Uint8Array): Uint8Array {
  if (alias8.length !== 8) throw new Error('mesh packet alias must be 8 bytes');
  const out = new Uint8Array(2 + 8 + lw2Bytes.length);
  out[0] = 0x53; // S
  out[1] = 0x4d; // M
  out.set(alias8, 2);
  out.set(lw2Bytes, 10);
  return out;
}

export function unpackMeshBlePacket(buf: Uint8Array): { alias8: Uint8Array; lw2Bytes: Uint8Array } | null {
  if (buf.length < 10 || buf[0] !== 0x53 || buf[1] !== 0x4d) return null;
  return { alias8: buf.slice(2, 10), lw2Bytes: buf.slice(10) };
}

/** True when encoded LW2 bytes are a CBOR CHUNK control frame. */
export function isLw2ChunkFrame(frameBytes: Uint8Array): boolean {
  try {
    return decodeFrame(frameBytes).t === Lw2Type.CHUNK;
  } catch {
    return false;
  }
}

/** MAC over the transit-invariant LW2 bytes for diagnostics in this PoC. The
 *  compact Android envelope above intentionally remains exactly SM‖alias‖LW2;
 *  the MAC is computed/displayed by the harness but not inserted into that
 *  fixed wire layout. */
export function meshFrameMac(root32: Uint8Array, win: number, lw2Bytes: Uint8Array): Uint8Array {
  const chain = chainBoot(root32, win);
  return frameMac(chain.key, lw2Bytes);
}

/** Deterministic 32-byte demo fingerprint for a label such as Phone A/B. */
export function demoFingerprint(label: string): Uint8Array {
  return sha256(utf8ToBytes(`svrnty:android-demo-fp:v1:${label}`));
}

/** Accept either a 64-char lowercase/uppercase hex fingerprint or a label. */
export function demoFingerprintFromInput(input: string): Uint8Array {
  const trimmed = input.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) return hexToBytes(trimmed.toLowerCase());
  return demoFingerprint(trimmed);
}

function expandDemoBytes(seed32: Uint8Array, label: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let off = 0;
  for (let ctr = 0; off < len; ctr++) {
    const c = new Uint8Array(4);
    new DataView(c.buffer).setUint32(0, ctr, false);
    const block = sha256(concatBytes(utf8ToBytes('svrnty:android-demo-card-v1'), utf8ToBytes(label), seed32, c));
    out.set(block.slice(0, Math.min(32, len - off)), off);
    off += 32;
  }
  return out;
}

/** Build a deterministic shaped demo card. The large fields are filler bytes
 *  of the correct lengths so the LW2 state machine can exercise its wire and
 *  epoch rules without minting or moving real identity keys. */
export function makeDemoCard(seed32: Uint8Array): Lw2Card {
  if (seed32.length !== 32) throw new Error('demo card seed must be 32 bytes');
  const signPk = expandDemoBytes(seed32, 'sign', 32);
  const encPk = expandDemoBytes(seed32, 'enc', 32);
  const kemPk = expandDemoBytes(seed32, 'kem', 1568);
  const sigPk = expandDemoBytes(seed32, 'sig', 2592);
  const fromFp = sha256(concatBytes(signPk, encPk, kemPk, sigPk));
  return {
    fromFp,
    signPk,
    encPk,
    kemPk,
    sigPk,
    cardSig: {
      ed25519: expandDemoBytes(seed32, 'ed25519-sig', 64),
      mldsa: expandDemoBytes(seed32, 'mldsa-sig', 4627),
    },
  };
}

export function encodeDemoCard(card: Lw2Card): Uint8Array {
  return encodeFrame({
    v: LW2_VERSION,
    t: Lw2Type.CTRL_CARD,
    fields: {
      10: card.fromFp,
      11: card.signPk,
      12: card.encPk,
      13: card.kemPk,
      14: card.sigPk,
      15: { ed25519: card.cardSig.ed25519, mldsa: card.cardSig.mldsa },
    },
  });
}

/** PoC-only crypto provider: the underlying AEAD/key schedule come from
 *  pocCrypto, while card-signature verification is unconditionally positive
 *  for the deterministic shaped demo cards above. This exists only inside this
 *  labeled Android harness and must never be copied into production code. */
export function demoPocCrypto(sessionSecret: Uint8Array): Lw2Crypto {
  const base = pocCrypto(sessionSecret);
  return {
    ...base,
    verifyCardSig: async () => ({ ed25519: true, mldsa: true }),
  };
}

export interface DemoLw2Harness {
  session: Lw2Session;
  card: Lw2Card;
  cardFrame: Uint8Array;
  peerCard?: Lw2Card;
  bindResult?: Ingress;
}

/** Create one harness session. If peerSeed32 is supplied, the deterministic
 *  peer demo card is bound immediately — the two-phone quick path used by the
 *  /local experiment when the phones choose complementary Phone A/B roles. */
export async function createDemoLw2Harness(
  passphrase: string,
  seed32: Uint8Array,
  peerSeed32?: Uint8Array,
  epochCfg: Partial<Lw2EpochCfg> = {},
): Promise<DemoLw2Harness> {
  const card = makeDemoCard(seed32);
  const cardFrame = encodeDemoCard(card);
  const session = new Lw2Session(card.fromFp, demoPocCrypto(deriveEventSessionSecret(passphrase)), epochCfg, card);
  const harness: DemoLw2Harness = { session, card, cardFrame };
  if (peerSeed32) {
    harness.peerCard = makeDemoCard(peerSeed32);
    harness.bindResult = await session.ingress(encodeDemoCard(harness.peerCard), Date.now());
  }
  return harness;
}

export interface PairedDemoSessions {
  a: DemoLw2Harness;
  b: DemoLw2Harness;
  epochFrame: Uint8Array;
  ackFrame: Uint8Array;
  wire: {
    cardAtoBBytes: number;
    cardBtoABytes: number;
    epochBytes: number;
    ackBytes: number;
  };
}

/** Establish a paired LW2 session in-memory: exchange shaped demo cards, bind
 *  the lower-fp epoch, return the ACK, and report exact wire byte counts. */
export async function establishPairedLw2Sessions(
  passphrase: string,
  seedA32: Uint8Array,
  seedB32: Uint8Array,
): Promise<PairedDemoSessions> {
  const cardA = makeDemoCard(seedA32);
  const cardB = makeDemoCard(seedB32);
  const frameA = encodeDemoCard(cardA);
  const frameB = encodeDemoCard(cardB);
  const a: DemoLw2Harness = {
    card: cardA,
    cardFrame: frameA,
    peerCard: cardB,
    session: new Lw2Session(cardA.fromFp, demoPocCrypto(deriveEventSessionSecret(passphrase)), {}, cardA, cardB.fromFp),
  };
  const b: DemoLw2Harness = {
    card: cardB,
    cardFrame: frameB,
    peerCard: cardA,
    session: new Lw2Session(cardB.fromFp, demoPocCrypto(deriveEventSessionSecret(passphrase)), {}, cardB, cardA.fromFp),
  };
  const now = Date.now();
  const bindA = await a.session.ingress(frameB, now);
  const bindB = await b.session.ingress(frameA, now);
  a.bindResult = bindA;
  b.bindResult = bindB;
  const epochFrame = bindA.kind === 'card-bound' && bindA.maybeEpoch
    ? bindA.maybeEpoch
    : bindB.kind === 'card-bound' && bindB.maybeEpoch
      ? bindB.maybeEpoch
      : null;
  if (!epochFrame) throw new Error('demo pair did not mint an epoch');
  const epochFromA = bindA.kind === 'card-bound' && bindA.maybeEpoch === epochFrame;
  const receiver = epochFromA ? b.session : a.session;
  const sender = epochFromA ? a.session : b.session;
  const accepted = await receiver.ingress(epochFrame, now);
  if (accepted.kind !== 'epoch-accepted') throw new Error(`demo epoch rejected: ${accepted.kind}`);
  const ackFrame = accepted.ack;
  const ackResult = await sender.ingress(ackFrame, now);
  if (ackResult.kind !== 'ack') throw new Error(`demo epoch ack rejected: ${ackResult.kind}`);
  return {
    a,
    b,
    epochFrame,
    ackFrame,
    wire: {
      cardAtoBBytes: frameA.length,
      cardBtoABytes: frameB.length,
      epochBytes: epochFrame.length,
      ackBytes: ackFrame.length,
    },
  };
}

export async function encodeFlatData(
  session: Lw2Session,
  plaintext: Uint8Array,
  now = Date.now(),
): Promise<{ frame: Uint8Array; wireBytes: number }> {
  const frame = await session.encodeData(plaintext, now);
  return { frame, wireBytes: frame.length };
}

export async function ingressLw2Frame(
  session: Lw2Session,
  frame: Uint8Array,
  now = Date.now(),
): Promise<{ result: Ingress; wireBytes: number }> {
  const result = await session.ingress(frame, now);
  return { result, wireBytes: frame.length };
}

export function chunkLw2Frame(frameBytes: Uint8Array, mtu: number): Uint8Array[] {
  return chunkFrame(frameBytes, mtu);
}

export function createChunkReassembler(): ChunkReassembler {
  return new ChunkReassembler();
}

export function utf8(text: string): Uint8Array {
  return utf8ToBytes(text);
}

export function aliasHex(alias8: Uint8Array): string {
  return bytesToHex(alias8);
}
