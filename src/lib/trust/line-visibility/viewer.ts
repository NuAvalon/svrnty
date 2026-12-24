import { bytesToHex } from '@noble/hashes/utils.js';
import { lineHolds, voucherKeyFor, TRUST_LINE_BIND_BYTES } from '../trust-line-slot';
import { formatLastSeen } from './copy';
import { decodeLineCell, encodeLineCell, LINE_CELL_BYTES, type LineCellPayload } from './wire';
import type { OwnerVisibilitySettings } from './settings';
import type {
  Carrier,
  CarrierIncoming,
  ContactRelation,
  DrawnLine,
  IsLinked,
  KnowEngine,
  KnowInputProvider,
  LitStampVerifier,
  LineSlotItem,
} from './types';

const DAY_MS = 86_400_000;
const RELEASE_DELAY_MS = 14 * DAY_MS;

interface PendingChunk {
  payload: LineCellPayload;
}

interface SenderState {
  lastSeq: bigint;
  fullEpoch: number;
  pendingChunks: Map<number, PendingChunk>;
  activeSlots: Map<string, LineSlotItem>;
  needsResync: boolean;
  lastUpdateMs: number;
}

type GetContacts = () => ContactRelation[];

function emptyState(): SenderState {
  return {
    lastSeq: BigInt(0),
    fullEpoch: 0,
    pendingChunks: new Map(),
    activeSlots: new Map(),
    needsResync: false,
    lastUpdateMs: 0,
  };
}

function sortLines(lines: DrawnLine[]): DrawnLine[] {
  return lines.sort((a, b) => a.endA.localeCompare(b.endA) || a.endB.localeCompare(b.endB) || a.kind.localeCompare(b.kind));
}

function pairKey(a: string, b: string): string {
  return a < b ? `${a}|${b}` : `${b}|${a}`;
}

/** Viewer-side newest-only line state. Accepted limits: a hostile relay can drop every update (availability only, never
 *  forging), offline changes wait for relay delivery, and Know comparison is symmetric within the reduced input set. */
export function createLineViewer(args: {
  myFp: string;
  carrier: Carrier;
  getContacts: GetContacts;
  settings: OwnerVisibilitySettings;
  knowEngine: KnowEngine;
  verifyLitStamp: LitStampVerifier;
  nowMs(): number;
  trialInstantReleaseEnabled?: boolean;
  isLinked?: IsLinked;
}): KnowInputProvider & {
  handleIncoming(msg: CarrierIncoming): Promise<void>;
  litTrustLines(atMs?: number): DrawnLine[];
  drawnLines(atMs?: number): DrawnLine[];
  dropContact(fp: string): void;
  lastSeenFor(fp: string): { date: Date; label: string } | null;
  narrowChoiceForPeer(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
} {
  const trialInstantReleaseEnabled = args.trialInstantReleaseEnabled ?? false;
  const states = new Map<string, SenderState>();
  const overlaps = new Map<string, string[]>();

  const stateFor = (fp: string) => {
    const existing = states.get(fp);
    if (existing) return existing;
    const created = emptyState();
    states.set(fp, created);
    return created;
  };

  async function requestResync(peer: string): Promise<void> {
    await args.carrier.send({
      peer,
      kind: 'update',
      feature: 'line',
      body: encodeLineCell({ v: 2, kind: 'resync-req', classId: '', fullEpoch: 0, chunkIndex: 0, chunkCount: 1 }),
    });
  }

  function combineChunks(state: SenderState, first: LineCellPayload): LineCellPayload | null {
    if (state.pendingChunks.size !== first.chunkCount) return null;
    const ordered = [...state.pendingChunks.entries()].sort(([a], [b]) => a - b).map(([, chunk]) => chunk.payload);
    if (ordered.some((p) => p.kind !== first.kind || p.fullEpoch !== first.fullEpoch || p.chunkCount !== first.chunkCount || p.classId !== first.classId)) return null;
    return {
      ...first,
      chunkIndex: 0,
      chunkCount: 1,
      adds: ordered.flatMap((p) => p.adds ?? []),
      removes: ordered.flatMap((p) => p.removes ?? []),
    };
  }

  function applyPayload(state: SenderState, cell: LineCellPayload): void {
    if (cell.kind === 'full-chunk') {
      state.activeSlots = new Map((cell.adds ?? []).map((item) => [bytesToHex(item.slot), item]));
      state.fullEpoch = cell.fullEpoch;
      state.needsResync = false;
      return;
    }
    if (cell.kind !== 'delta') return;
    // A delta older than the latest full set applies to state that no longer exists and draws nothing.
    if (cell.fullEpoch < state.fullEpoch && !cell.cut) return;
    for (const slot of cell.removes ?? []) state.activeSlots.delete(bytesToHex(slot));
    for (const item of cell.adds ?? []) state.activeSlots.set(bytesToHex(item.slot), item);
    if (cell.cut) state.activeSlots.clear();
  }

  async function handleIncoming(msg: CarrierIncoming): Promise<void> {
    if (msg.feature !== 'line') return;
    let cell: LineCellPayload;
    try {
      if (msg.body.length !== LINE_CELL_BYTES) return;
      cell = decodeLineCell(msg.body);
    } catch {
      return;
    }
    const state = stateFor(msg.peer);
    if (msg.seq <= state.lastSeq) return; // replay or stale data draws nothing
    const selfContained = (cell.kind === 'full-chunk' && cell.chunkCount === 1) || cell.kind === 'filler' || cell.cut === true;
    if (state.lastSeq > BigInt(0) && msg.seq > state.lastSeq + BigInt(1)) {
      state.needsResync = true;
      state.pendingChunks.clear();
      state.lastSeq = msg.seq; // accept the replacement full set when it is the next sequence after the gap witness
      state.lastUpdateMs = args.nowMs();
      await requestResync(msg.peer);
      if (!selfContained) return;
    } else {
      state.lastSeq = msg.seq;
      state.lastUpdateMs = args.nowMs();
    }
    if (state.needsResync && cell.kind === 'delta' && !cell.cut) return; // never guess missing history; wait for the full replacement

    if (cell.kind === 'filler') {
      // Lost permission is fail-closed: filler replaces the item set rather than leaving old halves matchable.
      state.activeSlots.clear();
      state.needsResync = false;
      return;
    }
    if (cell.kind === 'resync-req') return;
    if (cell.chunkCount > 1) {
      const first = state.pendingChunks.get(0)?.payload;
      if (!first || first.fullEpoch !== cell.fullEpoch || first.kind !== cell.kind || first.chunkCount !== cell.chunkCount || first.classId !== cell.classId) {
        state.pendingChunks.clear();
      }
      state.pendingChunks.set(cell.chunkIndex, { payload: cell });
      const combined = combineChunks(state, cell);
      if (!combined) return;
      state.pendingChunks.clear();
      applyPayload(state, combined);
    } else {
      applyPayload(state, cell);
    }
    if (cell.cut) {
      state.needsResync = false;
      overlaps.delete(msg.peer);
      for (const [peer, overlap] of overlaps) overlaps.set(peer, overlap.filter((fp) => fp !== msg.peer));
    }
  }

  args.carrier.onDeliver('line', handleIncoming);
  args.knowEngine.onOverlap(async (peer, overlap) => {
    overlaps.set(peer, [...new Set(overlap)]); // newer overlap overwrites older wholesale
  });

  function isContactLinked(contact: ContactRelation): boolean {
    if (!args.isLinked) return contact.linked === true;
    try {
      return args.isLinked(args.myFp, contact.fp) === true;
    } catch {
      return false; // a locked or unreadable pass store fails closed
    }
  }

  function contactKnown(fp: string): boolean {
    return !args.settings.excluded(fp) && args.getContacts().some((contact) => contact.fp === fp && contact.knows && isContactLinked(contact));
  }

  function litTrustLines(atMs = args.nowMs()): DrawnLine[] {
    const knownSenders = [...states.entries()].filter(([fp]) => contactKnown(fp));
    const byBinding = new Map<string, Array<{ sender: string; item: LineSlotItem }>>();
    for (const [sender, state] of knownSenders) {
      for (const item of state.activeSlots.values()) {
        const key = bytesToHex(item.slot.slice(0, TRUST_LINE_BIND_BYTES));
        const bucket = byBinding.get(key) ?? [];
        bucket.push({ sender, item });
        byBinding.set(key, bucket);
      }
    }
    const out = new Map<string, DrawnLine>();
    for (const [p, state] of knownSenders) {
      for (const a of state.activeSlots.values()) {
        const candidates = byBinding.get(bytesToHex(voucherKeyFor(a.slot, p))) ?? [];
        for (const { sender: q, item: b } of candidates) {
          if (q === p) continue;
          if (!lineHolds(a.slot, p, b.slot, q)) continue;
          const stampA = args.verifyLitStamp(a.litStamp, p);
          const stampB = args.verifyLitStamp(b.litStamp, q);
          if (!stampA.valid || !stampB.valid) continue;
          const skipDelay = trialInstantReleaseEnabled && a.trialOptIn && b.trialOptIn;
          const releaseAt = Math.max(stampA.litAtMs, stampB.litAtMs) + RELEASE_DELAY_MS;
          if (!skipDelay && atMs < releaseAt) continue;
          const endA = p < q ? p : q;
          const endB = p < q ? q : p;
          out.set(`${endA}|${endB}`, { kind: 'trust', endA, endB });
        }
      }
    }
    return sortLines([...out.values()]);
  }

  function drawnLines(atMs = args.nowMs()): DrawnLine[] {
    const trust = litTrustLines(atMs);
    const out = new Map<string, DrawnLine>();
    for (const line of trust) out.set(pairKey(line.endA, line.endB), line);
    for (const [peer, overlap] of overlaps) {
      if (!contactKnown(peer)) continue;
      for (const other of overlap) {
        if (other === args.myFp || other === peer || !contactKnown(other)) continue;
        const key = pairKey(peer, other);
        if (out.has(key)) continue; // trust supersedes know for the same pair
        out.set(key, { kind: 'know', endA: peer < other ? peer : other, endB: peer < other ? other : peer });
      }
    }
    return sortLines([...out.values()]);
  }

  return {
    handleIncoming,
    litTrustLines,
    drawnLines,
    async knowInputFor(peer) {
      if (!args.settings.isKnowVisible() || args.settings.excluded(peer)) return { kind: 'filler' };
      const all = args.getContacts();
      const peerContact = all.find((c) => c.fp === peer);
      if (!peerContact || !peerContact.knows || !isContactLinked(peerContact)) return { kind: 'filler' };
      const contacts = all
        .filter((c) => c.knows
          && isContactLinked(c)
          && c.fp !== peer
          && c.fp !== args.myFp
          && !args.settings.isContactHiddenInKnowFrom(c.fp, peer))
        .map((c) => c.fp)
        .sort();
      return { kind: 'real', contacts };
    },
    async narrowChoiceForPeer(peer) {
      return args.knowEngine.rerun(peer);
    },
    dropContact(fp) {
      states.delete(fp);
      overlaps.delete(fp);
      for (const [peer, overlap] of overlaps) overlaps.set(peer, overlap.filter((other) => other !== fp));
    },
    lastSeenFor(fp) {
      const state = states.get(fp);
      if (!state || state.lastUpdateMs === 0) return null;
      const date = new Date(state.lastUpdateMs);
      return { date, label: formatLastSeen(date) };
    },
  };
}
