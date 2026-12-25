import { bytesToHex } from '@noble/hashes/utils.js';
import { lineHolds, voucherKeyFor, TRUST_LINE_BIND_BYTES } from '../trust-line-slot';
import { formatLastSeen, knowRunStateCopy } from './copy';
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
  /** The carrier's order for this sender is (era, seq), compared in that order: seq starts again in a new era (a new key set's row). */
  lastEra: number;
  lastSeq: bigint;
  fullEpoch: number;
  pendingChunks: Map<number, PendingChunk>;
  activeSlots: Map<string, LineSlotItem>;
  needsResync: boolean;
  lastUpdateMs: number;
}

export type GetContacts = () => ContactRelation[] | Promise<ContactRelation[]>;

function emptyState(): SenderState {
  return {
    lastEra: 0,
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
  isLinked: IsLinked;
  trialInstantReleaseEnabled?: boolean;
}): KnowInputProvider & {
  handleIncoming(msg: CarrierIncoming): Promise<void>;
  litTrustLines(atMs?: number): Promise<DrawnLine[]>;
  drawnLines(atMs?: number): Promise<DrawnLine[]>;
  dropContact(fp: string): void;
  lastSeenFor(fp: string): { date: Date; label: string } | null;
  narrowChoiceForPeer(peer: string): Promise<'started' | 'budget-spent' | 'not-mutual'>;
  scheduleKnowNudge(peers: Iterable<string>): void;
  flushKnowNudges(): Promise<Map<string, 'sent' | 'not-eligible'>>;
  nudgeKnowFor(peers: Iterable<string>): Promise<Map<string, 'sent' | 'not-eligible'>>;
  screenRunState(peer: string): Promise<string | null>;
} {
  const trialInstantReleaseEnabled = args.trialInstantReleaseEnabled ?? false;
  const states = new Map<string, SenderState>();
  const overlaps = new Map<string, string[]>();
  const nudgeQueue = new Set<string>();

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
    const era = typeof msg.era === 'number' ? msg.era : 0; // a message without an era reads as era 0
    if (era < state.lastEra) return; // an older era: stale, draws nothing
    if (era > state.lastEra) {
      // A new era: its seq starts again. Its first update is taken as the era's start, as the very first update ever is; the gap rule runs from it.
      state.lastEra = era;
      state.lastSeq = BigInt(0);
      state.pendingChunks.clear(); // a chunk held from the old era never joins one of the new (a set number can come again after a restore)
    }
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
  args.knowEngine.onOverlap(async (peer, overlap, kind) => {
    if (kind === 'withdrawn') {
      overlaps.delete(peer); // a withdrawn comparison leaves no trace and no notice
      return;
    }
    overlaps.set(peer, [...new Set(overlap)]); // newer overlap overwrites older wholesale
  });

  async function isContactLinked(peer: string): Promise<boolean> {
    try {
      return (await args.isLinked(args.myFp, peer)) === true;
    } catch {
      return false; // a locked or unreadable pass store fails closed
    }
  }

  /** The currently known+linked contact fps, resolved fresh on every call: a fresh Block bites immediately. */
  async function knownContactFps(): Promise<Set<string>> {
    const all = await args.getContacts();
    const candidates = all.filter((c) => c.knows && !args.settings.excluded(c.fp));
    const out = new Set<string>();
    await Promise.all(candidates.map(async (c) => {
      if (await isContactLinked(c.fp)) out.add(c.fp);
    }));
    return out;
  }

  async function litTrustLines(atMs = args.nowMs()): Promise<DrawnLine[]> {
    const known = await knownContactFps();
    const knownSenders = [...states.entries()].filter(([fp]) => known.has(fp));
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

  async function drawnLines(atMs = args.nowMs()): Promise<DrawnLine[]> {
    const known = await knownContactFps();
    const trust = await litTrustLines(atMs);
    const out = new Map<string, DrawnLine>();
    for (const line of trust) out.set(pairKey(line.endA, line.endB), line);
    for (const [peer, overlap] of overlaps) {
      if (!known.has(peer)) continue;
      for (const other of overlap) {
        if (other === args.myFp || other === peer || !known.has(other)) continue;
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
      const all = await args.getContacts();
      const peerContact = all.find((c) => c.fp === peer);
      if (!peerContact || !peerContact.knows || !(await isContactLinked(peer))) return { kind: 'filler' };
      const candidates = all
        .filter((c) => c.knows
          && c.fp !== peer
          && c.fp !== args.myFp
          && !args.settings.isContactHiddenInKnowFrom(c.fp, peer));
      const linked = await Promise.all(candidates.map((c) => isContactLinked(c.fp)));
      const contacts = candidates.filter((_, i) => linked[i]).map((c) => c.fp).sort();
      return { kind: 'real', contacts };
    },
    async narrowChoiceForPeer(peer) {
      return args.knowEngine.rerun(peer);
    },
    scheduleKnowNudge(peers) {
      for (const peer of peers) nudgeQueue.add(peer); // coalesced while the app is open: one nudge per peer
    },
    async flushKnowNudges() {
      const pending = [...nudgeQueue];
      nudgeQueue.clear();
      const out = new Map<string, 'sent' | 'not-eligible'>();
      for (const peer of pending) {
        out.set(peer, await args.knowEngine.nudge(peer)); // no reason is ever passed
      }
      return out;
    },
    async nudgeKnowFor(peers) {
      for (const peer of peers) nudgeQueue.add(peer);
      const pending = [...nudgeQueue];
      nudgeQueue.clear();
      const out = new Map<string, 'sent' | 'not-eligible'>();
      for (const peer of pending) {
        out.set(peer, await args.knowEngine.nudge(peer));
      }
      return out;
    },
    async screenRunState(peer) {
      const state = await args.knowEngine.runState(peer, nudgeQueue.has(peer));
      return knowRunStateCopy(state);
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
