/**
 * Remember Trust Map node positions so neighborhoods feel like *your* map.
 * Pure UI — no trust semantics. Soft-merge with fresh layout on load.
 *
 * When witnessed mutual topology OR glass state (known → verified → trusted)
 * changes, blend softens so density / gravity can rearrange the lattice.
 *
 * SESSION MEMORY ONLY (#1080). A layout names every contact, which of them are linked (closeness alone encodes that) and my
 * known / verified / trusted state per contact, while the contact book itself is sealed. So nothing here is written to the
 * device: the layout lives in this module's memory, is forgotten on lock, logout and identity switch (layout-memory-lock.ts),
 * and any copy an older version saved is deleted on every page load (layout-purge.ts, run by the root layout). The cost is a
 * fresh layout on each app open.
 */

import { purgeStoredLayouts } from './layout-purge';

export { purgeStoredLayouts };

export type StoredNodePos = { id: string; x: number; y: number };

export type LayoutMemoryPayload = {
  nodes: Map<string, StoredNodePos>;
  /** Sorted mutual-bond fingerprint; empty if legacy / unknown. */
  topology: string;
  /** Known / verified / trusted per peer — owner-local glass, not a public badge. */
  glass: string;
};

/** One record per owner for both paths: `topology` for the dark path's compare, `partners` for the live path's per-node forget. */
type SessionLayout = { nodes: Map<string, StoredNodePos>; topology: string; partners: Map<string, string>; glass: string };

/** This session's layouts and ignited stars, per owner. Never written anywhere; cleared by clearSessionLayouts. */
const sessionLayouts = new Map<string, SessionLayout>();
const sessionIgnited = new Map<string, Set<string>>();
/** Moved by every clear (lock, logout, identity switch). A save scheduled before a clear and run after it is dropped. */
let sessionEpoch = 0;

/** The current session epoch. Capture it when scheduling a delayed save and pass it to that save. */
export function sessionLayoutEpoch(): number {
  return sessionEpoch;
}

function ownerKey(ownerFingerprint: string): string {
  return ownerFingerprint.toLowerCase();
}

/** Stable fingerprint of witnessed mutual chords (order-independent). */
export function mutualTopologySignature(
  bonds: Array<{ a: string; b: string }>,
): string {
  return bonds
    .map((b) => {
      const x = (b.a || '').toLowerCase();
      const y = (b.b || '').toLowerCase();
      return x < y ? `${x}|${y}` : `${y}|${x}`;
    })
    .filter((k) => k !== '|')
    .sort()
    .join(';');
}

/**
 * Owner-local glass fingerprint (known / verified / trusted).
 * Order-independent. Verify is private — this signature never leaves the device.
 */
export function glassStateSignature(
  nodes: Array<{ id: string; state: string; verified?: boolean }>,
): string {
  return nodes
    .map((n) => {
      const id = (n.id || '').toLowerCase();
      const v = n.verified ? 'v' : '';
      return `${id}:${n.state}${v}`;
    })
    .filter((k) => !k.startsWith(':'))
    .sort()
    .join(';');
}

export function loadLayoutMemory(ownerFingerprint: string): LayoutMemoryPayload {
  // Belt and braces: the root layout's boot script already deleted any saved copy on this page load.
  purgeStoredLayouts();
  const s = ownerFingerprint ? sessionLayouts.get(ownerKey(ownerFingerprint)) : undefined;
  if (!s) return { nodes: new Map<string, StoredNodePos>(), topology: '', glass: '' };
  return { nodes: new Map(s.nodes), topology: s.topology, glass: s.glass };
}

/** Keep the layout just drawn, in this session's memory only. `epoch`: the sessionLayoutEpoch() captured when the save was
 *  scheduled; a lock since then drops the save. */
export function saveLayoutMemory(
  ownerFingerprint: string,
  nodes: StoredNodePos[],
  topology = '',
  glass = '',
  epoch?: number,
): void {
  if (!ownerFingerprint || (epoch !== undefined && epoch !== sessionEpoch)) return;
  const slim = new Map<string, StoredNodePos>();
  for (const n of nodes) {
    if (n.id && Number.isFinite(n.x) && Number.isFinite(n.y)) slim.set(n.id, { id: n.id, x: n.x, y: n.y });
  }
  // No bonds given here, so no partner sets: a live recall after this save treats every bonded node as changed (re-placed).
  sessionLayouts.set(ownerKey(ownerFingerprint), { nodes: slim, topology, partners: new Map(), glass });
}

/** Stars already ignited for this owner in this session (the first-appearance animation runs once per session). */
export function loadIgnited(ownerFingerprint: string): Set<string> {
  if (!ownerFingerprint) return new Set();
  return new Set(sessionIgnited.get(ownerKey(ownerFingerprint)) ?? []);
}

export function saveIgnited(ownerFingerprint: string, ids: Iterable<string>, epoch?: number): void {
  if (!ownerFingerprint || (epoch !== undefined && epoch !== sessionEpoch)) return;
  sessionIgnited.set(ownerKey(ownerFingerprint), new Set([...ids].filter((x) => typeof x === 'string')));
}

/** Forget every session layout and ignited set, for every owner (the session-lock hook, layout-memory-lock.ts). */
export function clearSessionLayouts(): void {
  sessionEpoch++;
  sessionLayouts.clear();
  sessionIgnited.clear();
}

/**
 * Blend remembered positions into a fresh layout (0 = fresh, 1 = memory).
 * Topology change (mutual bonds) and glass upgrades (known→trusted) both
 * soften recall so density / gravity can re-pack the hive.
 */
export function applyLayoutMemory<T extends { id: string; x: number; y: number }>(
  nodes: T[],
  memory: Map<string, StoredNodePos>,
  blend = 0.85,
  topologyChanged = false,
  stateChanged = false,
): T[] {
  if (memory.size === 0) return nodes;
  const b = stateChanged
    ? Math.min(blend, 0.14)
    : topologyChanged
      ? Math.min(blend, 0.28)
      : blend;
  return nodes.map((n) => {
    const m = memory.get(n.id);
    if (!m) return n;
    return {
      ...n,
      x: m.x * b + n.x * (1 - b),
      y: m.y * b + n.y * (1 - b),
    };
  });
}

// ── Trust lines live: changed bonds forget their ends ──────────────────────────────────────────────────────────────────
//
// Both paths keep the layout in this session's memory only (see the top of this file): nothing is written to the device, and
// any copy an older version saved is deleted. With trust lines live (the caller passes the trust-lines flag), the bonds on the
// map are lit trust lines: a line's two ends chose to show it to this viewer, for this roll. So on top of that, the session
// memory forgets the position of every node whose set of bond partners changed, so both ends of a bond that went are placed
// afresh even if they keep other bonds, and nothing pulls them back together.

export interface LayoutRecall {
  memory: Map<string, StoredNodePos>;
  topologyChanged: boolean;
  stateChanged: boolean;
}

type Bond = { a: string; b: string };

/** Each node's bond partners, as one order-independent string. A node with no bond has no entry. */
export function bondPartners(bonds: readonly Bond[]): Map<string, string> {
  const sets = new Map<string, Set<string>>();
  for (const { a, b } of bonds) {
    const x = (a || '').toLowerCase();
    const y = (b || '').toLowerCase();
    if (!x || !y || x === y) continue;
    if (!sets.has(x)) sets.set(x, new Set());
    if (!sets.has(y)) sets.set(y, new Set());
    sets.get(x)!.add(y);
    sets.get(y)!.add(x);
  }
  return new Map([...sets].map(([n, s]) => [n, [...s].sort().join(',')]));
}

/** The remembered positions minus every node whose partner set differs between `before` and `now` (gained, lost or
 *  changed). */
export function forgetChangedNodes(
  memory: Map<string, StoredNodePos>,
  before: Map<string, string>,
  now: Map<string, string>,
): Map<string, StoredNodePos> {
  const out = new Map<string, StoredNodePos>();
  for (const [id, pos] of memory) {
    const k = id.toLowerCase();
    if ((before.get(k) ?? '') === (now.get(k) ?? '')) out.set(id, pos);
  }
  return out;
}

/**
 * What the next layout may remember, from this session's memory (any saved copy on the device is deleted first). Dark: the
 * remembered layout, softened when the bond signature or glass changed. Live: the same memory with every changed node forgotten.
 */
export function recallLayout(ownerFingerprint: string, bonds: readonly Bond[], glass: string, live: boolean): LayoutRecall {
  if (!live) {
    const saved = loadLayoutMemory(ownerFingerprint);
    return {
      memory: saved.nodes,
      topologyChanged: mutualTopologySignature([...bonds]) !== saved.topology,
      stateChanged: glass !== saved.glass,
    };
  }
  purgeStoredLayouts();
  const s = ownerFingerprint ? sessionLayouts.get(ownerKey(ownerFingerprint)) : undefined;
  if (!s) return { memory: new Map(), topologyChanged: bonds.length > 0, stateChanged: glass !== '' };
  const now = bondPartners(bonds);
  const memory = forgetChangedNodes(s.nodes, s.partners, now);
  return { memory, topologyChanged: memory.size !== s.nodes.size, stateChanged: glass !== s.glass };
}

/** Keep the layout just drawn, in this session's memory only, on both paths. `epoch`: the sessionLayoutEpoch() captured
 *  when the save was scheduled; a lock since then drops the save. */
export function rememberLayout(
  ownerFingerprint: string,
  nodes: StoredNodePos[],
  bonds: readonly Bond[],
  glass: string,
  live: boolean,
  epoch?: number,
): void {
  void live; // both paths keep the same record; the flag only changes what recallLayout forgets
  if (!ownerFingerprint || (epoch !== undefined && epoch !== sessionEpoch)) return;
  const slim = new Map<string, StoredNodePos>();
  for (const n of nodes) if (n.id && Number.isFinite(n.x) && Number.isFinite(n.y)) slim.set(n.id, { id: n.id, x: n.x, y: n.y });
  sessionLayouts.set(ownerKey(ownerFingerprint), {
    nodes: slim,
    topology: mutualTopologySignature([...bonds]),
    partners: bondPartners(bonds),
    glass,
  });
}
