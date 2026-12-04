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

export type StoredNodePos = { id: string; x: number; y: number };

export type LayoutMemoryPayload = {
  nodes: Map<string, StoredNodePos>;
  /** Sorted mutual-bond fingerprint; empty if legacy / unknown. */
  topology: string;
  /** Known / verified / trusted per peer — owner-local glass, not a public badge. */
  glass: string;
};

type SessionLayout = { nodes: Map<string, StoredNodePos>; topology: string; glass: string };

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
  sessionLayouts.set(ownerKey(ownerFingerprint), { nodes: slim, topology, glass });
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
