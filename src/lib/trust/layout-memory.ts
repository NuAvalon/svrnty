/**
 * Persist Trust Map node positions so neighborhoods feel like *your* map.
 * Pure UI — no trust semantics. Soft-merge with fresh layout on load.
 *
 * When witnessed mutual topology OR glass state (known → verified → trusted)
 * changes, blend softens so density / gravity can rearrange the lattice.
 */

import { onSessionLock } from '@/lib/identity/client-store';

const PREFIX = 'svrnty.trust-map.layout.v1:';

export type StoredNodePos = { id: string; x: number; y: number };

export type LayoutMemoryPayload = {
  nodes: Map<string, StoredNodePos>;
  /** Sorted mutual-bond fingerprint; empty if legacy / unknown. */
  topology: string;
  /** Known / verified / trusted per peer — owner-local glass, not a public badge. */
  glass: string;
};

function key(ownerFingerprint: string): string {
  return `${PREFIX}${ownerFingerprint.toLowerCase()}`;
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
  const empty = { nodes: new Map<string, StoredNodePos>(), topology: '', glass: '' };
  if (typeof localStorage === 'undefined' || !ownerFingerprint) {
    return empty;
  }
  try {
    const raw = localStorage.getItem(key(ownerFingerprint));
    if (!raw) return empty;
    const parsed = JSON.parse(raw) as
      | StoredNodePos[]
      | { nodes?: StoredNodePos[]; topology?: string; glass?: string };
    const list = Array.isArray(parsed) ? parsed : parsed?.nodes;
    const topology =
      !Array.isArray(parsed) && typeof parsed?.topology === 'string'
        ? parsed.topology
        : '';
    const glass =
      !Array.isArray(parsed) && typeof parsed?.glass === 'string' ? parsed.glass : '';
    if (!Array.isArray(list)) return { nodes: empty.nodes, topology, glass };
    const nodes = new Map<string, StoredNodePos>();
    for (const p of list) {
      if (p && typeof p.id === 'string' && Number.isFinite(p.x) && Number.isFinite(p.y)) {
        nodes.set(p.id, p);
      }
    }
    return { nodes, topology, glass };
  } catch {
    return empty;
  }
}

export function saveLayoutMemory(
  ownerFingerprint: string,
  nodes: StoredNodePos[],
  topology = '',
  glass = '',
): void {
  if (typeof localStorage === 'undefined' || !ownerFingerprint) return;
  const slim = nodes
    .filter((n) => n.id && Number.isFinite(n.x) && Number.isFinite(n.y))
    .map((n) => ({ id: n.id, x: n.x, y: n.y }));
  localStorage.setItem(
    key(ownerFingerprint),
    JSON.stringify({ nodes: slim, topology, glass }),
  );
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

// ── Trust lines live: the layout is remembered for this session only ───────────────────────────────────────────────
//
// With trust lines live (the caller passes the trust-lines flag), the bonds on the map are lit trust lines. A line's two ends chose to show
// it to this viewer, for this roll; nothing about it may outlast the read or sit on disk without the passphrase. So:
//   - NOTHING is written to localStorage: no positions, no bond signature (positions alone encode bonds as closeness);
//   - every saved layout key on this device is deleted (they hold bond pairs from before);
//   - the session memory forgets the position of every node whose set of bond partners changed, so both ends of a
//     bond that went are placed afresh even if they keep other bonds, and nothing pulls them back together.
// The cost is a fresh layout on each app open.

export interface LayoutRecall {
  memory: Map<string, StoredNodePos>;
  topologyChanged: boolean;
  stateChanged: boolean;
}

type Bond = { a: string; b: string };
type SessionLayout = { nodes: Map<string, StoredNodePos>; partners: Map<string, string>; glass: string };

const sessionLayouts = new Map<string, SessionLayout>();

// Forgotten on LOCK, LOGOUT and IDENTITY SWITCH (lockSession and setActiveFingerprint fire the session-lock hooks):
// the positions encode bonds as closeness, so a locked page or the next owner holds none of them. Registered once, at
// module load: the hook list is append-only.
onSessionLock(clearSessionLayouts);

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

/** Delete every saved trust map layout on this device. Returns how many keys were removed. */
export function purgeStoredLayouts(storage: Storage | undefined = typeof localStorage === 'undefined' ? undefined : localStorage): number {
  if (!storage) return 0;
  const keys: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const k = storage.key(i);
    if (k !== null && k.startsWith(PREFIX)) keys.push(k);
  }
  for (const k of keys) storage.removeItem(k);
  return keys.length;
}

/**
 * What the next layout may remember. Dark: the saved layout, as before. Live: deletes the saved layouts, then uses
 * this session's memory with the changed nodes forgotten.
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
  const s = sessionLayouts.get(key(ownerFingerprint));
  if (!s) return { memory: new Map(), topologyChanged: bonds.length > 0, stateChanged: glass !== '' };
  const now = bondPartners(bonds);
  const memory = forgetChangedNodes(s.nodes, s.partners, now);
  return { memory, topologyChanged: memory.size !== s.nodes.size, stateChanged: glass !== s.glass };
}

/** Keep the layout just drawn. Dark: saved to this device, as before. Live: held in this session's memory only. */
export function rememberLayout(
  ownerFingerprint: string,
  nodes: StoredNodePos[],
  bonds: readonly Bond[],
  glass: string,
  live: boolean,
): void {
  if (!ownerFingerprint) return;
  if (!live) {
    saveLayoutMemory(ownerFingerprint, nodes, mutualTopologySignature([...bonds]), glass);
    return;
  }
  const slim = new Map<string, StoredNodePos>();
  for (const n of nodes) if (n.id && Number.isFinite(n.x) && Number.isFinite(n.y)) slim.set(n.id, { id: n.id, x: n.x, y: n.y });
  sessionLayouts.set(key(ownerFingerprint), { nodes: slim, partners: bondPartners(bonds), glass });
}

/** Forget every session layout (the session-lock hook). */
export function clearSessionLayouts(): void {
  sessionLayouts.clear();
}
