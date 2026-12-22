// contacts-mesh-directory.ts — experimental Android PoC projection of the
// owner's local contact book into rotating-alias presence matching. The
// pairwise root below is a deterministic presence-derivation stand-in for this
// branch only: it is NOT production key agreement, NOT a production pairwise
// pseudonym design, and MUST be replaced by the fleet-owned contact-ring key
// seam before any production use.

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { MeshAliasRatchet, bytesEqual } from './local-mesh-session';
import type { ContactRecord } from '@/lib/identity/client-store';

export interface MeshContactEntry {
  fingerprint: string;
  fp32: Uint8Array;
  displayName: string;
  trustLevel: 'known' | 'verified' | 'trusted';
  blocked: boolean;
  hasPqKem: boolean;
}

export function normalizeFingerprintBytes(fingerprint: string): Uint8Array {
  const normalized = fingerprint.trim().toLowerCase();
  if (/^[0-9a-f]{64}$/.test(normalized)) return hexToBytes(normalized);
  return sha256(utf8ToBytes(normalized));
}

function contactDisplayName(record: ContactRecord, fingerprint: string): string {
  if (typeof record.name === 'string' && record.name.trim()) return record.name;
  const wireName = (record as { display_name?: unknown }).display_name;
  if (typeof wireName === 'string' && wireName.trim()) return wireName;
  return `${fingerprint.slice(0, 12)}…`;
}

/** Fail-closed projection for mesh presence. The returned object deliberately
 *  carries only the six public routing/presence fields in MeshContactEntry;
 *  owner-local tags, notes, activity clocks, beacon material, and every other
 *  contact-book field stop at this boundary. */
export function projectContactForMesh(record: ContactRecord): MeshContactEntry {
  const fingerprint = String(record.fingerprint ?? '').trim().toLowerCase();
  const trustLevel = record.trust_level === 'trusted'
    ? 'trusted'
    : record.trust_level === 'verified'
      ? 'verified'
      : 'known';
  const blocked = record.trust_level === 'blocked'
    || Boolean((record as { blocked?: unknown }).blocked)
    || Boolean(record.metadata?.blocked);
  return {
    fingerprint,
    fp32: normalizeFingerprintBytes(fingerprint),
    displayName: contactDisplayName(record, fingerprint),
    trustLevel,
    blocked,
    hasPqKem: Boolean(record.pq_kem_public_key),
  };
}

export async function loadContactsMeshDirectory(): Promise<{
  ownerFp: string | null;
  ownerFp32: Uint8Array | null;
  ownerName: string | null;
  contacts: MeshContactEntry[];
}> {
  return loadRealMeshDirectory();
}

export async function loadRealMeshDirectory(): Promise<{
  ownerFp: string | null;
  ownerFp32: Uint8Array | null;
  ownerName: string | null;
  contacts: MeshContactEntry[];
}> {
  const empty = { ownerFp: null, ownerFp32: null, ownerName: null, contacts: [] };
  try {
    if (typeof indexedDB === 'undefined') return empty;
    const store = await import('@/lib/identity/client-store');
    const identities = await store.listIdentities();
    const owner = identities[0];
    if (!owner?.fingerprint) return empty;
    const ownerFp = owner.fingerprint.trim().toLowerCase();
    const identityData = owner.data as {
      name?: unknown;
      display_name?: unknown;
      identity?: { name?: unknown; display_name?: unknown };
    } | undefined;
    const ownerNameValue = identityData?.identity?.display_name
      ?? identityData?.identity?.name
      ?? identityData?.display_name
      ?? identityData?.name;
    let records: ContactRecord[] = [];
    try {
      records = await store.getAllContacts(ownerFp);
    } catch {
      records = [];
    }
    const contacts = records.map(projectContactForMesh);
    return {
      ownerFp,
      ownerFp32: normalizeFingerprintBytes(ownerFp),
      ownerName: typeof ownerNameValue === 'string' && ownerNameValue.trim() ? ownerNameValue : null,
      contacts,
    };
  } catch {
    return empty;
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/** Order-independent experimental pairwise presence root. This is a PoC
 *  stand-in only — not production key agreement. */
export function derivePairwiseMeshRoot(aFp32: Uint8Array, bFp32: Uint8Array): Uint8Array {
  const [first, second] = compareBytes(aFp32, bFp32) <= 0 ? [aFp32, bFp32] : [bFp32, aFp32];
  return sha256(concatBytes(utf8ToBytes('svrnty:contacts-mesh-alias:v1:'), first, second));
}

export class ContactsMeshMatcher {
  private readonly ownerFp32: Uint8Array;
  private readonly entries = new Map<string, MeshContactEntry>();
  private readonly ratchets = new Map<string, MeshAliasRatchet>();

  constructor(ownerFp32: Uint8Array, contacts: MeshContactEntry[], bootWindow: number) {
    this.ownerFp32 = new Uint8Array(ownerFp32);
    for (const contact of contacts) {
      const key = contact.fingerprint.trim().toLowerCase();
      if (!key || contact.blocked) continue;
      this.entries.set(key, { ...contact, fingerprint: key });
      const root = derivePairwiseMeshRoot(ownerFp32, contact.fp32);
      try {
        this.ratchets.set(key, new MeshAliasRatchet(root, bootWindow));
      } finally {
        root.fill(0);
      }
    }
  }

  aliasForContact(peerFp: string, nowWindow: number): Uint8Array | null {
    const key = peerFp.trim().toLowerCase();
    const ratchet = this.ratchets.get(key);
    const contact = this.entries.get(key);
    if (!ratchet || !contact) return null;
    ratchet.advanceTo(nowWindow);
    return ratchet.aliasFor(this.ownerFp32, nowWindow);
  }

  futureAliasesForContact(peerFp: string, firstWindow: number, count: number): Uint8Array[] | null {
    const ratchet = this.ratchets.get(peerFp.trim().toLowerCase());
    if (!ratchet) return null;
    return ratchet.futureAliases(this.ownerFp32, firstWindow, count);
  }

  macForContact(peerFp: string, win: number, invariantBytes: Uint8Array): Uint8Array | null {
    const ratchet = this.ratchets.get(peerFp.trim().toLowerCase());
    if (!ratchet) return null;
    try {
      return ratchet.macFor(win, invariantBytes);
    } catch {
      return null;
    }
  }

  recognize(alias8: Uint8Array, nowWindow: number): { contact: MeshContactEntry; window: number } | null {
    if (alias8.length !== 8) return null;
    for (const [fp, ratchet] of this.ratchets) {
      try {
        ratchet.advanceTo(nowWindow);
      } catch {
        continue;
      }
      const contact = this.entries.get(fp);
      if (!contact) continue;
      for (const win of [nowWindow - 1, nowWindow, nowWindow + 1]) {
        if (win < 0 || !ratchet.retainedWindows().includes(win)) continue;
        const expected = ratchet.aliasFor(contact.fp32, win);
        if (bytesEqual(expected, alias8)) return { contact, window: win };
      }
    }
    return null;
  }

  contactCount(): number {
    return this.ratchets.size;
  }
}
