// src/lib/sync/vault-v5-body.ts
// What may go into the body of a v5 backup file (vault-v5.ts), field by field. No key of the identity does: the recovery words and the second secret make them.
import { MAX_MAILBOX_INDEX } from '../crypto/mailbox-auth-seed';
import type { VaultContents, VaultKeys } from './vault';

/**
 * Every member a backup can have, each with a decision. A new member of VaultKeys without one doesn't compile, and at run time only 'in' is copied:
 * a field nobody decided about can't ride along.
 */
export const V5_MEMBERS: Readonly<Record<keyof VaultKeys, 'in' | 'out' | 'index-only'>> = {
  classical: 'out',
  pq: 'out',
  beacon: 'out',
  device_mailbox: 'out',
  mailbox_auth: 'index-only', // the generation and the counter; never the root
  proven_identities: 'in',
  proven_identities_left_out: 'in',
  gate_outbound: 'in',
  links: 'in',
  links_left_out: 'in',
  ended_invites: 'in',
  gate: 'in',
  gate_left_out: 'in',
  gate_documents: 'in',
};

type KeyMember = 'classical' | 'pq' | 'beacon' | 'device_mailbox' | 'mailbox_auth';
export interface V5Body extends Pick<VaultContents, 'identity' | 'trustGraph' | 'settings' | 'sync'> {
  members: Omit<VaultKeys, KeyMember> & { mailbox_at?: { generation: number; counter: number } };
}

const isObject = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === 'object' && !Array.isArray(x);

/**
 * The opened body (openV5), read strictly: only the members that are 'in' come out, and a shape this app doesn't write is refused. null = not such a body.
 * Without `mailbox_at` it is one only when it says its links were left out: one link record that can't be read at the export leaves the place of the mailbox out with them.
 */
export function readV5Body(x: unknown): (V5Body & { fingerprint: string }) | null {
  if (!isObject(x) || !isObject(x.identity) || !isObject(x.identity.identity) || !isObject(x.members) || !isObject(x.trustGraph) || !isObject(x.sync)) return null;
  const fingerprint = x.identity.identity.fingerprint;
  const at = x.members.mailbox_at;
  const inRange = (n: unknown): boolean => Number.isInteger(n) && (n as number) >= 0 && (n as number) <= MAX_MAILBOX_INDEX;
  const placeFits = at === undefined ? x.members.links_left_out === true : isObject(at) && inRange(at.generation) && inRange(at.counter);
  if (typeof fingerprint !== 'string' || !placeFits) return null;
  const members: Record<string, unknown> = isObject(at) ? { mailbox_at: { generation: at.generation, counter: at.counter } } : {};
  for (const [name, value] of Object.entries(x.members)) if (Object.hasOwn(V5_MEMBERS, name) && V5_MEMBERS[name as keyof VaultKeys] === 'in') members[name] = value;
  return { fingerprint, identity: x.identity, members, trustGraph: x.trustGraph, settings: x.settings, sync: x.sync } as unknown as V5Body & { fingerprint: string };
}

/** The body, from what the export has read. The recovery envelope isn't in it: it lies in the file once, outside. */
export function v5Body(contents: VaultContents): V5Body {
  const members: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(contents.keys)) {
    if (V5_MEMBERS[name as keyof VaultKeys] === 'in' && value !== undefined) members[name] = value;
  }
  const at = contents.keys.mailbox_auth;
  if (at) members.mailbox_at = { generation: at.generation, counter: at.counter };
  const { identity, trustGraph, settings, sync } = contents;
  return { identity, members: members as V5Body['members'], trustGraph, settings, sync };
}
