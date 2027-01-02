// src/lib/sync/vault-v5-body.ts
// What may go into the body of a v5 backup file (vault-v5.ts), field by field. No key of the identity does: the recovery words and the second secret make them.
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
