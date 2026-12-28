// src/lib/invite/invite-relay.ts
// The relay as the invite steps see it (InviteRelay in mint-invite.ts): put the sealed package up, take it back. Browser only: it calls this app's own relay.

import { createRelay } from '@/lib/sync/relay';
import type { InviteRelay } from './mint-invite';

/** A relay that does not answer must not hold up the screen. An upload given up on shows no link; a revoke is already done on this device, and the relay is asked again. */
const UPLOAD_WAIT_MS = 30_000;
const REVOKE_WAIT_MS = 15_000;

export const inviteRelay: InviteRelay = {
  async upload(packageText, revokeHash) {
    const { url, code } = await createRelay(packageText, { keep: true, revokeHash, signal: AbortSignal.timeout(UPLOAD_WAIT_MS) });
    if (typeof code !== 'string' || code === '') throw new Error('the relay gave no code for the link');
    return { url, code };
  },
  async revoke(code, token) {
    const res = await fetch(`/api/relay/${encodeURIComponent(code)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ revoke: token }),
      signal: AbortSignal.timeout(REVOKE_WAIT_MS),
    });
    // The relay's own yes, not any 200: a sign-in page of the network in between answers 200 too, and the link would stay up with nobody asking again.
    if (res.status !== 200 || (await res.json())?.ok !== true) throw new Error(`the relay did not confirm the revoke: ${res.status}`);
  },
};
