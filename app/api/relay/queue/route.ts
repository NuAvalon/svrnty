// app/api/relay/queue/route.ts
// Return-channel POLL. GET ?mailbox_id=… → owner-only, NON-destructive list [{envelope_id, blob, expires_at}] (expires_at = ISO time the relay deletes it).
// With &after=<envelope_id> (or an empty one, for the start): one page of what came in after that envelope. Without it: the mailbox from its start, at most 16 MiB of it (mailbox-store.ts).
//
// I-4 ANTI-EXISTENCE-ORACLE (the load-bearing gate): owner-auth is verified FIRST, before any store
// access, so a non-owner never reaches the store and the response cannot depend on the mailbox's
// existence/occupancy. owner-auth-fail ≡ no-mailbox ≡ empty — one code path, identical bytes+status
// +latency (joint §5 §C; no 404-vs-expired two-latency split reproduced here).

import { NextResponse } from 'next/server';
import { ownerRouteGate } from '@/lib/relay/owner-route-budget';
import { pollMailbox, pollMailboxPage } from '@/lib/relay/mailbox-store';
import { verifyMailboxPollAuth } from '@/lib/relay/mailbox-auth';
import { isMailboxIdV2, verifyOwnerRequestV2 } from '@/lib/relay/mailbox-auth-v2';
import { mailboxConfig } from '@/lib/relay/mailbox-config';
import { isMailboxClaimed } from '@/lib/relay/claim-registry';
import { countWholeMailboxPoll } from '@/lib/relay/whole-mailbox-polls';

// The single uniform non-owner response — computed WITHOUT touching the store, so its latency and
// bytes are independent of any mailbox's state. It never contains a stored blob.
function nonOwner() {
  return NextResponse.json({ error: 'unauthorized' }, { status: 401 });
}

export async function GET(request: Request) {
  // Per-IP budget FIRST, before the URL, the body or any auth header is parsed: a refused request never reaches a verifier, and
  // the refusal (uniform 429) is decided before the mailbox id is read, so it can't vary on R (I-4).
  const gated = ownerRouteGate(request);
  if (gated) return gated;
  try {
    const { searchParams } = new URL(request.url);
    const mailboxId = searchParams.get('mailbox_id') ?? '';

    // Owner check precedes ALL store access. Non-owners (incl. no-auth / bad-auth) take the uniform
    // path below and never learn whether the mailbox exists.
    // #721: a v2 (mbx2_) id is verified ONLY by its own auth key (no fingerprint, no identity key); a v1 id ONLY by v1. A bundle of the
    // other version fails here, on the same uniform path.
    const isOwner = isMailboxIdV2(mailboxId)
      ? mailboxConfig().ownerV2Enabled && (await verifyOwnerRequestV2(request, 'poll', mailboxId, Date.now())) // refused unless enabled, see mailbox-config.ts
      : await verifyMailboxPollAuth(request, mailboxId, Date.now());
    if (!isOwner) return nonOwner();

    // §5.1 BETA-ADMISSION (layer A, criterion-1): under the inviteRequired profile an UNCLAIMED mailbox
    // is UNREADABLE — the owner-authed poll returns empty until the owner redeems a beta-access token
    // (POST /api/relay/claim). This does NOT discard the buffered deposits (they stay in mailbox-store)
    // → claiming UNLOCKS them = RETROACTIVE delivery, no silent-loss. Door-open profile
    // (inviteRequired=false, the default) skips this entirely. Empty [] is indistinguishable from a
    // drained mailbox, so it adds no new oracle (the owner has already authed).
    if (mailboxConfig().inviteRequired && !isMailboxClaimed(mailboxId)) {
      return NextResponse.json([]);
    }

    // Authenticated owner only: an absent mailbox reads as empty ([]), which the owner already knows.
    // expires_at goes out as ISO. It is the stored sweep column, so it can't drift from when the envelope is really deleted. Additive:
    // an older client ignores the field.
    const after = searchParams.get('after');
    const now = Date.now();
    if (after === null) countWholeMailboxPoll();
    const list = (after === null ? pollMailbox(mailboxId, now) : pollMailboxPage(mailboxId, after, now)).map((e) => ({ ...e, expires_at: new Date(e.expires_at).toISOString() }));
    return NextResponse.json(list);
  } catch {
    // Even on error, return the uniform non-owner shape — never leak state via an error path.
    return nonOwner();
  }
}
