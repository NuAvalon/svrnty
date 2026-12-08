// app/api/relay/queue/route.ts
// Return-channel POLL. GET ?mailbox_id=… → owner-only, NON-destructive list [{envelope_id, blob, expires_at}] (expires_at = ISO time the relay deletes it).
//
// I-4 ANTI-EXISTENCE-ORACLE (the load-bearing gate): owner-auth is verified FIRST, before any store
// access, so a non-owner never reaches the store and the response cannot depend on the mailbox's
// existence/occupancy. owner-auth-fail ≡ no-mailbox ≡ empty — one code path, identical bytes+status
// +latency (joint §5 §C; no 404-vs-expired two-latency split reproduced here).

import { NextResponse } from 'next/server';
import { ownerRouteGate } from '@/lib/relay/owner-route-budget';
import { pollMailbox, registerDepositWaiter } from '@/lib/relay/mailbox-store';
import { verifyMailboxPollAuth } from '@/lib/relay/mailbox-auth';
import { isMailboxIdV2, verifyOwnerRequestV2 } from '@/lib/relay/mailbox-auth-v2';
import { mailboxConfig } from '@/lib/relay/mailbox-config';
import { isMailboxClaimed } from '@/lib/relay/claim-registry';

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
      ? mailboxConfig().ownerV2Enabled && (await verifyOwnerRequestV2(request, 'poll', mailboxId, Date.now())) // refused unless enabled: no client signs v2 yet, see mailbox-config.ts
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
    // lab-perf-longpoll-impl-001 (spec §2): additive long-poll — wait_s∈[0,30] holds an EMPTY
    // response for a deposit to land (wake-on-deposit via registerDepositWaiter). The hold sits ONLY on
    // this owner-authed path: a non-owner returns 401 above immediately and can never measure it.
    const waitS = Math.min(Math.max(Number(searchParams.get('wait_s') ?? 0) || 0, 0), 30);
    const deadline = Date.now() + waitS * 1000;
    let list = pollMailbox(mailboxId, Date.now());
    while (list.length === 0 && waitS > 0) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      // Register BEFORE re-querying: a deposit between the two resolves the
      // waiter at once — no check-then-wait gap (mirrors satellite.py /retrieve).
      const waiter = registerDepositWaiter(mailboxId, remaining);
      if (!waiter) break; // held budget full → answer empty now
      list = pollMailbox(mailboxId, Date.now());
      if (list.length > 0) {
        waiter.release();
        break;
      }
      await waiter.promise;
    }
    return NextResponse.json(list.map((e) => ({ ...e, expires_at: new Date(e.expires_at).toISOString() })));
  } catch {
    // Even on error, return the uniform non-owner shape — never leak state via an error path.
    return nonOwner();
  }
}
