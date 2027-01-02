// app/api/relay/live/route.ts
// An open connection to the owner's mailbox. POST {mailbox_id} + owner proof → a text/event-stream that only ever says "stay" or "look"
// (live-streams.ts). The app then polls as it always does.
//
// POST, never GET: the mailbox id stays out of the URL (logs, history), and the app's service worker copies answers to GET.
// The order is the poll's (queue/route.ts): budget per address, room, proof. Every refusal is the poll's own 429 or 401, decided before the
// mailbox is looked at, so nobody learns from it whether a mailbox exists (I-4).
// The proof is its own kind (op 'live', or the v1 domain 'svrnty:mailbox-live:v1'): a captured poll proof opens nothing, a live proof polls nothing.

import { NextResponse } from 'next/server';
import { ownerRouteGate } from '@/lib/relay/owner-route-budget';
import { verifyMailboxLiveAuth } from '@/lib/relay/mailbox-auth';
import { isMailboxIdV2, verifyOwnerRequestV2 } from '@/lib/relay/mailbox-auth-v2';
import { mailboxConfig } from '@/lib/relay/mailbox-config';
import { readJsonCapped } from '@/lib/relay/read-body-capped';
import { getClientIP } from '@/lib/relay/client-ip';
import { liveHasRoom, liveOn, openLive } from '@/lib/relay/live-streams';

export const dynamic = 'force-dynamic';

const BODY_MAX = 1024;
const nonOwner = () => NextResponse.json({ error: 'unauthorized' }, { status: 401 });
const noRoom = () => NextResponse.json({ error: 'Rate limit exceeded.' }, { status: 429 });

/** A browser names the page that asks. Ours asks its own host; no name at all (not a browser) leaves it to the proof. */
function fromAnotherSite(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (origin === null) return false;
  try { return new URL(origin).host !== request.headers.get('host'); } catch { return true; }
}

export async function POST(request: Request) {
  const gated = ownerRouteGate(request);
  if (gated) return gated;
  if (!liveOn()) return NextResponse.json({ error: 'Not found' }, { status: 404 }); // as a relay that doesn't know this route: the app just polls
  const ip = getClientIP(request);
  if (!liveHasRoom(ip)) return noRoom();
  try {
    if (fromAnotherSite(request)) return nonOwner();
    const body = await readJsonCapped(request, BODY_MAX);
    const mailboxId = typeof body?.mailbox_id === 'string' ? body.mailbox_id : '';
    const isOwner = isMailboxIdV2(mailboxId)
      ? mailboxConfig().ownerV2Enabled && (await verifyOwnerRequestV2(request, 'live', mailboxId, Date.now()))
      : await verifyMailboxLiveAuth(request, mailboxId, Date.now());
    if (!isOwner) return nonOwner();
    const stream = openLive(mailboxId, ip);
    if (!stream) return noRoom();
    return new Response(stream, { headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store, no-transform' } });
  } catch {
    return nonOwner();
  }
}
