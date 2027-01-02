// app/api/relay/envelope/route.ts
// Return-channel DEPOSIT. POST {mailbox_id, blob} → UNIFORM ack (I-4 deposit-side): the response
// reveals nothing about R's mailbox state (exists/empty/full). Any writer may deposit (demo:
// rate-limited); the relay verifies NO sender identity (that's content-auth inside the opaque blob).
// Every REFUSAL is uniform too: whatever the reason (per-IP rate or bytes, disk watermark, deposit budget, mailbox at cap), the depositor gets the
// one refusal below, the same status, body and headers. The reason is only in the operator's log (deposit-429-log.ts).
// Sibling of the single-use relay at ../route.ts — the dead-drop is left untouched.

import { NextResponse } from 'next/server';
import { depositEnvelope } from '@/lib/relay/mailbox-store';
import { mailboxConfig } from '@/lib/relay/mailbox-config';
import { chargeMailboxRateBytes, checkMailboxRateLimit, getClientIP } from '@/lib/relay/mailbox-rate-limit';
import { relayDiskFull } from '@/lib/relay/disk-watermark';
import { dbPath } from '@/lib/relay/mailbox-store';
import { logDeposit429 } from '@/lib/relay/deposit-429-log';
import { readBodyCapped } from '@/lib/relay/read-body-capped';
import { isValidMailboxId } from '@/lib/relay/mailbox-id';
import { chargeDepositBudget, depositBudgetRefusal, depositCharge } from '@/lib/relay/deposit-budget';
import { liveAfterDeposit } from '@/lib/relay/live-streams';

// The uniform deposit ack — identical for every mailbox state (I-4). Never varies on R.
const UNIFORM_ACK = { status: 'queued' as const };

// The uniform deposit refusal: ONE status, ONE body, no extra headers (no Retry-After for any reason), so a mailbox at cap reads exactly
// like a busy relay. The body is the one the owner routes already send for their 429 (owner-route-budget.ts), so one client handling covers both.
const DEPOSIT_REFUSAL_STATUS = 429;
const DEPOSIT_REFUSAL_BODY = { error: 'Rate limit exceeded.' } as const;
type DepositRefusalReason = 'rate_limit' | 'rate_bytes' | 'disk_full' | 'global_budget' | 'network_budget' | 'mailbox_cap';

function refuseDeposit(reason: DepositRefusalReason, now: number): NextResponse {
  logDeposit429(reason, now); // the reason, for the operator only
  return NextResponse.json(DEPOSIT_REFUSAL_BODY, { status: DEPOSIT_REFUSAL_STATUS });
}

export async function POST(request: Request) {
  try {
    const cfg = mailboxConfig();
    const now = Date.now();

    const contentLength = request.headers.get('content-length');
    if (contentLength && Number.parseInt(contentLength, 10) > cfg.maxPayloadBytes) {
      return NextResponse.json({ error: 'Payload too large.' }, { status: 413 });
    }

    // Per-IP rate limit (about the depositor, not R's mailbox — uniform w.r.t. R).
    const ip = getClientIP(request);
    if (!checkMailboxRateLimit(ip, now)) return refuseDeposit('rate_limit', now);

    // L4: a global refusal while the data filesystem is above the watermark. 429 so the sender sees a definite "Not sent" (Hypatia
    // #2204); never per-mailbox. Polls and acks are not affected (they free the disk).
    if (relayDiskFull(dbPath(), now)) return refuseDeposit('disk_full', now);

    // Content-Length is optional, so the cap above can't be the only one: stop reading once a body passes it.
    const raw = await readBodyCapped(request, cfg.maxPayloadBytes);
    if (raw === null) return NextResponse.json({ error: 'Payload too large.' }, { status: 413 });
    let body: { mailbox_id?: unknown; blob?: unknown } | null = null;
    try { body = JSON.parse(new TextDecoder().decode(raw)); } catch { /* falls through to the 400 below */ }
    const mailboxId = body?.mailbox_id;
    const blob = body?.blob;
    if (!isValidMailboxId(mailboxId)) return NextResponse.json({ error: 'Missing or invalid field.' }, { status: 400 });

    // The same limit in bytes, for what this address sent: asked before anything about the mailbox, and charged whatever the mailbox answers.
    if (!chargeMailboxRateBytes(ip, raw.byteLength, now)) return refuseDeposit('rate_bytes', now);

    // One budget for everyone: refusing for the rest of this window beats filling the disk and refusing until the TTLs expire. Never per-mailbox (I-4).
    // The same answer when only this sender's network has had its share, so nobody learns what a neighbour does.
    const blobBytes = typeof blob === 'string' ? Buffer.byteLength(blob) : 0;
    const charge = depositCharge(blobBytes);
    const spent = depositBudgetRefusal(charge, ip, now);
    if (spent) return refuseDeposit(spent, now);

    const result = depositEnvelope(mailboxId, blob as string, now);
    if (!result.ok) {
      if (result.status === 429) return refuseDeposit('mailbox_cap', now);
      if (result.status === 413) return NextResponse.json({ error: 'Payload too large.' }, { status: 413 });
      return NextResponse.json({ error: 'Missing or invalid field.' }, { status: 400 });
    }
    chargeDepositBudget(charge, ip, now);
    liveAfterDeposit(mailboxId); // after the answer, and the same work whoever is there
    return NextResponse.json(UNIFORM_ACK);
  } catch {
    return NextResponse.json({ error: 'Failed to deposit.' }, { status: 500 });
  }
}
