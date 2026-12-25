// app/api/relay/route.ts
// Create a share link: what it opens, encrypted on the sender's device (AES-256-GCM, the key stays in the link's #fragment), is held under a
// short code for 7 days. With "keep": true it goes to the file and survives a restart, else it stays in memory. The server holds the
// ciphertext, the code and the expiry, and with "revoke_hash" the hash of the token that takes the link back; nothing else (src/lib/relay/grow-store.ts).

import { NextResponse } from 'next/server';
import { getClientIP } from '@/lib/relay/client-ip'; // #707: only the Caddy-set header, never the leftmost XFF
import { readBodyCapped } from '@/lib/relay/read-body-capped';
import { relayDiskFull } from '@/lib/relay/disk-watermark';
import { createGrowDrop, growDbPath } from '@/lib/relay/grow-store';
import { growRateAllows, growShareAllows, noteGrowLink } from '@/lib/relay/grow-limits';
import { logDeposit429, type Deposit429Reason } from '@/lib/relay/deposit-429-log';

const MAX_PAYLOAD_BYTES = 64 * 1024; // 64KB

const refused = (error: string, status: number) => NextResponse.json({ error }, { status });
/** A 429, with a log line for the operator that names only the reason (no address, no code). */
function tooMany(reason: Deposit429Reason, error: string, now: number) {
  logDeposit429(reason, now);
  return refused(error, 429);
}
const NONE_NOW = 'No new links can be made right now. Try again later.';
const NONE_FROM_HERE = 'No more links can be made from this network for now. Try again later.';

export async function POST(request: Request) {
  try {
    // Check content length before parsing
    const contentLength = request.headers.get('content-length');
    if (contentLength && parseInt(contentLength, 10) > MAX_PAYLOAD_BYTES) return refused('Payload too large. Max 64KB.', 413);

    const now = Date.now();
    const ip = getClientIP(request);
    if (!growRateAllows(ip, now)) return tooMany('grow_rate_limit', 'Too many links in a short time. Try again in a minute.', now);

    // Content-Length is optional, so the check above can't be the only one.
    const raw = await readBodyCapped(request, MAX_PAYLOAD_BYTES);
    if (raw === null) return refused('Payload too large. Max 64KB.', 413);
    const body = JSON.parse(new TextDecoder().decode(raw));
    const { encrypted } = body;
    const keep = body.keep === true; // exactly true: anything else stays off the disk

    if (!encrypted || typeof encrypted !== 'string') return refused('Missing or invalid "encrypted" field.', 400);

    // Refused, not ignored: a link its maker believes they can revoke must be one.
    const revokeHash = body.revoke_hash ?? null;
    if (revokeHash !== null && !(typeof revokeHash === 'string' && /^[0-9a-f]{64}$/.test(revokeHash))) return refused('Invalid "revoke_hash" field.', 400);

    // One reason for "the disk is full", "the file is full" and "memory is full": a log line has a time, and must not say what kind of link was made then.
    if (keep && relayDiskFull(growDbPath(), now)) return tooMany('grow_full', NONE_NOW, now);

    const bytes = Buffer.byteLength(encrypted);
    const made = createGrowDrop(encrypted, keep, now, undefined, () => growShareAllows(ip, keep, bytes, now), revokeHash);
    // The same answer and the same reason for the address's share and the network's: nobody learns what a neighbour does.
    if (!made.ok) return made.reason === 'full' ? tooMany('grow_full', NONE_NOW, now) : tooMany('grow_ip_links', NONE_FROM_HERE, now);
    noteGrowLink(ip, keep, bytes, made.expiresAt, now);

    return NextResponse.json({ code: made.code, expiresAt: new Date(made.expiresAt).toISOString() });
  } catch (error) {
    console.error('Relay POST error:', error);
    return refused('Failed to create relay.', 500);
  }
}
