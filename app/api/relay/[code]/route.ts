// app/api/relay/[code]/route.ts
// Open a share link: the encrypted card or recovery piece, served for the code's whole 7 days and to as many people as open it.
//
// Reading does NOT use the link up. Who may join, and how many, is decided by the giver's device on the joiner's reply (isCodeOutstanding,
// codeUnderCap, alreadyAccepted in client-store.ts). Deleting on the first read was redundant with that and locked out the second person,
// or the same one when the page fetched twice. The card is the giver's own, shared on purpose, and opens only with the key in the link.

import { NextResponse } from 'next/server';
import { readGrowDrop, revokeGrowDrop } from '@/lib/relay/grow-store';
import { readJsonCapped } from '@/lib/relay/read-body-capped';

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ code: string }> }
) {
  try {
    const { code } = await params;
    const encrypted = readGrowDrop(code, Date.now());
    // One answer for "never existed" and "expired".
    if (encrypted === null) return NextResponse.json({ error: 'Link expired or not found' }, { status: 404 });
    return NextResponse.json({ encrypted });
  } catch (error) {
    console.error('Relay GET error:', error);
    return NextResponse.json({ error: 'Failed to retrieve relay.' }, { status: 500 });
  }
}

const MAX_REVOKE_BYTES = 256;

/** Take a link back: { "revoke": token }, in the body so that no log of addresses or headers holds it. The same answer whether or not there was such a link and whether or not the token was right. */
export async function POST(
  request: Request,
  { params }: { params: Promise<{ code: string }> }
) {
  try {
    const { code } = await params;
    const token: unknown = (await readJsonCapped(request, MAX_REVOKE_BYTES))?.revoke;
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) return NextResponse.json({ error: 'Missing or invalid "revoke" field.' }, { status: 400 });
    revokeGrowDrop(code, token);
    return NextResponse.json({ ok: true });
  } catch (error) {
    console.error('Relay revoke error:', error);
    return NextResponse.json({ error: 'Failed to revoke.' }, { status: 500 });
  }
}
