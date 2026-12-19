// app/api/relay/[code]/route.ts
// Open a share link: the encrypted card or recovery piece, served for the code's whole 7 days and to as many people as open it.
//
// Reading does NOT use the link up. Who may join, and how many, is decided by the giver's device on the joiner's reply (isCodeOutstanding,
// codeUnderCap, alreadyAccepted in client-store.ts). Deleting on the first read was redundant with that and locked out the second person,
// or the same one when the page fetched twice. The card is the giver's own, shared on purpose, and opens only with the key in the link.

import { NextResponse } from 'next/server';
import { readGrowDrop } from '@/lib/relay/grow-store';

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
