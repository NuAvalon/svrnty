// src/lib/satellite/trust-routes.ts
// The relay's contact list for discovery and the discovery sessions name two people in one row. The app hides both outside dev builds, but that is the
// client's choice. This is the server's: unless the operator sets SVRNTY_TRUST_ROUTES=1 (read from the server's environment, never from a request),
// the proxies pass on nothing that ADDS to them or joins them. Reading one's own list and taking a person off it are never refused.
import { NextResponse } from 'next/server';

export function trustRoutesOn(): boolean {
  return process.env.SVRNTY_TRUST_ROUTES === '1';
}

export function trustRoutesOff(): NextResponse {
  return NextResponse.json({ error: 'Discovery is not enabled on this server.' }, { status: 403 });
}
