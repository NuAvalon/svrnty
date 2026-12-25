// src/lib/trust-pilot-flag.ts: the build-time value of the trust pilot opt-in. Pure: no I/O, no clock.
//
// WHY THIS EXISTS: next.config.ts inlines the result below as NEXT_PUBLIC_TRUST_PILOT ('true' or ''), so the opt-in is ALWAYS defined. Next.js does not inline an UNSET NEXT_PUBLIC_
// variable (see beacon-dev-flag.ts), so in an image built without the opt-in the server code would read the running container's environment instead: a value set there would make the
// server refuse as a pilot build while the browser bundle is an ordinary one. With the value fixed at build time the two halves cannot disagree.
//
// IT IS THE OPT-IN ONLY. Whether the build is a dev build is not asked here: isTrustPilotBuild() (claim-gates.ts) and satelliteBaseUrl() (satellite-base-url.ts) ask that themselves.

export function trustPilotOptInFlag(env: Record<string, string | undefined>): 'true' | '' {
  return env.NEXT_PUBLIC_TRUST_PILOT === 'true' ? 'true' : '';
}
