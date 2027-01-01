// instrumentation.ts
// Next.js calls register() once when the server starts, before it answers a request.

export async function register(): Promise<void> {
  // The relay's files exist only on the Node.js server. The import has to stay inside this block: Next.js also compiles this file for the
  // edge runtime, replaces NEXT_RUNTIME there, and so leaves out what can't run there.
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    if (process.env.NEXT_PHASE === 'phase-production-build') return;
    const [{ startGrowStore }, { startForgetting }, { endAllLive }] = await Promise.all([import('@/lib/relay/grow-store'), import('@/lib/relay/forget-expired'), import('@/lib/relay/live-streams')]);
    startForgetting();
    startGrowStore();
    process.once('SIGTERM', endAllLive); // an open connection would hold the server until it is killed
  }
}
