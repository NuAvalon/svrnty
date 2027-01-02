import fs from 'node:fs';
import path from 'node:path';
import type { NextConfig } from 'next';
import { beaconDevArtifactsFlag } from './src/lib/beacon-dev-flag';
import { knowTestBuildFlag } from './src/lib/trust/know-live';

const nextConfig: NextConfig = {
  // #822 (a)-Z: ALWAYS defined ('true' only in a dev build that opted in to the beacon wire), so the bundler can drop the dev-only proving-key pin from every other build.
  // See src/lib/beacon-dev-flag.ts for why an unset NEXT_PUBLIC_ variable is not enough.
  env: {
    NEXT_PUBLIC_BEACON_DEV_ARTIFACTS: beaconDevArtifactsFlag(process.env),
    // ALWAYS defined: 'true' only in a dev build that opted in to the Know test. See src/lib/trust/know-live.ts.
    NEXT_PUBLIC_KNOW_TEST_BUILD: knowTestBuildFlag(process.env),
  },
  // Every /api/ answer is private or live (the mailbox check, contacts, signals, the satellite's answers): the browser's own disk cache must not keep it either, refused answers included.
  // Set here, in one place: middleware.ts can't, its matcher leaves api/relay out for the body cap.
  // A header set here REPLACES the route's own Cache-Control (measured on a production build), so a route that sends its own value gets a rule of its own AFTER the /api/ one (for one key the
  // later rule wins). The live stream sends no-store, no-transform: no-transform asks that nothing on the way compress it, because compressed, its messages could be told apart by size.
  async headers() {
    return [
      { source: '/api/:path*', headers: [{ key: 'Cache-Control', value: 'no-store' }] },
      { source: '/api/relay/live', headers: [{ key: 'Cache-Control', value: 'no-store, no-transform' }] },
    ];
  },
  eslint: {
    ignoreDuringBuilds: true,
  },
  typescript: {
    ignoreBuildErrors: true,
  },
  // Fleet crypto (contact-message / mailbox-envelope) uses Node ESM `.js` specifiers
  // that map to `.ts` files. Webpack must rewrite those so the Encrypt/Decrypt tab
  // can CALL the hooks without forking crypto.
  webpack: (config, { webpack }) => {
    config.plugins.push(
      new webpack.NormalModuleReplacementPlugin(/\.js$/, (resource: { context?: string; request?: string }) => {
        const request = resource.request || '';
        const context = resource.context || '';
        if (!request.startsWith('.') || !request.endsWith('.js')) return;
        if (!context.includes(`${path.sep}src${path.sep}`)) return;
        const absJs = path.resolve(context, request);
        const absTs = absJs.replace(/\.js$/, '.ts');
        if (fs.existsSync(absTs)) {
          resource.request = request.replace(/\.js$/, '.ts');
        }
      }),
    );
    return config;
  },
};

export default nextConfig;
