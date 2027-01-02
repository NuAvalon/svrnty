import fs from 'node:fs';
import path from 'node:path';
import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  // Every /api/ answer is private or live (the mailbox check, contacts, signals, the satellite's answers): the browser's own disk cache must not keep it either, refused answers included.
  // Set here, in one place. A header set here REPLACES the route's own Cache-Control, so a route that sends its own value would need a rule of its own AFTER this one. None does today.
  async headers() {
    return [
      { source: '/api/:path*', headers: [{ key: 'Cache-Control', value: 'no-store' }] },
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
