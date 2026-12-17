#!/usr/bin/env node
// android-csp.cjs — ANDROID-PORT: stamp a hash-locked CSP into every exported
// page. The web app gets 'self' + per-response nonces from middleware; a static
// bundle has no per-response anything, so each inline <script>'s sha256 is
// listed instead — the SAME guarantee (an injected script is not in the list,
// so it cannot run) expressed the CSP-hash way instead of the nonce way.
// connect-src 'self' is unchanged: inside the shell that means the bundled
// origin only; there is deliberately no remote allowlist (the relay path
// simply 404s offline — deposits degrade to queued, never silently sent
// elsewhere).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const OUT = path.join(__dirname, '..', 'out');
const DIRECTIVES = [
  "default-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "frame-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
];

const SCRIPT_RE = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;

function hashes(html) {
  const out = [];
  let m;
  while ((m = SCRIPT_RE.exec(html)) !== null) {
    const body = m[1];
    if (!body.trim()) continue;
    out.push(`'sha256-${crypto.createHash('sha256').update(body, 'utf8').digest('base64')}'`);
  }
  return [...new Set(out)];
}

function* htmlFiles(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* htmlFiles(p);
    else if (e.name.endsWith('.html')) yield p;
  }
}

let stamped = 0;
for (const p of htmlFiles(OUT)) {
  const f = path.relative(OUT, p);
  const html = fs.readFileSync(p, 'utf8');
  const hs = hashes(html);
  const csp = DIRECTIVES.map(d => d.startsWith('script-src') ? d : d)
    .concat([`script-src 'self' ${hs.join(' ')}`])
    .join('; ');
  const meta = `<meta http-equiv="Content-Security-Policy" content="${csp.replace(/"/g, '&quot;')}">`;
  // r418-fix: replace the SSR-rendered placeholder meta IN PLACE instead of
  // inserting a fresh node at the top of <head>. Insert-at-front shifted every
  // React-managed head node by one position -> hydration structural mismatch
  // (#418) -> client discard + full re-render on every android launch. The
  // placeholder is born inside the React tree (layout.export.tsx), so node
  // positions agree by construction; only the content attribute differs, which
  // suppressHydrationWarning absorbs. The stamped policy itself is byte-
  // identical to the pre-fix behavior — the security surface is unchanged.
  // Placeholder shape: content exactly default-src 'self' (React may escape
  // the single quotes as &#x27; and may self-close the tag). The real policy
  // is always longer, so it can never match this pattern.
  const PLACEHOLDER_RE = /<meta http-equiv="Content-Security-Policy" content="default-src (?:(?:&#x27;)|')self(?:(?:&#x27;)|')"\s*\/?>/;
  const ANY_CSP_RE = /<meta http-equiv="Content-Security-Policy"/;
  if (PLACEHOLDER_RE.test(html)) {
    fs.writeFileSync(p, html.replace(PLACEHOLDER_RE, meta));
  } else if (ANY_CSP_RE.test(html)) {
    console.error(`${f}: non-placeholder CSP already present — refusing to double-stamp`);
    process.exit(1);
  } else {
    console.error(`${f}: CSP placeholder missing — layout.export.tsx must render it; refusing to insert-at-front (hydration regression)`);
    process.exit(1);
  }
  stamped++;
  console.log(`${f}: ${hs.length} script hashes`);
}
console.log(`stamped ${stamped} pages`);
