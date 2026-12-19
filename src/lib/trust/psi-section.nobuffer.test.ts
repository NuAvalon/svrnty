// The Know section codec must not need Node: it runs in the browser bundle. This file bundles the module with its dependencies (as the
// browser build would) and runs it in a fresh vm context, which has no Buffer, process or require, exactly like a browser page.
// Run: npx tsx --test src/lib/trust/psi-section.nobuffer.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runInNewContext } from 'node:vm';
import { join } from 'node:path';
import { buildSync } from 'esbuild';

test('N13 the codec bundles and works in a context with no Buffer, process or require', () => {
  const built = buildSync({
    entryPoints: [join(__dirname, 'psi-section.ts')],
    bundle: true,
    format: 'iife',
    globalName: 'M',
    platform: 'browser',
    write: false,
    logLevel: 'silent',
  });
  const code = built.outputFiles[0].text;
  // Everything runs INSIDE the context (its own Uint8Array), with a deterministic byte source, and returns only primitives.
  const script = `${code}
(function () {
  var absent = [typeof Buffer, typeof process, typeof require].join(',');
  var counter = 1;
  var rng = function (n) { var o = new Uint8Array(n); for (var i = 0; i < n; i++) { counter = (Math.imul(counter, 1103515245) + 12345) >>> 0; o[i] = counter >>> 24; } return o; };
  var many = function (n) { var a = []; for (var i = 0; i < n; i++) a.push(M.dummyPoint(rng)); return a; };
  var session = new Uint8Array(16).fill(3);
  var share = rng(32);
  var own = M.padToN(many(5), rng);
  var kinds = [
    M.decodeKnowRegion(M.encodeRespond({ sessionId: session, expiryRoll: 10, shareField: share, own: own, reblinded: many(M.PSI_N) }), 10).kind,
    M.decodeKnowRegion(M.encodeInitiate({ sessionId: session, expiryRoll: 10, shareField: share, own: own, filler: many(M.PSI_N) }), 10).kind,
    M.decodeKnowRegion(M.encodeCover({ sessionId: session, expiryRoll: 10, shareField: share, filler: many(2 * M.PSI_N) }), 10).kind,
  ];
  return absent + '|' + kinds.join(',');
})()`;
  const result = runInNewContext(script, {}, { timeout: 20000 });
  assert.equal(result, 'undefined,undefined,undefined|respond,initiate,cover');
});
