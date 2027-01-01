import { test, expect, type Page } from '@playwright/test';
import { build } from 'esbuild';
import { join } from 'node:path';

/**
 * The stars of the trust map glide when a Know line comes or goes. This draws the REAL TrustMap in a real browser, outside the app, with pairs the test
 * chooses, and looks at EVERY frame: the picture a person sees, not the last one. The bundle is a test build, so Know is on in it (know-live.ts; it is off in every
 * shipped app). One package is replaced: circomlibjs needs Node built-ins and is never called here.
 */
let bundle = '';
test.beforeAll(async () => {
  const out = await build({
    stdin: {
      contents: `
        import React from 'react'; import { createRoot } from 'react-dom/client'; import { flushSync } from 'react-dom';
        import { TrustMap } from '@/components/TrustMap';
        const fp = (i) => (i + 1).toString(16).padStart(4, '0').repeat(16);
        const now = new Date().toISOString();
        const people = (n) => Array.from({ length: n }, (_, i) => ({ id: 'row-' + i, peer_fingerprint: fp(i), peer_public_key: 'key-' + i, peer_name: 'P' + i, trusted: false, tags: [],
          metadata: { tags: [] }, last_interaction: now, decay_days: 730, trust_history: [], per_contact_private: false }));
        const root = createRoot(document.getElementById('root')); let list = [];
        window.__map = {
          draw(n, pairs) { if (list.length !== n) list = people(n); const t = performance.now();
            flushSync(() => root.render(React.createElement(TrustMap, { ownerFingerprint: fp(9999), ownerName: 'Vera', contacts: list, knowPairs: { state: 'ok', value: pairs.map(([a, b]) => [fp(a), fp(b)]) } })));
            return performance.now() - t; },
        };`,
      resolveDir: process.cwd(), loader: 'tsx',
    },
    bundle: true, format: 'iife', platform: 'browser', write: false, logLevel: 'silent', jsx: 'automatic',
    alias: { '@': join(process.cwd(), 'src') },
    define: { 'process.env': '{}', 'process.env.NODE_ENV': '"production"', 'process.env.NEXT_PUBLIC_KNOW_TEST_BUILD': '"true"' },
    plugins: [{
      name: 'stand-in',
      setup(b) {
        b.onResolve({ filter: /^circomlibjs$/ }, () => ({ path: 'circomlibjs', namespace: 'stub' }));
        b.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({ contents: 'module.exports = {};', loader: 'js' }));
      },
    }],
  });
  bundle = out.outputFiles[0].text;
});

type Pairs = Array<[number, number]>;
interface Frame { at: number; stars: Record<string, [number, number]>; lines: Array<[number, number, number, number]>; names: number }
declare global {
  interface Window { __map: { draw(n: number, pairs: Pairs): number }; __shot(): Frame; __watch(n: number, pairs: Pairs, ms: number): Promise<{ took: number; frames: Frame[] }> }
}
// Where each star and each line between people is DRAWN at this moment, in units of the map.
const LOOK = `
window.__shot = () => {
  const svg = document.querySelector('[data-testid="trust-map-svg"]'); const stars = {};
  for (const p of svg.querySelectorAll('[data-testid="trust-node"]')) {
    const pts = p.getAttribute('points').trim().split(/\\s+/).map((s) => s.split(',').map(Number));
    const m = /translate\\((\\S+) (\\S+)\\)/.exec(p.parentElement.parentElement.getAttribute('transform') || '') || [0, 0, 0];
    stars[p.dataset.name] = [0, 1].map((k) => pts.reduce((s, q) => s + q[k], 0) / pts.length + Number(m[k + 1]));
  }
  const lines = [...svg.querySelectorAll('[data-testid="trust-peer-chord"]')].map((l) => ['x1', 'y1', 'x2', 'y2'].map((n) => Number(l.getAttribute(n))));
  const names = [...document.querySelectorAll('span')].filter((s) => s.style.translate).length;
  return { at: performance.now(), stars, lines, names };
};
window.__watch = (n, pairs, ms) => new Promise((res) => {
  const frames = []; const took = window.__map.draw(n, pairs); const t0 = performance.now();
  const f = () => { frames.push(window.__shot()); if (performance.now() - t0 < ms) requestAnimationFrame(f); else res({ took, frames }); };
  f(); // what the next paint shows, before any frame ran
});`;
async function open(page: Page) {
  await page.route('**/__map_harness__', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>map</title><body style="margin:0;background:#0b0a12"><div id="root" style="width:390px"></div>' }));
  await page.goto('/__map_harness__');
  await page.addScriptTag({ content: bundle });
  await page.addScriptTag({ content: LOOK });
}
const ring = (n: number, step: number): Pairs => Array.from({ length: n }, (_, i) => [i, (i + step) % n]);
const away = (a: [number, number], b: [number, number]) => Math.hypot(a[0] - b[0], a[1] - b[1]);
const most = (a: Frame, b: Frame) => Math.max(...Object.keys(b.stars).map((k) => away(a.stars[k], b.stars[k])));
/** Every line begins and ends at a star, where that star is drawn in the same frame. */
const joined = (f: Frame) => f.lines.every(([x1, y1, x2, y2]) => [[x1, y1], [x2, y2]].every((p) => Object.values(f.stars).some((s) => away(s, p as [number, number]) < 0.2)));

test('a changed line: the stars start where they were seen, glide, and end exactly at their place, with their lines', async ({ page }) => {
  await open(page);
  await page.evaluate(() => { window.__map.draw(24, [[0, 1], [2, 3], [4, 5]]); });
  const before = await page.evaluate(() => window.__shot());
  await page.waitForTimeout(600); // the layout is remembered after 400 ms
  const { frames } = await page.evaluate(() => window.__watch(24, [[0, 1], [2, 3], [4, 5], [0, 12], [6, 18]], 700));
  const end = frames.at(-1)!;
  expect(before.lines).toHaveLength(3);
  expect(most(before, end), 'the picture really changed').toBeGreaterThan(3);
  expect(most(before, frames[0]), 'the first frame is the picture from before').toBeLessThan(0.5);
  expect(frames.filter((f) => most(f, end) > 0.5 && most(before, f) > 0.5).length, 'and there is something in between').toBeGreaterThan(2);
  for (const f of frames) { expect(f.lines).toHaveLength(5); expect(joined(f), 'no line comes off its stars').toBe(true); }
  expect(end.names).toBe(0);
  expect(await page.locator('[data-testid="trust-map-svg"] g[transform]').count(), 'nothing is left shifted').toBe(0);
});

test('a line that is taken away is gone in the first frame, and is in no frame after it', async ({ page }) => {
  await open(page);
  await page.evaluate(() => { window.__map.draw(24, [[0, 1], [0, 12], [6, 18]]); });
  await page.waitForTimeout(600);
  const { frames } = await page.evaluate(() => window.__watch(24, [[0, 1]], 700));
  for (const f of frames) { expect(f.lines).toHaveLength(1); expect(joined(f)).toBe(true); }
});

test('changed while the app was hidden, or asked for less movement: placed at once', async ({ page }) => {
  await open(page);
  const hide = (on: boolean) => page.evaluate((h) => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => h }); document.dispatchEvent(new Event('visibilitychange')); }, on);
  await page.evaluate(() => { window.__map.draw(24, [[0, 1]]); });
  await page.waitForTimeout(600);
  await hide(true);
  const a = await page.evaluate(() => window.__watch(24, [[0, 1], [0, 12]], 100));
  expect(most(a.frames[0], a.frames.at(-1)!)).toBe(0);
  await hide(false);
  const b = await page.evaluate(() => window.__watch(24, [[0, 1], [6, 18]], 400));
  expect(most(b.frames[0], b.frames.at(-1)!)).toBe(0);
  await page.waitForTimeout(1_100);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  const c = await page.evaluate(() => window.__watch(24, [[0, 1], [3, 15], [6, 18]], 400));
  expect(most(c.frames[0], c.frames.at(-1)!)).toBe(0);
});

test('240 people and 1,200 lines: what one more line costs (numbers for a person to read)', async ({ page }) => {
  test.setTimeout(120_000);
  await open(page);
  const many = [1, 2, 3, 4, 5].flatMap((s) => ring(240, s));
  const first = await page.evaluate((p) => window.__map.draw(240, p), many);
  await page.waitForTimeout(1_500);
  const { took, frames } = await page.evaluate((p) => window.__watch(240, p, 500), [...many, [0, 120]] as Pairs);
  const gaps = frames.slice(1).map((f, i) => Math.round(f.at - frames[i].at));
  console.log(`MAP-GLIDE ${JSON.stringify({ people: 240, lines: frames[0].lines.length, first: Math.round(first), redraw: Math.round(took), frames: frames.length, longest: Math.max(...gaps), gaps })}`);
  expect(frames[0].lines).toHaveLength(1_201);
  expect(most(frames[0], frames.at(-1)!), 'so many lines glide too').toBeGreaterThan(0.5);
  await page.screenshot({ path: test.info().outputPath('map-glide-240.png') });
});
