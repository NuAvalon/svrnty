// Nothing on the trust map stays invisible for long because there are many of them.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fadeDelay, MAP_FADE_SPREAD_S } from './map-fade';

test('one after the other at first, and the last of many begins as soon as the twentieth', () => {
  const ms = (i: number) => Math.round(parseFloat(fadeDelay(i, 0.08)) * 1000);
  assert.deepEqual([ms(0), ms(1), ms(5)], [80, 100, 180]);
  for (const i of [20, 240, 1_200, 100_000]) assert.equal(ms(i), 80 + MAP_FADE_SPREAD_S * 1000);
  assert.match(fadeDelay(7, 0.1, 0.025), /^\d\.\d{3}s$/);
});

test('every wait on the map that depends on a place in a list is made here', () => {
  const src = readFileSync(join(process.cwd(), 'src/components/TrustMap.tsx'), 'utf8');
  const delays = src.match(/animationDelay:[^\n]*/g) ?? [];
  assert.ok(delays.length >= 6, 'CONTROL: the map has waits');
  for (const d of delays) assert.match(d, /animationDelay: fadeDelay\(/, d);
});

test('a finished fade lets go: it ends at the opacity the line has anyway, and is not held', () => {
  const css = readFileSync(join(process.cwd(), 'src/components/TrustMap.tsx'), 'utf8');
  assert.match(css, /\.tm-edge, \.tm-label, \.tm-cluster \{ opacity: var\(--tm-o, 1\); animation: tm-fade \.72s ease-out backwards; \}/);
  assert.match(css, /@keyframes tm-fade \{ from \{ opacity: 0; \} to \{ opacity: var\(--tm-o,1\); \} \}/);
  assert.doesNotMatch(css, /animation: tm-fade[^;]*(both|forwards)/);
});
