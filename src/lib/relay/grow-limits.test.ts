// What the share-link limits remember: enough to hold an address to its share, too little to say which link it made.
// Run: npx tsx --test src/lib/relay/grow-limits.test.ts
import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { growConfig } from './mailbox-config';
import { growShareAllows, noteGrowLink, resetGrowLimits } from './grow-limits';

const HOUR = 3_600_000;
const WEEK = 7 * 24 * HOUR;
const NOW = 1_800_000_123_457; // not on an hour
const IP = '203.0.113.7';
const kept = () => [...globalThis.__growLimits!.live.values()].flat();

beforeEach(() => resetGrowLimits());

test('no exact end and no exact size is kept: the row in the link table has both', () => {
  noteGrowLink(IP, true, 5_001, NOW + WEEK, NOW);
  assert.equal(kept().length, 2, 'one for the address, one for the network');
  for (const l of kept()) {
    assert.equal(l.expiresAt % HOUR, 0);
    assert.ok(l.expiresAt >= NOW + WEEK && l.expiresAt < NOW + WEEK + HOUR, 'rounded up, never early');
    assert.equal(l.bytes, 5_120);
  }
});

test('links that end in the same hour are one count: neither how many entries nor their order tells them apart', () => {
  const start = Math.ceil(NOW / HOUR) * HOUR + 1;
  for (let i = 0; i < 5; i++) noteGrowLink(IP, true, 1_000 * (i + 1), start + WEEK + i, start + i);
  assert.equal(kept().length, 2);
  for (const l of kept()) {
    assert.equal(l.links, 5);
    assert.equal(l.bytes, 1_024 + 2_048 + 3_072 + 4_096 + 5_120);
  }
});

test('the share by number still holds: the last link that fits is allowed, the next one is not', () => {
  const max = growConfig().maxLinksPerIp;
  for (let i = 0; i < max - 1; i++) noteGrowLink(IP, true, 1, NOW + WEEK + i, NOW + i);
  assert.equal(growShareAllows(IP, true, 1, NOW + max), true);
  noteGrowLink(IP, true, 1, NOW + WEEK + max, NOW + max);
  assert.equal(growShareAllows(IP, true, 1, NOW + max), false);
  assert.equal(growShareAllows('198.51.100.9', true, 1, NOW + max), true, 'another address is not held to it');
});

test('the share by size still holds, and is never larger than set', () => {
  const max = growConfig().maxBytesPerIp;
  noteGrowLink(IP, true, max - 256, NOW + WEEK, NOW);
  assert.equal(growShareAllows(IP, true, 256, NOW), true);
  assert.equal(growShareAllows(IP, true, 257, NOW), false);
});

test('a link stops counting within an hour of its end, not before it', () => {
  for (let i = 0; i < growConfig().maxLinksPerIp; i++) noteGrowLink(IP, true, 1, NOW + WEEK, NOW);
  assert.equal(growShareAllows(IP, true, 1, NOW + WEEK - 1), false);
  assert.equal(growShareAllows(IP, true, 1, NOW + WEEK + HOUR), true);
});
