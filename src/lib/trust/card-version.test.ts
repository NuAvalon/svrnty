// src/lib/trust/card-version.test.ts
// The number on a contact update: lifted by the clock, always above the last one, bounded on both sides.
// Run: npx tsx --test src/lib/trust/card-version.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CARD_VERSION_CEILING, CARD_VERSION_FLOOR, isFutureCardVersion, nextCardVersion } from './card-version';

const DAY = 86400;
const T = Date.UTC(2026, 11, 28, 12) / 1000;

test('CV1 the bounds are the dates they claim', () => {
  assert.equal(CARD_VERSION_FLOOR, Date.UTC(2026, 10, 1) / 1000);
  assert.equal(CARD_VERSION_CEILING, Date.UTC(2031, 10, 1) / 1000);
});

test('CV2 a small counter is lifted to the clock, and a number at or above the clock counts on by one', () => {
  assert.equal(nextCardVersion(5, T * 1000 + 999), T);
  assert.equal(nextCardVersion(undefined, T * 1000), T);
  assert.equal(nextCardVersion(T, T * 1000), T + 1);
  assert.equal(nextCardVersion(T + 50, T * 1000), T + 51);
});

test('CV3 a clock that can\'t be believed never refuses and never lifts: one more than the stored number', () => {
  for (const s of [0, CARD_VERSION_FLOOR - 1, CARD_VERSION_CEILING + 1, 4102444800, NaN, Infinity]) assert.equal(nextCardVersion(5, s * 1000), 6, String(s));
  assert.equal(nextCardVersion(5, CARD_VERSION_FLOOR * 1000), CARD_VERSION_FLOOR);
  assert.equal(nextCardVersion(5, CARD_VERSION_CEILING * 1000), CARD_VERSION_CEILING);
});

test('CV4 a stored number that isn\'t one counts as none', () => {
  for (const bad of [null, 'x', '9', -3, 1.5, NaN]) assert.equal(nextCardVersion(bad, 0), 1, String(bad));
});

test('CV5 the receiver: a day of slack, and no judgement with a clock before the build', () => {
  assert.equal(isFutureCardVersion(T + DAY, T * 1000), false);
  assert.equal(isFutureCardVersion(T + DAY + 1, T * 1000), true);
  assert.equal(isFutureCardVersion(4102444800, (CARD_VERSION_FLOOR - 1) * 1000), false);
  assert.equal(isFutureCardVersion(4102444800, NaN), false);
  assert.equal(isFutureCardVersion(6, T * 1000), false, 'a sender that still counts is never ahead');
});
