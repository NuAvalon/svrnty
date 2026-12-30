// src/lib/relay/carrier-pace.test.ts: the carrier's pace fits the relay as it ships.
// Run: npx tsx --test src/lib/relay/carrier-pace.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CARRIER_PACE } from './carrier-pace';
import { RELAY_ENVELOPE_HOLD_MS } from './relay-hold';
import { CARRIER_SMALL_SEALED_MAX, carrierMinBytesPerWindow, carrierSmallBody } from '../carrier/carrier-binding';
import { createCarrierTransport } from '../carrier/carrier-transport';

for (const k of Object.keys(process.env)) if (k.startsWith('RELAY_')) delete process.env[k]; // the relay's own defaults, not this machine's

test('CP1 the pace is 80 % of the relay\'s defaults, in the relay\'s own window, and the hold is the relay\'s', async () => {
  const { mailboxConfig } = await import('./mailbox-config');
  const relay = mailboxConfig();
  assert.equal(CARRIER_PACE.maxPerWindow, relay.rateLimitMax * 0.8);
  assert.equal(CARRIER_PACE.maxBytesPerWindow, relay.rateLimitBytes * 0.8);
  assert.equal(CARRIER_PACE.windowMs, relay.rateLimitWindowMs);
  assert.equal(CARRIER_PACE.holdMs, RELAY_ENVELOPE_HOLD_MS);
});

test('CP2 the largest letter and the reserve fit in one window, and the transport accepts the numbers', () => {
  assert.ok(CARRIER_PACE.maxBytesPerWindow >= carrierMinBytesPerWindow(CARRIER_PACE.smallReserveCells));
  assert.ok(CARRIER_PACE.callBudgetMs > CARRIER_PACE.postTimeoutMs, 'one slow request does not use up the call');
  assert.doesNotThrow(() => createCarrierTransport({
    ...CARRIER_PACE, smallSealedMax: CARRIER_SMALL_SEALED_MAX, smallBodyMaxBytes: carrierSmallBody(), routeFor: () => ({ route: 'hold' }), isLatched: async () => false,
    sealForBox: () => new Uint8Array(), fetch: async () => ({ status: 200 }), relayBase: '', now: () => 0, count: () => {}, storedSize: (n) => n,
  }));
});
