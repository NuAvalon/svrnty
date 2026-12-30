// src/lib/trust/know-live.test.ts: Know's one switch. Off in every shipped app, on only in a test build, and never one half without the other.
// Run: npx tsx --test src/lib/trust/know-live.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { isKnowLive, knowTestBuildFlag } from './know-live';
import { isKnowLinesLive, isPassExchangeLive, isTrustLinesLive } from '../claim-gates';
import { isMailboxV2Live } from '../sync/mailbox-v2-transport';
import { TEST_BUILD_EPOCH_MS, liveGate, pollGate, sendGate } from '../sync/live-gate';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold';

const REPO = join(__dirname, '..', '..', '..');
const DOMAINS: Array<string | undefined> = [undefined, '', 'svrnty.is', 'dev.svrnty.is', 'DEV.svrnty.is', 'devx.svrnty.is', 'prod.dev.svrnty.is', 'relay.svrnty.is'];
const OPT_INS: Array<string | undefined> = [undefined, '', 'true', 'TRUE', '1', 'false', ' true'];

/** Runs fn with the inlined value set (undefined = unset), as a build would have fixed it. */
function withBuild<T>(value: string | undefined, fn: () => T): T {
  const before = process.env.NEXT_PUBLIC_KNOW_TEST_BUILD;
  const set = (v: string | undefined) => { if (v === undefined) delete process.env.NEXT_PUBLIC_KNOW_TEST_BUILD; else process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = v; };
  set(value);
  try { return fn(); } finally { set(before); }
}
const halves = () => [isMailboxV2Live(), isPassExchangeLive(), isKnowLinesLive()];

test('KL1 as shipped: every part of Know is off, and there is no gate', () => {
  assert.equal(isKnowLive(), false);
  assert.deepEqual(halves(), [false, false, false]);
  assert.equal(liveGate(), undefined);
  assert.equal(liveGate(true), undefined, 'Know on for people without a decided epoch: still no gate, never the test build\'s number');
  assert.deepEqual([sendGate(), pollGate()], [{}, {}], 'the calls are today\'s calls');
});

test('KL2 a build turns it on only with a dev domain AND the exact opt-in', () => {
  const on: string[] = [];
  for (const d of DOMAINS) for (const o of OPT_INS) {
    const flag = knowTestBuildFlag({ NEXT_PUBLIC_SVRNTY_DOMAIN: d, NEXT_PUBLIC_KNOW_TEST: o });
    assert.ok(flag === 'true' || flag === '', `${String(d)}/${String(o)}`);
    if (flag === 'true') on.push(`${String(d)}/${String(o)}`);
  }
  assert.deepEqual(on, ['dev.svrnty.is/true', 'DEV.svrnty.is/true']);
  assert.equal(knowTestBuildFlag({ NEXT_PUBLIC_SVRNTY_DOMAIN: 'dev.svrnty.is', NEXT_PUBLIC_BEACON_LIVE: 'true' }), '', 'the beacon\'s opt-in is not this one');
});

test('KL3 the parts always agree, and only the exact inlined value counts', () => {
  for (const v of [undefined, '', 'true', 'TRUE', '1', 'false']) {
    withBuild(v, () => {
      const on = v === 'true';
      assert.equal(isKnowLive(), on, String(v));
      assert.deepEqual(halves(), [on, on, on], String(v));
      assert.equal(liveGate() !== undefined, on, `${String(v)}: the gate`);
    });
  }
});

test('KL4 a test build has its own epoch and the relay\'s letter life; Trust lines stay off', () => {
  withBuild('true', () => {
    assert.deepEqual(liveGate(), { epochMs: TEST_BUILD_EPOCH_MS, envelopeTtlMs: RELAY_ENVELOPE_HOLD_MS });
    assert.equal(isTrustLinesLive(), false);
  });
});

test('KL5 [static] next.config.ts always defines the value, from the same function; the raw opt-in and the inlined value are read in one file', () => {
  const config = readFileSync(join(REPO, 'next.config.ts'), 'utf8');
  assert.match(config, /import \{ knowTestBuildFlag \} from '\.\/src\/lib\/trust\/know-live';/);
  assert.match(config, /\n    NEXT_PUBLIC_KNOW_TEST_BUILD: knowTestBuildFlag\(process\.env\),\n/);
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) { if (n !== 'node_modules' && n !== '.next') walk(p); }
      else if (/\.(ts|tsx|js|mjs)$/.test(n) && !/\.test\.(ts|tsx|js|mjs)$/.test(n)) files.push(p);
    }
  };
  walk(join(REPO, 'src')); walk(join(REPO, 'app'));
  assert.ok(files.length > 300, 'control: the walk sees the app');
  const readers = files.filter((f) => /NEXT_PUBLIC_KNOW_TEST/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  assert.deepEqual(readers, ['src/lib/trust/know-live.ts']);
});
