// src/lib/claim-gates.test.ts
//
// GUARDS the claim gates: any capability NOT yet wired must read false. If a wiring PR flips a gate to
// true, it MUST update the matching assertion here — that is the copy⇔reality lockstep. A gate flipped
// AHEAD of its wire (a dishonest "protected"/"live" claim) turns this suite RED. Mirrors
// components/biometric/biometric-seam.test.ts ("seam is not live until Flint wires PRF").
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { isPQEncapLive, isPQSignLive, isPQWireLive, isBiometricSeamLive, isPSIDiscoveryLive, isPiece2MutualBlockLive, isMutualTrustWireLive, isRelayMigrateLive, isLensDeliveryLive, isPassExchangeLive, isBeaconWireLive, isTrustLinesLive, isTrustDiscoveryLive, isTrustConfirmLive, isTrustPilotBuild } from './claim-gates';

/** Runs fn with the build domain (NEXT_PUBLIC_SVRNTY_DOMAIN) set to `value`, or unset when undefined. */
function withPsiEnv(value: string | undefined, fn: () => void): void {
  const prev = process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  if (value === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = value;
  try {
    fn();
  } finally {
    if (prev === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
    else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = prev;
  }
}

describe('claim-gates — honest until wired (flip WITH the wire, never ahead)', () => {
  it('isPQEncapLive is false until hybridEncapsulate has a real caller (classical seal today)', () => {
    assert.equal(isPQEncapLive(), false);
  });

  it('isPQSignLive is false until buildSignedIdentityCard threads the PQ secret (classical-signed today)', () => {
    assert.equal(isPQSignLive(), false);
  });

  it('isPQWireLive (PSI-discovery transport PQ) tracks isPSIDiscoveryLive; decoupled from the messaging encap/sign gates', () => {
    // The discovery /initiate wire is PQ by construction (apex-proven); the CLAIM lights WITH discovery, per BUILD (a dev.* domain).
    // A build without the flag (prod) is dark: neither gate is true. Both move together (one flag); encap/sign stay false (decoupled).
    withPsiEnv(undefined, () => {
      assert.equal(isPQWireLive(), false);
      assert.equal(isPQWireLive(), isPSIDiscoveryLive());
    });
    withPsiEnv('dev.svrnty.is', () => {
      assert.equal(isPQWireLive(), true);
      assert.equal(isPQWireLive(), isPSIDiscoveryLive());
    });
  });

  it('isBiometricSeamLive is re-exported and false until the WebAuthn/PRF seam is wired', () => {
    assert.equal(isBiometricSeamLive(), false);
  });

  it('isPSIDiscoveryLive is per BUILD: live only in a DEV build (domain "dev.*"); an unset domain is prod = dark (prod has no satellite pin) — direct-block-only scope', () => {
    withPsiEnv(undefined, () => assert.equal(isPSIDiscoveryLive(), false, 'unset domain = prod = PSI off (Archie #2601)'));
    withPsiEnv('dev.svrnty.is', () => assert.equal(isPSIDiscoveryLive(), true));
    withPsiEnv('svrnty.is', () => assert.equal(isPSIDiscoveryLive(), false));
    withPsiEnv('example.com', () => assert.equal(isPSIDiscoveryLive(), false, 'a self-hoster has no pin either'));
    withPsiEnv('', () => assert.equal(isPSIDiscoveryLive(), false));
  });

  it('isPiece2MutualBlockLive is FALSE until emit/receive transport + §F3 churn-matrix land (spine mechanism built but inert — transitive block not yet live)', () => {
    assert.equal(isPiece2MutualBlockLive(), false);
  });

  it('LOCKSTEP: while isPiece2MutualBlockLive() is false, nothing outside affirm-sync.ts names the emitter runner, and the flag lists the G8 setting as a flip precondition (the screen that says "not live" reads this same flag)', () => {
    const code = (t: string): string => t.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    const walk = (dir: string, out: string[] = []): string[] => {
      for (const n of readdirSync(dir)) {
        const p = join(dir, n);
        if (statSync(p).isDirectory()) { if (n !== 'node_modules' && n !== '.next') walk(p, out); continue; }
        if (/\.(ts|tsx)$/.test(n) && !/\.test\.(ts|tsx)$/.test(n) && !/\.d\.ts$/.test(n)) out.push(p);
      }
      return out;
    };
    const namers = ['app', 'src'].flatMap((r) => walk(join(process.cwd(), r))).filter((f) => /\bstartAffirmSync\b/.test(code(readFileSync(f, 'utf8')))).map((f) => f.slice(process.cwd().length + 1));
    if (!isPiece2MutualBlockLive()) assert.deepEqual(namers, ['src/lib/sync/affirm-sync.ts'], 'the emitter cannot be wired live without flipping the flag that changes the words');
    const gates = readFileSync(join(process.cwd(), 'src', 'lib', 'claim-gates.ts'), 'utf8');
    assert.ok(gates.includes('G8 (#872) merged: a restored person can become visible again'), 'the flip preconditions name the G8 setting');
    assert.ok(gates.includes('registerPiece2GenesisInit() is called once from the app bootstrap, so a new identity starts with an explicit empty record'), 'and the genesis record');
  });

  it('TrustMap empty-state trust copy is the honest "coming" sentence ONLY: no mutual sentence, no gate import (G-6 lockstep, Flint lane:svrnty #136 / Hypatia #924)', () => {
    // #593 removed the affirm wire and the B merge kept exactly one empty-state panel, so the dormant gated ternary (whose true arm, "Trust is mutual,
    // after you make sure it's them.", was a G-6 overclaim one flag-flip from rendering) is GONE. Static check on the source: the honest sentence
    // appears exactly once, the mutual sentence zero times, and TrustMap does not import the gate. When PSI (#588) adds a gated arm, it gets a NEW
    // lockstep test here; do not loosen this one.
    const src = readFileSync(join(__dirname, '../components/TrustMap.tsx'), 'utf8');
    // JSX source form: the apostrophe is the &apos; entity in the file (it renders as ').
    assert.equal(src.split('Make sure it&apos;s them before you trust. Mutual confirmation is coming.').length - 1, 1,
      'the honest "coming" sentence appears exactly once');
    assert.equal(src.split('Trust is mutual').length - 1, 0, "no 'Trust is mutual' string anywhere in TrustMap.tsx");
    assert.doesNotMatch(src, /isMutualTrustWireLive/, 'TrustMap.tsx must not reference the mutual-wire gate until #588 adds a gated arm with its own lockstep test');
  });

  it('isMutualTrustWireLive is FALSE until the FE deposit-hook + the two-seat e2e land (crypto built both sides, consume wired, but no FE deposit path yet — flip WITH the e2e-green proof)', () => {
    assert.equal(isMutualTrustWireLive(), false);
  });

  it('isLensDeliveryLive is FALSE until the lenses-v1.3 wiring + two-identity browser run land (flag-off draft)', () => {
    assert.equal(isLensDeliveryLive(), false);
  });

  it('isPassExchangeLive is FALSE until M2, M3 and the two-device M5 run land: the joiner makes no set before then', () => {
    assert.equal(isPassExchangeLive(), false);
  });
  it('isRelayMigrateLive is FALSE until migrateRelay + config override + card re-sign are wired', () => {
    assert.equal(isRelayMigrateLive(), false);
  });

  it('isTrustLinesLive is FALSE until the roll clock, receive seam, allowed-sender read and trust map wiring land with a two-identity browser run', () => {
    assert.equal(isTrustLinesLive(), false);
  });
});

/** Runs fn with the build domain and the beacon opt-in set to the given values (undefined = unset), restoring both afterwards. */
function withBeaconEnv(domain: string | undefined, flag: string | undefined, fn: () => void): void {
  const prevD = process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  const prevF = process.env.NEXT_PUBLIC_BEACON_LIVE;
  if (domain === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = domain;
  if (flag === undefined) delete process.env.NEXT_PUBLIC_BEACON_LIVE; else process.env.NEXT_PUBLIC_BEACON_LIVE = flag;
  try {
    fn();
  } finally {
    if (prevD === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = prevD;
    if (prevF === undefined) delete process.env.NEXT_PUBLIC_BEACON_LIVE; else process.env.NEXT_PUBLIC_BEACON_LIVE = prevF;
  }
}

describe('claim-gates — #822 (a) the beacon trust wire: dev build AND explicit opt-in, dark otherwise', () => {
  it('is live ONLY in a dev build with NEXT_PUBLIC_BEACON_LIVE === "true"', () => {
    withBeaconEnv('dev.svrnty.is', 'true', () => assert.equal(isBeaconWireLive(), true));
  });

  it('a dev build WITHOUT the opt-in is dark: unset, "false", "TRUE", "1", "yes", empty', () => {
    for (const flag of [undefined, 'false', 'TRUE', 'True', '1', 'yes', '', ' true', 'true ']) {
      withBeaconEnv('dev.svrnty.is', flag, () => assert.equal(isBeaconWireLive(), false, `flag ${JSON.stringify(flag)} must not turn it on`));
    }
  });

  it('the opt-in WITHOUT a dev build is dark: prod, a self-hoster, an unset or empty domain all fail closed', () => {
    for (const domain of [undefined, '', 'svrnty.is', 'example.com', 'devsvrnty.is', 'notdev.svrnty.is']) {
      withBeaconEnv(domain, 'true', () => assert.equal(isBeaconWireLive(), false, `domain ${JSON.stringify(domain)} must stay dark even with the opt-in`));
    }
  });

  it('uses the SAME dev predicate as the PSI gate, so the two cannot disagree about what a dev build is', () => {
    for (const domain of [undefined, '', 'dev.svrnty.is', 'svrnty.is', 'example.com', 'dev.example.org']) {
      withBeaconEnv(domain, 'true', () => assert.equal(isBeaconWireLive(), isPSIDiscoveryLive(), `domain ${JSON.stringify(domain)}`));
    }
  });

  it('turning it on does NOT turn on the mutual-trust copy switch or the other dark gates', () => {
    withBeaconEnv('dev.svrnty.is', 'true', () => {
      assert.equal(isBeaconWireLive(), true);
      assert.equal(isMutualTrustWireLive(), false, 'the copy switch stays false: it needs reviewed evidence, not an env var');
      assert.equal(isPiece2MutualBlockLive(), false);
      assert.equal(isLensDeliveryLive(), false);
    });
  });

  it('[static] reads NEXT_PUBLIC_BEACON_LIVE as a plain process.env reference (Next inlines only that form) and no other env name', () => {
    const src = readFileSync(join(process.cwd(), 'src/lib/claim-gates.ts'), 'utf8');
    const start = src.indexOf('export function isBeaconWireLive');
    const body = src.slice(start, src.indexOf('\n}\n', start));
    assert.match(body, /process\.env\.NEXT_PUBLIC_BEACON_LIVE\s*===\s*'true'/);
    assert.match(body, /isDevBuild\(process\.env\.NEXT_PUBLIC_SVRNTY_DOMAIN\)/);
    assert.doesNotMatch(body, /process\.env\[/, 'a computed env lookup is not inlined at build time');
    assert.equal((body.match(/process\.env/g) ?? []).length, 2, 'exactly the two env reads, nothing else decides this gate');
  });
});

/** Runs fn with the build domain and the trust pilot opt-in set to the given values (undefined = unset), restoring both afterwards. */
function withPilotEnv(domain: string | undefined, pilot: string | undefined, fn: () => void): void {
  const prevD = process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  const prevP = process.env.NEXT_PUBLIC_TRUST_PILOT;
  if (domain === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = domain;
  if (pilot === undefined) delete process.env.NEXT_PUBLIC_TRUST_PILOT; else process.env.NEXT_PUBLIC_TRUST_PILOT = pilot;
  try {
    fn();
  } finally {
    if (prevD === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = prevD;
    if (prevP === undefined) delete process.env.NEXT_PUBLIC_TRUST_PILOT; else process.env.NEXT_PUBLIC_TRUST_PILOT = prevP;
  }
}

const PILOT_SWITCHES: ReadonlyArray<readonly [string, () => boolean]> = [
  ['isTrustDiscoveryLive', isTrustDiscoveryLive],
  ['isTrustConfirmLive', isTrustConfirmLive],
  ['isTrustPilotBuild', isTrustPilotBuild],
];
const NOT_EXACTLY_TRUE = [undefined, 'false', 'TRUE', 'True', '1', 'yes', 'on', '', ' true', 'true ', 'true\n', 'truthy'];
const NOT_A_DEV_BUILD = [undefined, '', 'svrnty.is', 'example.com', 'devsvrnty.is', 'notdev.svrnty.is', 'dev'];

describe('claim-gates — the mutual Trust pilot: dev build AND explicit opt-in, dark otherwise', () => {
  it('isTrustDiscoveryLive and isTrustConfirmLive are FALSE with the opt-in unset, in a dev build and in every other build', () => {
    for (const domain of ['dev.svrnty.is', ...NOT_A_DEV_BUILD]) {
      withPilotEnv(domain, undefined, () => {
        for (const [name, gate] of PILOT_SWITCHES) assert.equal(gate(), false, `${name} with domain ${JSON.stringify(domain)} and no opt-in`);
      });
    }
  });

  it('they are live ONLY in a dev build with NEXT_PUBLIC_TRUST_PILOT === "true"', () => {
    withPilotEnv('dev.svrnty.is', 'true', () => {
      for (const [name, gate] of PILOT_SWITCHES) assert.equal(gate(), true, name);
    });
  });

  it('a dev build WITHOUT the exact opt-in is dark: unset, "false", "TRUE", "1", "yes", empty, padded, any other truthy string', () => {
    for (const pilot of NOT_EXACTLY_TRUE) {
      withPilotEnv('dev.svrnty.is', pilot, () => {
        for (const [name, gate] of PILOT_SWITCHES) assert.equal(gate(), false, `${name}: opt-in ${JSON.stringify(pilot)} must not turn it on`);
      });
    }
  });

  it('the opt-in WITHOUT a dev build is dark: prod, a self-hoster, an unset or empty domain all fail closed', () => {
    for (const domain of NOT_A_DEV_BUILD) {
      withPilotEnv(domain, 'true', () => {
        for (const [name, gate] of PILOT_SWITCHES) assert.equal(gate(), false, `${name}: domain ${JSON.stringify(domain)} must stay dark even with the opt-in`);
      });
    }
  });

  it('ONE value feeds both switches: discovery, confirm and the pilot build agree for every domain and opt-in', () => {
    for (const domain of ['dev.svrnty.is', 'dev.example.org', ...NOT_A_DEV_BUILD]) {
      for (const pilot of ['true', ...NOT_EXACTLY_TRUE]) {
        withPilotEnv(domain, pilot, () => {
          assert.equal(isTrustDiscoveryLive(), isTrustPilotBuild(), `discovery, ${JSON.stringify(domain)} / ${JSON.stringify(pilot)}`);
          assert.equal(isTrustConfirmLive(), isTrustPilotBuild(), `confirm, ${JSON.stringify(domain)} / ${JSON.stringify(pilot)}`);
        });
      }
    }
  });

  it('THE OLD ROAD IS OFF in a pilot build: isPSIDiscoveryLive and isPQWireLive are false there, and unchanged in a dev build without the opt-in', () => {
    withPilotEnv('dev.svrnty.is', 'true', () => {
      assert.equal(isTrustPilotBuild(), true);
      assert.equal(isPSIDiscoveryLive(), false, 'the old discovery road is off wherever the pilot is on');
      assert.equal(isPQWireLive(), false, 'and its claim follows it');
    });
    for (const pilot of NOT_EXACTLY_TRUE) {
      withPilotEnv('dev.svrnty.is', pilot, () => {
        assert.equal(isPSIDiscoveryLive(), true, `a dev build with opt-in ${JSON.stringify(pilot)} keeps the old road as today`);
        assert.equal(isPQWireLive(), true);
      });
    }
    for (const domain of NOT_A_DEV_BUILD) {
      for (const pilot of [undefined, 'true']) withPilotEnv(domain, pilot, () => assert.equal(isPSIDiscoveryLive(), false, `not a dev build: dark either way (${JSON.stringify(domain)})`));
    }
  });

  it('the two roads are never on together: no domain and no opt-in value makes isPSIDiscoveryLive and the pilot build both true', () => {
    for (const domain of ['dev.svrnty.is', 'dev.example.org', 'DEV.svrnty.is', ...NOT_A_DEV_BUILD]) {
      for (const pilot of ['true', ...NOT_EXACTLY_TRUE]) {
        withPilotEnv(domain, pilot, () => assert.equal(isPSIDiscoveryLive() && isTrustPilotBuild(), false, `${JSON.stringify(domain)} / ${JSON.stringify(pilot)}`));
      }
    }
  });

  it('turning it on does NOT turn on the mutual-trust copy switch, the beacon wire or the other dark gates', () => {
    withPilotEnv('dev.svrnty.is', 'true', () => {
      assert.equal(isTrustPilotBuild(), true);
      assert.equal(isMutualTrustWireLive(), false, 'the copy switch stays false: it needs reviewed evidence, not an env var');
      assert.equal(isBeaconWireLive(), false, 'the beacon wire has its own opt-in');
      assert.equal(isPiece2MutualBlockLive(), false);
      assert.equal(isLensDeliveryLive(), false);
      assert.equal(isPassExchangeLive(), false);
      assert.equal(isTrustLinesLive(), false);
    });
  });

  // PLANT: drop `&& !isTrustPilotBuild()` from isBeaconWireLive; the first block goes red. The second block is the other side: over-blocking goes red there.
  it('THE BEACON WIRE IS OFF in a pilot build even with its own opt-in set, and unchanged in a dev build without the pilot opt-in', () => {
    for (const domain of ['dev.svrnty.is', 'dev.example.org', 'DEV.svrnty.is']) {
      withPilotEnv(domain, 'true', () => withBeaconEnv(domain, 'true', () => {
        assert.equal(isTrustPilotBuild(), true, `${domain}: both opt-ins set, this is a pilot build`);
        assert.equal(isBeaconWireLive(), false, `${domain}: and the old beacon wire stays off in it`);
      }));
    }
    for (const pilot of NOT_EXACTLY_TRUE) {
      withPilotEnv('dev.svrnty.is', pilot, () => {
        withBeaconEnv('dev.svrnty.is', 'true', () => assert.equal(isBeaconWireLive(), true, `pilot opt-in ${JSON.stringify(pilot)}: the beacon opt-in works as today`));
        withBeaconEnv('dev.svrnty.is', undefined, () => assert.equal(isBeaconWireLive(), false, `pilot opt-in ${JSON.stringify(pilot)}: dark without the beacon opt-in, as today`));
      });
    }
  });

  it('[static] ONE env read: isTrustPilotBuild reads NEXT_PUBLIC_TRUST_PILOT as a plain process.env reference compared to the string true, the two switches return exactly it, and no other function reads that name', () => {
    const src = readFileSync(join(process.cwd(), 'src/lib/claim-gates.ts'), 'utf8');
    const bodyOf = (name: string): string => {
      const start = src.indexOf(`export function ${name}`);
      assert.ok(start >= 0, `${name} is exported`);
      return src.slice(start, src.indexOf('\n}\n', start));
    };
    const pilot = bodyOf('isTrustPilotBuild');
    assert.match(pilot, /process\.env\.NEXT_PUBLIC_TRUST_PILOT\s*===\s*'true'/);
    assert.match(pilot, /isDevBuild\(process\.env\.NEXT_PUBLIC_SVRNTY_DOMAIN\)\s*&&/);
    assert.doesNotMatch(pilot, /process\.env\[/, 'a computed env lookup is not inlined at build time');
    assert.equal((pilot.match(/process\.env/g) ?? []).length, 2, 'exactly the two env reads, nothing else decides the pilot build');
    for (const name of ['isTrustDiscoveryLive', 'isTrustConfirmLive']) {
      assert.match(bodyOf(name), /^export function \w+\(\): boolean \{\s*return isTrustPilotBuild\(\);$/, `${name} is exactly the pilot build`);
    }
    const code = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.equal((code.match(/NEXT_PUBLIC_TRUST_PILOT/g) ?? []).length, 1, 'one read of the opt-in in the whole file');
    assert.match(bodyOf('isPSIDiscoveryLive'), /return isDevBuild\(process\.env\.NEXT_PUBLIC_SVRNTY_DOMAIN\) && !isTrustPilotBuild\(\);$/, 'the old road reads the pilot build, negated');
  });

  // The test above looks for the two terms, so a third one beside them (a host name, a query string, a stored value) would pass it. This one compares everything.
  // PLANT: add `|| location.hostname === '...'` or any other term, either way round; this goes red.
  it('[static] the WHOLE body of isTrustPilotBuild is the two terms and nothing else', () => {
    const src = readFileSync(join(process.cwd(), 'src/lib/claim-gates.ts'), 'utf8');
    const start = src.indexOf('export function isTrustPilotBuild(');
    const end = src.indexOf('\n}\n', start);
    assert.ok(start >= 0 && end > start, 'the function is found, from its signature line to its closing brace');
    assert.equal(
      src.slice(start, end + 2).replace(/\s+/g, ' '),
      "export function isTrustPilotBuild(): boolean { return isDevBuild(process.env.NEXT_PUBLIC_SVRNTY_DOMAIN) && process.env.NEXT_PUBLIC_TRUST_PILOT === 'true'; }",
      'nothing but the dev build and the exact opt-in may decide what a pilot build is',
    );
  });
});
