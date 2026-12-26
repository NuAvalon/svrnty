// src/lib/satellite/satellite-base-url.test.ts
// The /api/satellite env fence (Flint lane #2583, Archie #2588 (3)): a non-dev build never forwards to a dev satellite host.
// Run: npx tsx --test src/lib/satellite/satellite-base-url.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { NextRequest } from 'next/server';
import { DEFAULT_SATELLITE_URL, SatelliteEnvRefused, isDevBuild, satelliteBaseUrl } from './satellite-base-url';
import { isTrustPilotBuild } from '../claim-gates';

test('G1 a dev build (domain dev.*) gets whatever SATELLITE_URL says, dev hosts included', () => {
  assert.equal(satelliteBaseUrl({ SATELLITE_URL: 'http://dev-satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'dev.svrnty.is' }), 'http://dev-satellite:8100');
  assert.equal(satelliteBaseUrl({ NEXT_PUBLIC_SVRNTY_DOMAIN: 'dev.svrnty.is' }), DEFAULT_SATELLITE_URL);
  assert.equal(isDevBuild('DEV.svrnty.is'), true);
});

test('G2 NEG: a prod build REFUSES every host not on its allowlist: dev names, lookalikes, IP literals, strangers', () => {
  for (const url of ['http://dev-satellite:8100', 'http://dev-registration:8101', 'https://dev.svrnty.is', 'http://DEV-satellite:8100', 'http://dev:9',
    // Flint #2602 probes that passed the old denylist: a lookalike, a dev container's IP on the shared net, loopback v6
    'http://devsatellite:8100', 'http://172.18.0.9:8100', 'http://[::1]:8100', 'http://dev-outpost-satellite:8100', 'http://example.com']) {
    assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: url, NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), SatelliteEnvRefused, url);
  }
});

test('G3 an unset or unknown domain counts as prod (fail closed)', () => {
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'http://dev-satellite:8100' }), SatelliteEnvRefused);
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'http://dev-satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'id.example.com' }), SatelliteEnvRefused);
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'http://dev-satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'devsvrnty.is' }), SatelliteEnvRefused, '"dev." needs the dot');
  assert.equal(isDevBuild(undefined), false);
});

test('G4 a prod build forwards ONLY to its allowlist (the prod service names or SATELLITE_ALLOWED_HOSTS), and refuses a URL it cannot parse', () => {
  assert.equal(satelliteBaseUrl({ NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), 'http://registration:8101');
  assert.equal(satelliteBaseUrl({ SATELLITE_URL: 'http://satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), 'http://satellite:8100');
  for (const h of ['registration', 'satellite', 'outpost-registration', 'outpost-satellite']) {
    assert.equal(satelliteBaseUrl({ SATELLITE_URL: `http://${h}:8100`, NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), `http://${h}:8100`, h);
  }
  // a self-hoster names their own hosts; a listed IP literal is STILL refused (Archie #2607)
  assert.equal(satelliteBaseUrl({ SATELLITE_URL: 'https://sat.example.org', NEXT_PUBLIC_SVRNTY_DOMAIN: 'id.example.org', SATELLITE_ALLOWED_HOSTS: ' sat.example.org , other ' }), 'https://sat.example.org');
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'http://10.0.0.5:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is', SATELLITE_ALLOWED_HOSTS: '10.0.0.5' }), SatelliteEnvRefused);
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'ftp://satellite:21', NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), SatelliteEnvRefused, 'http(s) only');
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'dev-satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), SatelliteEnvRefused);
  assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'not a url', NEXT_PUBLIC_SVRNTY_DOMAIN: 'svrnty.is' }), SatelliteEnvRefused);
});

test('G5 NEG end to end: the real /bind route in a prod build with a dev SATELLITE_URL makes ZERO fetch calls and answers 502', async () => {
  const saved = { url: process.env.SATELLITE_URL, dom: process.env.NEXT_PUBLIC_SVRNTY_DOMAIN };
  const calls: string[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = (async (u: unknown) => {
    calls.push(String(u));
    return new Response('{}', { status: 200 });
  }) as typeof fetch;
  process.env.SATELLITE_URL = 'http://dev-satellite:8100';
  process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = 'svrnty.is';
  try {
    const { POST, GET } = await import('../../../app/api/satellite/bind/route');
    const body = JSON.stringify({ fingerprint: 'a'.repeat(64), sig_pubkey: 'b'.repeat(64), nonce: 'c'.repeat(32), epoch: 0, binding_sig: 'YmluZGluZ19zaWc=' });
    const post = await POST(new NextRequest('http://localhost/api/satellite/bind', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }));
    assert.equal(post.status, 502);
    const get = await GET(new NextRequest(`http://localhost/api/satellite/bind?fingerprint=${'a'.repeat(64)}`));
    assert.equal(get.status, 502);
    assert.deepEqual(calls, [], 'nothing forwarded: no fingerprint or signing key leaves the prod server');
    // control: the same route in a DEV build forwards
    process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = 'dev.svrnty.is';
    await POST(new NextRequest('http://localhost/api/satellite/bind', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }));
    assert.equal(calls.length, 1);
    assert.ok(String(calls.at(0)).startsWith('http://dev-satellite:8100/bind'));
  } finally {
    globalThis.fetch = orig;
    if (saved.url === undefined) delete process.env.SATELLITE_URL; else process.env.SATELLITE_URL = saved.url;
    if (saved.dom === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = saved.dom;
  }
});

test('G6 static: EVERY /api/satellite route takes its base URL from satelliteBaseUrl(), none reads SATELLITE_URL itself', () => {
  const root = new URL('../../../app/api/satellite/', import.meta.url).pathname;
  const files: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else if (e === 'route.ts') files.push(p);
    }
  };
  walk(root);
  assert.ok(files.length >= 7, `found ${files.length} routes`);
  for (const f of files) {
    const src = readFileSync(f, 'utf8');
    assert.doesNotMatch(src, /process\.env\.SATELLITE_URL/, f);
    if (/fetch\(/.test(src)) assert.match(src, /\$\{satelliteBaseUrl\(\)\}/, f);
  }
});

// PLANT: remove the refusal line from satelliteBaseUrl; the first block goes red. PLANT: refuse in every dev build; the second goes red.
test('G7 a TRUST PILOT build gets NO base URL whatever SATELLITE_URL says; a dev build without the exact opt-in, and every prod build, answer as before', () => {
  for (const domain of ['dev.svrnty.is', 'DEV.svrnty.is', 'dev.example.org']) {
    for (const url of [undefined, 'http://dev-satellite:8100', DEFAULT_SATELLITE_URL, 'http://satellite:8100']) {
      const env = { SATELLITE_URL: url, NEXT_PUBLIC_SVRNTY_DOMAIN: domain, SATELLITE_ALLOWED_HOSTS: 'dev-satellite' };
      assert.throws(() => satelliteBaseUrl({ ...env, NEXT_PUBLIC_TRUST_PILOT: 'true' }), SatelliteEnvRefused, `${domain} / ${String(url)}`);
      for (const pilot of [undefined, '', 'false', 'TRUE', '1', ' true']) {
        assert.equal(satelliteBaseUrl({ ...env, NEXT_PUBLIC_TRUST_PILOT: pilot }), url ?? DEFAULT_SATELLITE_URL, `opt-in ${JSON.stringify(pilot)} is not a pilot build`);
      }
    }
  }
  // prod: the opt-in changes neither the answer nor the refusal
  for (const pilot of [undefined, 'true']) {
    for (const domain of ['svrnty.is', undefined]) {
      assert.equal(satelliteBaseUrl({ NEXT_PUBLIC_SVRNTY_DOMAIN: domain, NEXT_PUBLIC_TRUST_PILOT: pilot }), DEFAULT_SATELLITE_URL);
      assert.throws(() => satelliteBaseUrl({ SATELLITE_URL: 'http://dev-satellite:8100', NEXT_PUBLIC_SVRNTY_DOMAIN: domain, NEXT_PUBLIC_TRUST_PILOT: pilot }), /host not on the allowlist/);
    }
  }
});

// PLANT: compare the opt-in loosely here (any truthy string), or drop NEXT_PUBLIC_TRUST_PILOT from the default env parameter; the two sides disagree.
test('G8 read from the real environment, the refusal is EXACTLY isTrustPilotBuild(): the server and the client gate agree about what a pilot build is', () => {
  const saved = { url: process.env.SATELLITE_URL, dom: process.env.NEXT_PUBLIC_SVRNTY_DOMAIN, pilot: process.env.NEXT_PUBLIC_TRUST_PILOT };
  const set = (k: string, v: string | undefined) => { if (v === undefined) delete process.env[k]; else process.env[k] = v; };
  let refusals = 0;
  try {
    set('SATELLITE_URL', undefined); // the default host is on every build's allowlist, so only the pilot can refuse
    for (const domain of [undefined, '', 'svrnty.is', 'dev.svrnty.is', 'DEV.svrnty.is', 'dev.', 'devsvrnty.is', 'id.example.com']) {
      for (const pilot of [undefined, '', 'true', 'TRUE', '1', 'false', ' true']) {
        set('NEXT_PUBLIC_SVRNTY_DOMAIN', domain);
        set('NEXT_PUBLIC_TRUST_PILOT', pilot);
        let refused = false;
        try { satelliteBaseUrl(); } catch (e) { assert.ok(e instanceof SatelliteEnvRefused); refused = true; }
        assert.equal(refused, isTrustPilotBuild(), `domain=${JSON.stringify(domain)} pilot=${JSON.stringify(pilot)}`);
        if (refused) refusals++;
      }
    }
  } finally {
    set('SATELLITE_URL', saved.url);
    set('NEXT_PUBLIC_SVRNTY_DOMAIN', saved.dom);
    set('NEXT_PUBLIC_TRUST_PILOT', saved.pilot);
  }
  assert.equal(refusals, 3, 'the three dev domains of the grid with the exact opt-in');
});

// isDevBuild has no list of domains: ONE prefix, "dev.", decides. The proxy fence, the old road, the beacon wire and the pilot build all rest on it, and a grid of
// sample domains cannot see one more domain let in beside the prefix, so the whole function is compared.
// PLANT: add `|| domain === 'pilot.example.org'` to isDevBuild; this goes red.
test('static: isDevBuild accepts exactly the domains that start with "dev." (any letter case) and has no second way in', () => {
  const src = readFileSync(new URL('./satellite-base-url.ts', import.meta.url), 'utf8');
  const start = src.indexOf('export function isDevBuild(');
  const end = src.indexOf('\n}\n', start);
  assert.ok(start >= 0 && end > start, 'the function is found, from its signature line to its closing brace');
  assert.equal(
    src.slice(start, end + 2).replace(/\s+/g, ' '),
    "export function isDevBuild(domain: string | undefined): boolean { return typeof domain === 'string' && domain.toLowerCase().startsWith('dev.'); }",
  );
});

const ROUTES = ['allowed/[...path]', 'bind', 'onion', 'register', 'route/[route_id]', 'slug/[name]/claim', 'trust/psi/[...path]'];

test('G9 static: the route files under app/api/satellite are exactly the seven pinned below (a new one must be added to the list)', () => {
  const root = new URL('../../../app/api/satellite/', import.meta.url).pathname;
  const found = readdirSync(root, { recursive: true }).map(String).filter((p) => /(^|\/)route\.(ts|tsx|js)$/.test(p)).map((p) => p.replace(/\/route\.\w+$/, ''));
  assert.deepEqual(found.sort(), [...ROUTES].sort());
});

// PLANT: give one route's fetch a literal host, or its own copy of satelliteBaseUrl, or an env argument; that route's test goes red.
for (const r of ROUTES) {
  test(`G9 static: ${r} gets its base ONLY from satelliteBaseUrl(), so the pilot refusal reaches every request it makes`, () => {
    const src = readFileSync(new URL(`../../../app/api/satellite/${r}/route.ts`, import.meta.url), 'utf8');
    const code = src.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.match(code, /^import \{ satelliteBaseUrl \} from '@\/lib\/satellite\/satellite-base-url';$/m, 'the shared function, not a copy');
    assert.doesNotMatch(code, /process\.env/, 'the route reads no environment itself');
    assert.doesNotMatch(code, /https?:\/\//, 'and names no host');
    assert.doesNotMatch(code, /satelliteBaseUrl\([^)]/, 'it is called with its default environment, never with one the route made up');
    // every request starts with that base: in the call itself, or in the one `url` const built from it (trust/psi)
    const BASE = '`${satelliteBaseUrl()}/';
    const targets = [...code.matchAll(/\bfetch\(\s*(\S+)/g)].map((m) => m[1]);
    assert.ok(targets.length >= 1, 'the route makes a request');
    for (const t of targets) {
      if (t !== 'url,') { assert.ok(t.startsWith(BASE), t); continue; }
      const built = [...code.matchAll(/\burl\s*=\s*(\S+)/g)].map((m) => m[1]);
      assert.equal(built.length, 1, 'url is built once');
      assert.ok(built[0].startsWith(BASE), built[0]);
    }
  });
}
