// src/lib/sync/trust-pilot-old-road-off.test.ts
// A TRUST PILOT BUILD (a dev build with NEXT_PUBLIC_TRUST_PILOT === 'true') keeps the OLD discovery road off. That road names people to a server: the
// allowed-senders row (POST / DELETE / GET under /api/satellite/allowed/), the bind, and the discovery sync (/api/satellite/trust/psi/). In a pilot build
// none of it may leave the device, whatever the owner taps.
//
// What is driven here, each with the pilot build ON (zero requests) and again in a plain dev build (today's requests, unchanged: the control that proves the
// fakes see the traffic):
//   - a Trust tap, a take-back (untrust) and a break, through the trust chokepoint (applyTrustTransition) with the REAL reconcile hook behind it;
//   - a Block, an Unblock and a Remove, as the screens make them: the hook call built from the stored record;
//   - a visibility change, both ways, through setContactVisibility with the REAL hook behind it;
//   - the revoke tick the Contacts screen fires when it opens, the discovery start, and the sync loop itself;
//   - the SERVER's half: every handler of the seven /api/satellite proxy routes, called as an older tab would call it.
// NO test here passes a `gate`: every call takes the hook's and the start's DEFAULT gate, which is what a build decides. Only the identity key, the owner's
// book and fetch are fakes (the fake relay keeps a list, as in reconcile-allowed-hook.test.ts), and the GLOBAL fetch is a recorder too, so a request that
// does not go through the injected fetch is seen as well.
// Run: npx tsx --test src/lib/sync/trust-pilot-old-road-off.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey } from 'openpgp';
import { NextRequest } from 'next/server';
import { reconcileAllowedOnConsentChange, reconcileAllowedOnRemove, runAllowedRevokeTick, type ReconcileAllowedHookArgs } from './reconcile-allowed-hook';
import { resetRevokeState, type AllowedRevokeDeps } from './allowed-revoke';
import { resetLastListRead } from './last-list-read';
import type { PeerConsent } from './allowed-sync';
import { startPsiDiscovery } from './psi-discovery-start';
import { startKnowLayerSync, type KnowOverlayStore, type SyncMutualTrustFn } from './know-layer-sync';
import { applyTrustTransition, type TrustTransitionDeps } from '../trust/apply-trust-transition';
import { setContactVisibility, type SetContactVisibilityDeps } from '../contacts/set-contact-visibility';
import { consentFromRecord } from '../contacts/share-settings-patch';
import { blockPatch } from '../contacts/metadata-patches';
import { isPSIDiscoveryLive, isTrustPilotBuild } from '../claim-gates';
import * as allowedRoute from '../../../app/api/satellite/allowed/[...path]/route';
import * as bindRoute from '../../../app/api/satellite/bind/route';
import * as onionRoute from '../../../app/api/satellite/onion/route';
import * as registerRoute from '../../../app/api/satellite/register/route';
import * as routeIdRoute from '../../../app/api/satellite/route/[route_id]/route';
import * as slugClaimRoute from '../../../app/api/satellite/slug/[name]/claim/route';
import * as psiRoute from '../../../app/api/satellite/trust/psi/[...path]/route';

const OLD_ROAD = '/api/satellite/';
const passphrase = 'pilot-old-road-test-pass';
const ownerFp = 'ab'.repeat(32);
const peerFp = 'cd'.repeat(32);
const CONTACT_ID = 'c_peer';

let privateKey: string;

before(async () => {
  const generated = await generateKey({
    type: 'ecc',
    // openpgp runtime accepts 'ed25519'; the bundled .d.ts only names 'ed25519Legacy' (the same cast as reconcile-allowed-hook.test.ts).
    curve: 'ed25519' as 'ed25519Legacy',
    userIDs: [{ name: 'Pilot', email: 'pilot@example.test' }],
    passphrase,
    format: 'armored',
  });
  privateKey = generated.privateKey;
});

// ── the two builds ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

type Build = { name: string; domain: string | undefined; pilot: string | undefined };
const PILOT: Build = { name: 'pilot build', domain: 'dev.svrnty.is', pilot: 'true' };
const DEV: Build = { name: 'dev build, no pilot', domain: 'dev.svrnty.is', pilot: undefined };

/** Runs fn with the build domain and the pilot opt-in set as `b` says (undefined = unset), restoring both when fn has SETTLED. */
async function inBuild<T>(b: Build, fn: () => Promise<T>): Promise<T> {
  const prevD = process.env.NEXT_PUBLIC_SVRNTY_DOMAIN;
  const prevP = process.env.NEXT_PUBLIC_TRUST_PILOT;
  if (b.domain === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = b.domain;
  if (b.pilot === undefined) delete process.env.NEXT_PUBLIC_TRUST_PILOT; else process.env.NEXT_PUBLIC_TRUST_PILOT = b.pilot;
  try {
    return await fn();
  } finally {
    if (prevD === undefined) delete process.env.NEXT_PUBLIC_SVRNTY_DOMAIN; else process.env.NEXT_PUBLIC_SVRNTY_DOMAIN = prevD;
    if (prevP === undefined) delete process.env.NEXT_PUBLIC_TRUST_PILOT; else process.env.NEXT_PUBLIC_TRUST_PILOT = prevP;
  }
}

// ── the fakes ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

type Call = { url: string; method: string; via: 'injected' | 'global' };

/**
 * One owner's world for one act: a fake relay that KEEPS A LIST (GET lists it, POST adds the sender, DELETE removes it), the owner's book as the drain reads
 * it, a key loader that counts how often the identity is opened, and every request made, through the injected fetch OR the global one.
 */
function world(opts: { relayLists?: string[]; book?: Record<string, PeerConsent> } = {}) {
  const relay = new Set(opts.relayLists ?? []);
  const calls: Call[] = [];
  let keyLoads = 0;
  const answer = (via: Call['via']) => (async (url: unknown, init?: { method?: string; body?: string }) => {
    const method = init?.method ?? 'GET';
    calls.push({ url: String(url), method, via });
    if (method === 'GET') return json(200, { owner_fingerprint: ownerFp, allowed: [...relay], count: relay.size });
    if (method === 'POST') { try { relay.add(JSON.parse(init!.body!).sender_fingerprint); } catch { /* not an allowed-senders body */ } return json(200, {}); }
    relay.delete(String(url).split('/').pop()!);
    return json(200, {});
  }) as unknown as typeof fetch;
  const allowedRevoke: AllowedRevokeDeps = { consents: async () => new Map(Object.entries(opts.book ?? {})), sleep: async () => {}, delay: async () => {}, log: () => {} };
  /** What the hook is handed besides the caller's own arguments: fakes for the key, the book and fetch. NO gate. */
  const fakes = { loadKeyImpl: (async () => { keyLoads++; return { privateKey, passphrase }; }) as never, fetchImpl: answer('injected'), allowedRevoke };
  /** The REAL hook with its DEFAULT gate, as every shipped caller reaches it. Each call's promise is kept so the test can wait for the fire-and-forget work. */
  const pending: Array<Promise<unknown>> = [];
  const hook = (args: Pick<ReconcileAllowedHookArgs, 'ownerFp' | 'senderFp' | 'consent'>) => {
    const p = reconcileAllowedOnConsentChange({ ...args, ...fakes });
    pending.push(p);
    return p;
  };
  return {
    relay, calls, fakes, hook, pending,
    keyLoads: () => keyLoads,
    count: (m: string) => calls.filter((c) => c.method === m).length,
    oldRoad: () => calls.filter((c) => c.url.startsWith(OLD_ROAD)),
    globalFetch: answer('global'),
  };
}
type World = ReturnType<typeof world>;

/** Runs one act in one build with the GLOBAL fetch replaced by the world's recorder, and waits for everything the act left running. */
async function act(b: Build, w: World, run: (w: World) => Promise<unknown>): Promise<void> {
  resetRevokeState();
  resetLastListRead();
  const real = globalThis.fetch;
  globalThis.fetch = w.globalFetch;
  try {
    await inBuild(b, async () => {
      await run(w);
      await Promise.all(w.pending);
      await new Promise((r) => setTimeout(r, 0));
    });
  } finally {
    globalThis.fetch = real;
  }
}

// stored records, as consentFromRecord reads them
const SHOWN = { know_choice: 'shown', per_contact_private: false };
const trustedOpen = { id: CONTACT_ID, fingerprint: peerFp, trusted: true, trust_level: 'trusted', metadata: { share_settings: { ...SHOWN, open_visibility: true } } };
const untrusted = { id: CONTACT_ID, fingerprint: peerFp, trusted: false, trust_level: 'unverified', metadata: { share_settings: { ...SHOWN, open_visibility: false } } };
const hiddenRec = { id: CONTACT_ID, fingerprint: peerFp, trusted: true, trust_level: 'trusted', metadata: { share_settings: { know_choice: 'private', per_contact_private: true, open_visibility: true } } };
const merged = (rec: Record<string, unknown>, patch: Record<string, unknown>) => ({ ...rec, ...patch });
const blockedRec = merged(trustedOpen, blockPatch(trustedOpen as never, true) as never);
const unblockedRec = merged(blockedRec, blockPatch(blockedRec as never, false) as never);

/** The trust chokepoint over a fake store, with the REAL hook (default gate) as its reconcile. `after` is the record the store holds once the write ran. */
function transitionDeps(w: World, held: Record<string, unknown>, after: Record<string, unknown>): TrustTransitionDeps {
  let wrote = false;
  return {
    updateContact: async (_id, patch) => { if (typeof patch === 'function') patch(held); wrote = true; },
    getContact: async () => (wrote ? after : held) as never,
    reconcile: (a) => w.hook(a),
    grantTrust: async () => ({ ok: true, changed: true }),
    revokeTrust: async () => 'revoked',
    now: () => '2026-01-01T00:00:00.000Z',
  };
}
const OWNER = { fingerprint: ownerFp };
const PEER = { contactId: CONTACT_ID, fingerprint: peerFp };

/** setContactVisibility over a fake store, with the REAL hook (default gate) as its reconcile. */
function visibilityDeps(w: World, beforeRec: Record<string, unknown>, afterRec: Record<string, unknown>): SetContactVisibilityDeps {
  let wrote = false;
  return {
    read: async () => (wrote ? afterRec : beforeRec) as never,
    setVisible: async () => { wrote = true; },
    lock: async (_id, run) => run(),
    reconcile: (a) => w.hook(a),
  };
}

type Act = {
  name: string;
  /** what the relay lists for this owner before the act */
  relayLists: string[];
  /** the owner's book AFTER the act, as the drain reads it */
  book: Record<string, PeerConsent>;
  run: (w: World) => Promise<unknown>;
  /** today's requests in a dev build without the pilot: the control */
  dev: { POST: number; GET: number; DELETE: number };
};

const ACTS: Act[] = [
  {
    name: 'a Trust tap',
    relayLists: [], book: { [peerFp]: consentFromRecord(trustedOpen) },
    run: (w) => applyTrustTransition(OWNER, PEER, true, transitionDeps(w, untrusted, trustedOpen)),
    dev: { POST: 1, GET: 1, DELETE: 0 },
  },
  {
    name: 'a take-back (untrust of a person the relay does not list)',
    relayLists: [], book: { [peerFp]: consentFromRecord(untrusted) },
    run: (w) => applyTrustTransition(OWNER, PEER, false, transitionDeps(w, trustedOpen, untrusted)),
    dev: { POST: 0, GET: 1, DELETE: 0 },
  },
  {
    name: 'a break (untrust of a person the relay lists)',
    relayLists: [peerFp], book: { [peerFp]: consentFromRecord(untrusted) },
    run: (w) => applyTrustTransition(OWNER, PEER, false, transitionDeps(w, trustedOpen, untrusted)),
    dev: { POST: 0, GET: 1, DELETE: 1 },
  },
  {
    name: 'a Block',
    relayLists: [peerFp], book: { [peerFp]: consentFromRecord(blockedRec) },
    run: (w) => w.hook({ ownerFp, senderFp: peerFp, consent: consentFromRecord(blockedRec) }),
    dev: { POST: 0, GET: 1, DELETE: 1 },
  },
  {
    name: 'an Unblock',
    relayLists: [], book: { [peerFp]: consentFromRecord(unblockedRec) },
    run: (w) => w.hook({ ownerFp, senderFp: peerFp, consent: consentFromRecord(unblockedRec) }),
    dev: { POST: 0, GET: 1, DELETE: 0 },
  },
  {
    name: 'a visibility change to shown',
    relayLists: [], book: { [peerFp]: consentFromRecord(trustedOpen) },
    run: (w) => setContactVisibility(ownerFp, peerFp, true, visibilityDeps(w, hiddenRec, trustedOpen)),
    dev: { POST: 1, GET: 1, DELETE: 0 },
  },
  {
    name: 'a visibility change to private',
    relayLists: [peerFp], book: { [peerFp]: consentFromRecord(hiddenRec) },
    run: (w) => setContactVisibility(ownerFp, peerFp, false, visibilityDeps(w, trustedOpen, hiddenRec)),
    dev: { POST: 0, GET: 1, DELETE: 1 },
  },
  {
    name: 'a Remove',
    relayLists: [peerFp], book: {},
    run: (w) => { const p = reconcileAllowedOnRemove({ ownerFp, senderFp: peerFp, ...w.fakes }); w.pending.push(p); return p; },
    dev: { POST: 0, GET: 1, DELETE: 1 },
  },
  {
    name: 'the revoke tick the Contacts screen fires when it opens (a listed person who is no longer allowed)',
    relayLists: [peerFp], book: { [peerFp]: consentFromRecord(blockedRec) },
    run: (w) => runAllowedRevokeTick(ownerFp, w.fakes),
    dev: { POST: 0, GET: 1, DELETE: 1 },
  },
];

test('the fixtures say what the acts need: shown+open allows a row; blocked, unblocked, untrusted and private do not', () => {
  const row = (c: PeerConsent) => c.openVisibility === true && c.blocked !== true && !c.perContactPrivate;
  assert.equal(row(consentFromRecord(trustedOpen)), true);
  assert.equal(consentFromRecord(blockedRec).blocked, true);
  for (const rec of [blockedRec, unblockedRec, untrusted, hiddenRec]) assert.equal(row(consentFromRecord(rec)), false);
  assert.equal(consentFromRecord(unblockedRec).blocked, false, 'an unblock clears the flag and re-opens nothing');
});

for (const a of ACTS) {
  test(`PILOT BUILD: ${a.name} makes ZERO requests under /api/satellite/ (no POST, no DELETE, no GET), and the identity key is not opened for the old road`, async () => {
    const w = world({ relayLists: a.relayLists, book: a.book });
    await act(PILOT, w, async (x) => {
      assert.equal(isTrustPilotBuild(), true, 'the build under test is a pilot build');
      assert.equal(isPSIDiscoveryLive(), false, 'and the old road reads off in it');
      await a.run(x);
    });
    assert.deepEqual(w.oldRoad(), [], `${a.name}: nothing under ${OLD_ROAD}`);
    assert.deepEqual(w.calls, [], `${a.name}: no request of any kind`);
    assert.equal(w.keyLoads(), 0, 'the identity key is not opened');
    assert.deepEqual([...w.relay].sort(), [...a.relayLists].sort(), 'the fake relay was not touched');
  });

  test(`control, dev build without the pilot: ${a.name} makes today's requests (POST ${a.dev.POST}, GET ${a.dev.GET}, DELETE ${a.dev.DELETE}), all under /api/satellite/allowed/`, async () => {
    const w = world({ relayLists: a.relayLists, book: a.book });
    await act(DEV, w, async (x) => {
      assert.equal(isTrustPilotBuild(), false);
      assert.equal(isPSIDiscoveryLive(), true, 'a dev build without the pilot keeps the old road, as today');
      await a.run(x);
    });
    assert.deepEqual({ POST: w.count('POST'), GET: w.count('GET'), DELETE: w.count('DELETE') }, a.dev, a.name);
    assert.ok(w.calls.length > 0, 'the fakes see the traffic: this is what the pilot test would have caught');
    for (const c of w.calls) {
      assert.ok(c.url.startsWith(`${OLD_ROAD}allowed/${ownerFp}`), `${c.method} ${c.url}`);
      assert.equal(c.via, 'injected');
    }
    assert.equal(w.oldRoad().length, w.calls.length, 'every request of the old road is under the prefix the pilot test counts');
  });
}

// ── the opt-in must be exact, and the build must be a dev build ─────────────────────────────────────────────────────────────────────────────────

test('a dev build whose opt-in is not exactly "true" is NOT a pilot build: a Trust tap still makes today\'s requests ("1", "TRUE", "yes", "false", "", unset)', async () => {
  for (const pilot of ['1', 'TRUE', 'yes', 'false', '', ' true', undefined]) {
    const w = world({ book: { [peerFp]: consentFromRecord(trustedOpen) } });
    await act({ name: 'dev', domain: 'dev.svrnty.is', pilot }, w, (x) => applyTrustTransition(OWNER, PEER, true, transitionDeps(x, untrusted, trustedOpen)));
    assert.deepEqual({ POST: w.count('POST'), GET: w.count('GET') }, { POST: 1, GET: 1 }, `opt-in ${JSON.stringify(pilot)}`);
  }
});

test('the opt-in without a dev build changes nothing: prod and a self-hoster make no request with it or without it', async () => {
  for (const domain of [undefined, '', 'svrnty.is', 'example.com']) {
    for (const pilot of [undefined, 'true']) {
      const w = world({ book: { [peerFp]: consentFromRecord(trustedOpen) } });
      await act({ name: 'not dev', domain, pilot }, w, (x) => applyTrustTransition(OWNER, PEER, true, transitionDeps(x, untrusted, trustedOpen)));
      assert.deepEqual(w.calls, [], `domain ${JSON.stringify(domain)}, opt-in ${JSON.stringify(pilot)}`);
    }
  }
});

// ── the discovery start ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

const IDENTITY = { identity: { fingerprint: ownerFp } };
const PSI_OPTS = { satelliteUrl: '/api/satellite', myFingerprint: ownerFp, signFn: () => new Uint8Array(64) };

/** startPsiDiscovery with its DEFAULT gate, and spies where it would build the options (the bind) and start the loop. */
async function discoveryStart(b: Build): Promise<{ built: number; started: number; handle: unknown; calls: Call[] }> {
  const w = world();
  let built = 0;
  let started = 0;
  let handle: unknown;
  await act(b, w, async () => {
    handle = await startPsiDiscovery(IDENTITY, { build: (async () => { built++; return PSI_OPTS; }) as never, start: (() => { started++; return { stop() {} }; }) as never });
  });
  return { built, started, handle, calls: w.calls };
}

test('PILOT BUILD: the old discovery sync does not start: the options builder (which posts the bind) is never called, nothing starts, ZERO requests', async () => {
  const r = await discoveryStart(PILOT);
  assert.equal(r.handle, null);
  assert.equal(r.built, 0, 'the options builder is not reached, so no bind is posted');
  assert.equal(r.started, 0, 'the sync loop is not started');
  assert.deepEqual(r.calls, []);
});

test('control, dev build without the pilot: the discovery start builds the options and starts the sync, as today', async () => {
  const r = await discoveryStart(DEV);
  assert.equal(r.built, 1);
  assert.equal(r.started, 1);
  assert.notEqual(r.handle, null);
});

// ── the sync loop itself ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

/** The REAL loop, started directly (no gate in front of it), over a fake store. `syncFn` undefined = the real sync, whose requests go through the global fetch. */
async function loopOnce(b: Build, syncFn?: SyncMutualTrustFn): Promise<{ calls: Call[]; storeReads: number; revokeTicks: number }> {
  const w = world();
  let storeReads = 0;
  let revokeTicks = 0;
  const store: KnowOverlayStore = { getAllContacts: async () => { storeReads++; return []; }, updateContact: async () => {} };
  await act(b, w, async () => {
    const handle = startKnowLayerSync(IDENTITY, PSI_OPTS, { store, intervalMs: 10_000, allowedRevoke: async () => { revokeTicks++; }, ...(syncFn ? { syncFn } : {}) });
    await new Promise((r) => setTimeout(r, 30));
    handle.stop();
  });
  return { calls: w.calls, storeReads, revokeTicks };
}

test('PILOT BUILD: the sync loop started DIRECTLY runs no tick: the initiate (the sync function) is never called, the book is not read, no revoke tick, ZERO requests', async () => {
  const layers: unknown[] = [];
  const spy = (async (_d: unknown, _o: unknown, layer: unknown) => { layers.push(layer); return { responded: [], initiated: [], errors: [] }; }) as unknown as SyncMutualTrustFn;
  const r = await loopOnce(PILOT, spy);
  assert.deepEqual(layers, [], 'the sync function (respond + initiate) is not called');
  assert.equal(r.storeReads, 0, 'the book is not read for the old road');
  assert.equal(r.revokeTicks, 0);
  assert.deepEqual(r.calls, []);
});

test('PILOT BUILD: the sync loop with the REAL sync function makes ZERO requests under /api/satellite/', async () => {
  const r = await loopOnce(PILOT);
  assert.deepEqual(r.calls.filter((c) => c.url.startsWith(OLD_ROAD)), []);
  assert.deepEqual(r.calls, []);
});

test('control, dev build without the pilot: the loop ticks at once, calls the sync function for the know layer, and the REAL sync function asks /api/satellite/trust/psi/', async () => {
  const layers: unknown[] = [];
  const spy = (async (_d: unknown, _o: unknown, layer: unknown) => { layers.push(layer); return { responded: [], initiated: [], errors: [] }; }) as unknown as SyncMutualTrustFn;
  const spied = await loopOnce(DEV, spy);
  assert.deepEqual(layers, ['know']);
  assert.equal(spied.revokeTicks, 1);
  assert.ok(spied.storeReads > 0);
  const real = await loopOnce(DEV);
  assert.ok(real.calls.length > 0, 'the real sync function made a request: this is what the pilot test would have caught');
  for (const c of real.calls) assert.ok(c.url.startsWith(`${OLD_ROAD}trust/psi/`), `${c.method} ${c.url}`);
});

// ── the server's half: a request that still arrives (an older tab, the headless tool, a hand-made one) goes nowhere ─────────────────────────────────

type Handler = (req: NextRequest, ctx: never) => Promise<Response>;
type ProxyCase = { route: string; mod: object; method: 'GET' | 'POST' | 'DELETE'; path: string; params: Record<string, unknown>; body?: Record<string, unknown> };
const hex = 'ab'.repeat(16);
const PROXY: ProxyCase[] = [
  { route: 'allowed', mod: allowedRoute, method: 'POST', path: `allowed/${ownerFp}`, params: { path: [ownerFp] }, body: { sender_fingerprint: peerFp, signature: 's' } },
  { route: 'allowed', mod: allowedRoute, method: 'DELETE', path: `allowed/${ownerFp}/${peerFp}`, params: { path: [ownerFp, peerFp] } },
  { route: 'allowed', mod: allowedRoute, method: 'GET', path: `allowed/${ownerFp}`, params: { path: [ownerFp] } },
  { route: 'bind', mod: bindRoute, method: 'POST', path: 'bind', params: {}, body: { fingerprint: ownerFp, sig_pubkey: peerFp, nonce: hex, epoch: 0, binding_sig: 's' } },
  { route: 'bind', mod: bindRoute, method: 'GET', path: `bind?fingerprint=${ownerFp}`, params: {} },
  { route: 'trust/psi', mod: psiRoute, method: 'POST', path: 'trust/psi/initiate', params: { path: ['initiate'] }, body: { v: 1 } },
  { route: 'trust/psi', mod: psiRoute, method: 'GET', path: 'trust/psi/satellite-key', params: { path: ['satellite-key'] } },
  { route: 'onion', mod: onionRoute, method: 'POST', path: 'onion', params: {}, body: { v: 1, alg: 'a', epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' } },
  { route: 'route', mod: routeIdRoute, method: 'GET', path: `route/${hex}`, params: { route_id: hex } },
  { route: 'register', mod: registerRoute, method: 'POST', path: 'register', params: {}, body: { fingerprint: ownerFp, public_key: 'p' } },
  { route: 'slug/claim', mod: slugClaimRoute, method: 'POST', path: 'slug/some-name/claim', params: { name: 'some-name' }, body: { fingerprint: ownerFp } },
];

/** Calls the REAL route handler with a request it accepts; its outbound request, if any, goes to the world's recorder. */
async function proxied(b: Build, c: ProxyCase): Promise<{ status: number; calls: Call[] }> {
  const w = world();
  let status = 0;
  await act(b, w, async () => {
    const req = new NextRequest(`http://localhost${OLD_ROAD}${c.path}`, { method: c.method, headers: { 'Content-Type': 'application/json' }, ...(c.body ? { body: JSON.stringify(c.body) } : {}) });
    const handler = (c.mod as Record<string, Handler>)[c.method];
    status = (await handler(req, { params: Promise.resolve(c.params) } as never)).status;
  });
  return { status, calls: w.calls };
}

test('the proxy cases drive EVERY handler the seven route files export', () => {
  const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
  const mods = new Set(PROXY.map((c) => c.mod));
  assert.equal(mods.size, 7);
  for (const mod of mods) {
    const cases = PROXY.filter((c) => c.mod === mod);
    assert.deepEqual(cases.map((c) => c.method).sort(), Object.keys(mod).filter((k) => METHODS.includes(k)).sort(), cases[0].route);
  }
});

for (const c of PROXY) {
  // PLANT: remove the pilot refusal from satelliteBaseUrl; every one of these goes red (the request is forwarded and the answer is 200).
  test(`PILOT BUILD, server side: ${c.method} /api/satellite/${c.route} forwards NOTHING and answers its own 502; a dev build without the pilot forwards it once, as today`, async () => {
    const pilot = await proxied(PILOT, c);
    assert.deepEqual(pilot.calls, [], 'no outbound request of any kind');
    assert.equal(pilot.status, 502);
    const dev = await proxied(DEV, c);
    assert.equal(dev.status, 200);
    assert.deepEqual(dev.calls.map((x) => x.method), [c.method], 'the same request is accepted and forwarded: this is what the pilot half would have caught');
    assert.ok(dev.calls[0].url.endsWith(`/${c.path}`), dev.calls[0].url);
  });
}

// ── no shipped caller chooses its own gate ───────────────────────────────────────────────────────────────────────────────────────────────────────

test('[static] no shipped caller of the hook, the revoke tick or the discovery start passes its own gate (or a test fake): the build decides, for every one of them', () => {
  const NAMES = ['reconcileAllowedOnConsentChange', 'reconcileAllowedOnRemove', 'runAllowedRevokeTick', 'startPsiDiscovery'];
  const root = process.cwd();
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) { if (n !== 'node_modules' && n !== '.next') walk(p); continue; }
      if (/\.(ts|tsx)$/.test(n) && !/\.test\.(ts|tsx)$/.test(n) && !/\.d\.ts$/.test(n)) files.push(p);
    }
  };
  for (const r of ['app', 'src']) walk(join(root, r));
  /** The text between a call's parentheses, by depth; strings in these calls hold no parentheses. */
  const argsAt = (text: string, open: number): string => {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
      if (text[i] === '(') depth++;
      else if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i);
    }
    return text.slice(open + 1);
  };
  const calls: Array<{ file: string; name: string; args: string }> = [];
  for (const f of files) {
    const text = readFileSync(f, 'utf8');
    for (const name of NAMES) {
      const re = new RegExp(`(function\\s+)?\\b${name}\\s*\\(`, 'g');
      for (let m = re.exec(text); m; m = re.exec(text)) {
        if (m[1]) continue; // the declaration, not a call
        calls.push({ file: f.slice(root.length + 1), name, args: argsAt(text, m.index + m[0].length - 1) });
      }
    }
  }
  const seen = new Set(calls.map((c) => c.file));
  for (const expected of ['src/components/ContactManagement.tsx', 'app/page.tsx', 'src/components/ImportContactsDialog.tsx', 'src/components/relay/relay-holds-port.ts']) {
    assert.ok(seen.has(expected), `the walk sees the calls in ${expected}`);
  }
  assert.ok(calls.length >= 10, `the walk found the shipped calls (${calls.length})`);
  for (const c of calls) {
    assert.doesNotMatch(c.args, /\b(gate|fetchImpl|loadKeyImpl|allowedRevoke)\b/, `${c.file}: ${c.name}(...) must take the default gate and the real key, book and fetch`);
  }
  // the two defaults that hand the hook on as a value (not a call) take the same function
  assert.match(readFileSync(join(root, 'src/lib/trust/apply-trust-transition.ts'), 'utf8'), /const reconcile = deps\.reconcile \?\? reconcileAllowedOnConsentChange;/);
  assert.match(readFileSync(join(root, 'src/lib/contacts/set-contact-visibility.ts'), 'utf8'), /\n {2}reconcile: reconcileAllowedOnConsentChange,\n/);
});
