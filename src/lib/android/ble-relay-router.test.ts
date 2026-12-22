import { test } from 'vitest';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  ContactsMeshMatcher,
  derivePairwiseMeshRoot,
  normalizeFingerprintBytes,
  projectContactForMesh,
  type MeshContactEntry,
} from './contacts-mesh-directory';
import { routeMessageSend, type NearbyPeerMatch, type RoutePorts } from './ble-relay-router';
import { bytesToHex } from './local-mesh-session';
import { chainBoot, chainTo, deriveMeshAlias } from '@/lib/messaging/mesh-alias-poc/mesh-alias-web';

function fp(label: string): Uint8Array {
  return sha256(utf8ToBytes(`router-test:${label}`));
}

function contact(label: string, overrides: Partial<MeshContactEntry> = {}): MeshContactEntry {
  const fp32 = fp(label);
  return {
    fingerprint: bytesToHex(fp32),
    fp32,
    displayName: label,
    trustLevel: 'trusted',
    blocked: false,
    hasPqKem: true,
    ...overrides,
  };
}

function aliasAt(root: Uint8Array, boot: number, memberFp32: Uint8Array, win: number): Uint8Array {
  return deriveMeshAlias(chainTo(chainBoot(root, boot), win).key, memberFp32, win);
}

test('projectContactForMesh strips owner-local tags, activity, notes, beacons, and private fields', () => {
  const fingerprint = bytesToHex(fp('alice'));
  const projected = projectContactForMesh({
    id: 'c1',
    fingerprint,
    name: 'Alice',
    email: 'alice@example.test',
    public_key: 'public',
    pq_kem_public_key: 'pq-public',
    beacon_public_key: 'beacon-public',
    trust_level: 'verified',
    added_at: '2026-01-01T00:00:00Z',
    last_interaction: '2026-01-02T00:00:00Z',
    metadata: { tags: ['family'], notes: 'private note', blocked: false },
    notes: 'raw private notes',
    private_key: 'must-never-copy',
  } as never);

  assert.deepEqual(Object.keys(projected).sort(), ['blocked', 'displayName', 'fingerprint', 'fp32', 'hasPqKem', 'trustLevel'].sort());
  assert.equal(projected.displayName, 'Alice');
  assert.equal(projected.trustLevel, 'verified');
  assert.equal(projected.blocked, false);
  assert.equal(projected.hasPqKem, true);
  const serialized = JSON.stringify(projected);
  for (const forbidden of ['family', 'private note', 'raw private notes', 'beacon-public', 'must-never-copy', '2026-01-02']) {
    assert.equal(serialized.includes(forbidden), false, `leaked ${forbidden}`);
  }
});

test('pairwise root is order-independent and contact advertising alias uses the owner fingerprint', () => {
  const owner = fp('owner');
  const alice = contact('alice');
  assert.deepEqual(Array.from(derivePairwiseMeshRoot(owner, alice.fp32)), Array.from(derivePairwiseMeshRoot(alice.fp32, owner)));
  const w = 2000;
  const matcher = new ContactsMeshMatcher(owner, [alice], w - 1);
  const ours = matcher.aliasForContact(alice.fingerprint, w);
  assert.ok(ours);
  const root = derivePairwiseMeshRoot(owner, alice.fp32);
  assert.equal(bytesToHex(ours!), bytesToHex(aliasAt(root, w - 1, owner, w)));
  assert.notEqual(bytesToHex(ours!), bytesToHex(aliasAt(root, w - 1, alice.fp32, w)));
});

test('pairwise contact aliases are recognized by the other endpoint without reversing owner/contact roles', () => {
  const owner = fp('owner');
  const aliceEntry = contact('alice');
  const ownerEntry = contact('owner');
  const boot = 2000;
  const w = boot + 1;
  const ownerSide = new ContactsMeshMatcher(owner, [aliceEntry], boot);
  const aliceSide = new ContactsMeshMatcher(aliceEntry.fp32, [ownerEntry], boot);
  const advertised = ownerSide.aliasForContact(aliceEntry.fingerprint, w);
  assert.ok(advertised);
  const recognized = aliceSide.recognize(advertised!, w);
  assert.ok(recognized);
  assert.equal(recognized.contact.fingerprint, ownerEntry.fingerprint);
  assert.equal(recognized.window, w);
});

test('ContactsMeshMatcher recognizes non-blocked contacts across the accept span and rejects strangers', () => {
  const owner = fp('owner');
  const alice = contact('alice');
  const stranger = fp('stranger');
  const boot = 2000;
  const w = boot + 1;
  const matcher = new ContactsMeshMatcher(owner, [alice], boot);
  const root = derivePairwiseMeshRoot(owner, alice.fp32);

  for (const win of [w - 1, w, w + 1]) {
    const alias = aliasAt(root, boot, alice.fp32, win);
    const recognized = matcher.recognize(alias, w);
    assert.ok(recognized, `window ${win}`);
    assert.equal(recognized.contact.fingerprint, alice.fingerprint);
    assert.equal(recognized.window, win);
  }

  const strangerAlias = aliasAt(root, boot, stranger, w);
  assert.equal(matcher.recognize(strangerAlias, w), null);
});

test('ContactsMeshMatcher excludes blocked contacts and remains forward-only', () => {
  const owner = fp('owner');
  const blockedAlice = contact('alice', { blocked: true });
  const boot = 2000;
  const w = boot + 1;
  const matcher = new ContactsMeshMatcher(owner, [blockedAlice], boot);
  const root = derivePairwiseMeshRoot(owner, blockedAlice.fp32);
  assert.equal(matcher.recognize(aliasAt(root, boot, blockedAlice.fp32, w), w), null);
  assert.equal(matcher.aliasForContact(blockedAlice.fingerprint, w), null);
  assert.equal(matcher.contactCount(), 0);

  const openMatcher = new ContactsMeshMatcher(owner, [contact('bob')], boot);
  assert.ok(openMatcher.aliasForContact(bytesToHex(fp('bob')), w + 1));
  assert.throws(() => openMatcher.aliasForContact(bytesToHex(fp('bob')), w), /cannot step backward/);
});

function portsHarness(overrides: Partial<RoutePorts> = {}) {
  const calls = { ble: 0, relay: 0, nearby: 0, blocked: 0 };
  const ports: RoutePorts = {
    isBlocked: () => { calls.blocked++; return false; },
    findNearbyPeer: () => { calls.nearby++; return null; },
    sendViaBle: async () => { calls.ble++; return { bytes: 7 }; },
    sendViaRelay: async () => { calls.relay++; return { status: 202 }; },
    ...overrides,
  };
  return { ports, calls };
}

const target = contact('target');
const payload = utf8ToBytes('payload');
const nearby: NearbyPeerMatch = {
  contact: target,
  bleAddress: 'AA:BB:CC:DD:EE:FF',
  window: 1,
  matchedBy: 'contacts',
};

test('routeMessageSend refuses blocked contacts before invoking BLE or relay', async () => {
  const { ports, calls } = portsHarness();
  const result = await routeMessageSend({ ...target, blocked: true }, payload, ports);
  assert.equal(result.delivered, false);
  assert.equal(result.error, 'blocked: recipient refused');
  assert.equal(calls.ble, 0);
  assert.equal(calls.relay, 0);
  assert.equal(calls.nearby, 0);
});

test('routeMessageSend delivers nearby peers via BLE without relay', async () => {
  const { ports, calls } = portsHarness({ findNearbyPeer: () => nearby });
  const result = await routeMessageSend(target, payload, ports);
  assert.deepEqual(result, { channel: 'ble', delivered: true, deliveryState: 'ble-written', bleBytes: 7 });
  assert.equal(calls.ble, 1);
  assert.equal(calls.relay, 0);
});

test('routeMessageSend falls back to relay after a nearby BLE error', async () => {
  const { ports, calls } = portsHarness({
    findNearbyPeer: () => nearby,
    sendViaBle: async () => { calls.ble++; throw new Error('gatt timeout'); },
  });
  const result = await routeMessageSend(target, payload, ports);
  assert.equal(result.channel, 'relay');
  assert.equal(result.delivered, true);
  assert.equal(result.fallbackFrom, 'ble');
  assert.equal(result.fallbackReason, 'gatt timeout');
  assert.equal(result.relayStatus, 202);
  assert.equal(calls.ble, 1);
  assert.equal(calls.relay, 1);
});

test('routeMessageSend uses relay when no nearby peer exists', async () => {
  const { ports, calls } = portsHarness();
  const result = await routeMessageSend(target, payload, ports);
  assert.deepEqual(result, { channel: 'relay', delivered: true, deliveryState: 'relay-accepted', relayStatus: 202 });
  assert.equal(calls.ble, 0);
  assert.equal(calls.relay, 1);
});

test('routeMessageSend with mesh-only fallback disabled fails honestly when not nearby', async () => {
  const { ports, calls } = portsHarness();
  const result = await routeMessageSend(target, payload, ports, { allowRelayFallback: false });
  assert.equal(result.delivered, false);
  assert.equal(result.error, 'no nearby BLE peer and relay fallback disabled');
  assert.equal(calls.ble, 0);
  assert.equal(calls.relay, 0);
});

test('routeMessageSend reports both BLE and relay failure reasons', async () => {
  const { ports, calls } = portsHarness({
    findNearbyPeer: () => nearby,
    sendViaBle: async () => { calls.ble++; throw new Error('ble write failed'); },
    sendViaRelay: async () => { throw new Error('relay 503'); },
  });
  const result = await routeMessageSend(target, payload, ports);
  assert.equal(result.channel, 'relay');
  assert.equal(result.delivered, false);
  assert.equal(result.fallbackFrom, 'ble');
  assert.equal(result.fallbackReason, 'ble write failed');
  assert.equal(result.error, 'relay 503');
});

test('ContactsMeshMatcher recognizes aliases across contiguous and slept-forward windows but rejects expired ones', () => {
  const owner = fp('owner');
  const alice = contact('alice');
  const boot = 1999;
  const w = boot + 2;
  const matcher = new ContactsMeshMatcher(owner, [alice], boot);
  const root = derivePairwiseMeshRoot(owner, alice.fp32);

  for (const win of [w, w + 1, w + 5]) {
    const alias = aliasAt(root, boot, alice.fp32, win);
    const recognized = matcher.recognize(alias, win);
    assert.ok(recognized, `window ${win}`);
    assert.equal(recognized.contact.fingerprint, alice.fingerprint);
    assert.equal(recognized.window, win);
  }

  const expired = aliasAt(root, boot, alice.fp32, w - 2);
  assert.equal(matcher.recognize(expired, w + 5), null);
});

test('mesh-only hard-enforces no relay with HTTP 200 relay available and BLE unavailable', async () => {
  const bleAvailable = false;
  const meshOnly = true;
  let fetchCalls = 0;
  const fetchImpl = async (): Promise<{ ok: boolean; status: number }> => {
    fetchCalls += 1;
    return { ok: true, status: 200 };
  };
  const { ports, calls } = portsHarness({
    findNearbyPeer: () => {
      calls.nearby += 1;
      return bleAvailable ? nearby : null;
    },
    sendViaRelay: async () => {
      const response = await fetchImpl();
      return { status: response.status };
    },
  });

  const result = await routeMessageSend(target, payload, ports, { meshOnly });
  assert.equal(result.delivered, false);
  assert.equal(result.error, 'no nearby BLE peer and relay fallback disabled');
  assert.equal(fetchCalls, 0);
  assert.equal(calls.relay, 0);
});

test('mesh-only also refuses an explicit relay-preferred route before invoking relay', async () => {
  const { ports, calls } = portsHarness();
  const result = await routeMessageSend(target, payload, ports, { prefer: 'relay', meshOnly: true });
  assert.equal(result.delivered, false);
  assert.equal(result.error, 'mesh-only: relay disabled');
  assert.equal(calls.relay, 0);
  assert.equal(calls.nearby, 0);
});
