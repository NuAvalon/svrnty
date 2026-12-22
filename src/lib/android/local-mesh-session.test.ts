// local-mesh-session.test.ts — executable harness check for the Android PoC glue.
import { test } from 'vitest';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import {
  bytesToHex,
  createChunkReassembler,
  chunkLw2Frame,
  currentWindow,
  demoFingerprint,
  deriveEventRoot,
  deriveWindowAlias,
  encodeFlatData,
  establishPairedLw2Sessions,
  ingressLw2Frame,
  packMeshBlePacket,
  recognizeAlias,
  unpackMeshBlePacket,
  utf8,
  hexToBytes,
  MeshAliasRatchet,
} from './local-mesh-session';
import { chainBoot, chainTo, deriveMeshAlias } from '@/lib/messaging/mesh-alias-poc/mesh-alias-web';

test('paired demo LW2 sessions bind epoch and round-trip flat DATA with wire counts', async () => {
  const pass = 'parity-test-event';
  const seedA = demoFingerprint('Phone A');
  const seedB = demoFingerprint('Phone B');
  const pair = await establishPairedLw2Sessions(pass, seedA, seedB);
  assert.ok(pair.wire.cardAtoBBytes > 8_000);
  assert.ok(pair.wire.cardBtoABytes > 8_000);
  assert.ok(pair.wire.epochBytes > 3_000);
  assert.ok(pair.wire.ackBytes > 40);

  const outbound = await encodeFlatData(pair.a.session, utf8('hello mesh'));
  const inbound = await ingressLw2Frame(pair.b.session, outbound.frame);
  assert.equal(inbound.wireBytes, outbound.wireBytes);
  assert.equal(inbound.result.kind, 'data');
  if (inbound.result.kind === 'data') assert.equal(new TextDecoder().decode(inbound.result.plaintext), 'hello mesh');

  const reply = await encodeFlatData(pair.b.session, utf8('reply mesh'));
  const back = await ingressLw2Frame(pair.a.session, reply.frame);
  assert.equal(back.result.kind, 'data');
  if (back.result.kind === 'data') assert.equal(new TextDecoder().decode(back.result.plaintext), 'reply mesh');
});

test('SM envelope preserves bytes and rotating alias recognizes accept span', () => {
  const root = deriveEventRoot('parity-test-event');
  const fp = demoFingerprint('Phone A');
  const other = demoFingerprint('Phone B');
  const w = currentWindow();
  const alias = deriveWindowAlias(root, fp, w);
  const lw2 = utf8('opaque-lw2-bytes');
  const packet = packMeshBlePacket(alias, lw2);
  assert.equal(packet.length, 10 + lw2.length);
  assert.equal(packet[0], 0x53);
  assert.equal(packet[1], 0x4d);
  const unpacked = unpackMeshBlePacket(packet);
  assert.ok(unpacked);
  assert.equal(bytesToHex(unpacked.alias8), bytesToHex(alias));
  assert.deepEqual(Array.from(unpacked.lw2Bytes), Array.from(lw2));
  const rec = recognizeAlias(root, [other, fp], unpacked.alias8, Date.now());
  assert.ok(rec);
  assert.equal(bytesToHex(rec.memberFp32), bytesToHex(fp));
});

test('LW2 chunk helpers round-trip within the requested budget', () => {
  const frame = new Uint8Array(900).map((_, i) => i & 0xff);
  const parts = chunkLw2Frame(frame, 244);
  for (const p of parts) assert.ok(p.length <= 244);
  const reassembler = createChunkReassembler();
  let whole: Uint8Array | null = null;
  for (const p of parts) whole = reassembler.feed(p);
  assert.deepEqual(Array.from(whole!), Array.from(frame));
});

test('epoch-sized LW2 chunks fit the Android 512-byte BLE read cap as SM packets', () => {
  const frame = new Uint8Array(3241).map((_, i) => (i * 17) & 0xff);
  const parts = chunkLw2Frame(frame, 480);
  assert.ok(parts.length > 1);
  const alias = deriveWindowAlias(deriveEventRoot('parity-test-event'), demoFingerprint('Phone A'), currentWindow());
  for (const part of parts) {
    assert.ok(part.length <= 480);
    assert.ok(packMeshBlePacket(alias, part).length <= 512);
  }
  const reassembler = createChunkReassembler();
  let whole: Uint8Array | null = null;
  for (const part of parts) whole = reassembler.feed(part);
  assert.deepEqual(Array.from(whole!), Array.from(frame));
});

test('MeshAliasRatchet matches chainBoot→chainTo spec-r5 derivations byte-for-byte', () => {
  const root = hexToBytes('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff');
  const fp = hexToBytes('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
  const bootWindow = 1000;
  const ratchet = new MeshAliasRatchet(root, bootWindow);
  ratchet.advanceTo(bootWindow + 5);
  const spec = chainTo(chainBoot(root, bootWindow), bootWindow + 5);
  assert.equal(
    bytesToHex(ratchet.aliasFor(fp, bootWindow + 5)),
    bytesToHex(deriveMeshAlias(spec.key, fp, bootWindow + 5)),
  );
  assert.equal(ratchet.currentWindow, bootWindow + 5);
});

test('MeshAliasRatchet erases windows older than w-1 and cannot step backward', () => {
  const root = hexToBytes('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff');
  const fp = hexToBytes('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
  const w = 1000;
  const oldAlias = deriveMeshAlias(chainBoot(root, w).key, fp, w);
  const ratchet = new MeshAliasRatchet(root, w);
  ratchet.advanceTo(w + 3);
  assert.deepEqual(ratchet.retainedWindows(), [w + 2, w + 3, w + 4]);
  assert.equal(ratchet.recognize([fp], oldAlias, w + 3), null);
  assert.throws(() => ratchet.advanceTo(w + 2), /cannot step backward/);
  assert.throws(() => ratchet.aliasFor(fp, w), /outside retained accept span/);
});

test('MeshAliasRatchet futureAliases derives a 12-window schedule without advancing or erasing live state', () => {
  const root = hexToBytes('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff');
  const fp = hexToBytes('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
  const w = 2000;
  const ratchet = new MeshAliasRatchet(root, w);
  ratchet.advanceTo(w + 1);
  const retainedBefore = ratchet.retainedWindows();
  const currentBefore = ratchet.currentWindow;

  const aliases = ratchet.futureAliases(fp, w + 1, 12);
  assert.equal(aliases.length, 12);
  for (let i = 0; i < aliases.length; i++) {
    const win = w + 1 + i;
    const spec = chainTo(chainBoot(root, w), win);
    assert.equal(bytesToHex(aliases[i]), bytesToHex(deriveMeshAlias(spec.key, fp, win)), `window ${win}`);
  }
  assert.equal(new Set(aliases.map(bytesToHex)).size, 12);
  assert.deepEqual(ratchet.retainedWindows(), retainedBefore);
  assert.equal(ratchet.currentWindow, currentBefore);
  assert.doesNotThrow(() => ratchet.aliasFor(fp, w + 1));
});
