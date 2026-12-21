// app/local/page.tsx — ANDROID-PORT dev surface.
// Exercises the two native bridges end-to-end WITHOUT touching any sealed
// path: the BLE pipe moves caller-supplied bytes, the picker returns
// phonebook rows for invite targeting. The LW2 panel below is an explicitly
// experimental PoC harness (pocCrypto stand-in), never production messaging.
'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { Capacitor } from '@capacitor/core';
import { pickContact, hasNativeContacts } from '@/lib/android/contacts';
import {
  bleAvailable, hostBlob, hostBlobs, stopHosting, drainInbox,
  scanPeers, pullBlob, pullBlobSeries, pushBlob,
  type BlePeer,
} from '@/lib/android/ble';
import {
  createDemoLw2Harness,
  createChunkReassembler,
  chunkLw2Frame,
  currentWindow,
  demoFingerprint,
  demoFingerprintFromInput,
  deriveEventRoot,
  encodeFlatData,
  eventBootWindow,
  ingressLw2Frame,
  isLw2ChunkFrame,
  packMeshBlePacket,
  unpackMeshBlePacket,
  utf8,
  bytesToHex,
  bytesEqual,
  MeshAliasRatchet,
  type ChunkReassembler,
  type DemoLw2Harness,
  type PresencePosture,
} from '@/lib/android/local-mesh-session';

const enc = new TextEncoder();
const dec = new TextDecoder();
const BLE_READ_VALUE_CAP = 512;
const LW2_BLE_CHUNK_MTU = 480;

interface HarnessState {
  key: string;
  harness: DemoLw2Harness;
  epochFrame: Uint8Array | null;
}

export default function LocalPage() {
  const [log, setLog] = useState<string[]>([]);
  const [peers, setPeers] = useState<BlePeer[]>([]);
  const [posture, setPosture] = useState<PresencePosture>('off');
  const [passphrase, setPassphrase] = useState('svrnty-demo-event');
  const [deviceLabel, setDeviceLabel] = useState('Phone A');
  const [message, setMessage] = useState('hello over lw2');
  const [coldStart, setColdStart] = useState(false);
  const [nowTick, setNowTick] = useState(0);
  const [hydrated, setHydrated] = useState(false);
  const [harnessLine, setHarnessLine] = useState('LW2 harness not initialized');
  const [peerAdvLines, setPeerAdvLines] = useState<Record<string, string>>({});
  const harnessRef = useRef<HarnessState | null>(null);
  const chunkReassemblerRef = useRef<ChunkReassembler | null>(null);
  const say = (s: string) => setLog((l) => [`${new Date().toISOString().slice(11, 19)} ${s}`, ...l].slice(0, 80));

  const native = Capacitor.isNativePlatform();

  useEffect(() => {
    setNowTick(Date.now());
    setHydrated(true);
    const id = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const memberFp = useMemo(() => demoFingerprintFromInput(deviceLabel || 'Phone A'), [deviceLabel]);
  const aliasRatchet = useMemo(() => {
    const root = deriveEventRoot(passphrase);
    const ratchet = new MeshAliasRatchet(root, eventBootWindow());
    root.fill(0);
    return ratchet;
  }, [passphrase]);
  const win = currentWindow(nowTick || Date.now());
  const alias = useMemo(() => {
    aliasRatchet.advanceTo(Math.max(win, aliasRatchet.currentWindow));
    return aliasRatchet.aliasFor(memberFp, Math.max(win, aliasRatchet.currentWindow));
  }, [aliasRatchet, memberFp, win]);
  const candidateFps = useMemo(() => {
    const all = [memberFp, demoFingerprint('Phone A'), demoFingerprint('Phone B')];
    return all.filter((fp, i) => all.findIndex((x) => bytesToHex(x) === bytesToHex(fp)) === i);
  }, [memberFp]);

  if (!hydrated) {
    return (
      <div style={{ minHeight: '100vh', background: '#0a0a0f', color: '#e8e4d9', padding: 24, fontFamily: "'Space Grotesk', sans-serif" }}>
        Loading local transport…
      </div>
    );
  }

  function peerSeedForQuickRole(): Uint8Array | undefined {
    if (deviceLabel === 'Phone A') return demoFingerprint('Phone B');
    if (deviceLabel === 'Phone B') return demoFingerprint('Phone A');
    return undefined;
  }

  async function ensureHarness(): Promise<HarnessState> {
    const key = `${passphrase}\n${deviceLabel}\n${coldStart}`;
    if (harnessRef.current?.key === key) return harnessRef.current;
    const peerSeed = coldStart ? undefined : peerSeedForQuickRole();
    const harness = await createDemoLw2Harness(passphrase, memberFp, peerSeed);
    const epochFrame = harness.bindResult?.kind === 'card-bound' ? harness.bindResult.maybeEpoch : null;
    const state = { key, harness, epochFrame };
    harnessRef.current = state;
    setHarnessLine(
      `LW2 harness ready · card fp ${bytesToHex(harness.card.fromFp).slice(0, 16)}… · ` +
      `${peerSeed ? 'deterministic peer card bound' : 'no deterministic peer card'} · ` +
      `${epochFrame ? `epoch minted (${epochFrame.length}B)` : 'no epoch minted locally'}`,
    );
    return state;
  }

  function requireEventPosture(): boolean {
    if (posture === 'event') return true;
    say(posture === 'contacts'
      ? 'contacts posture selected, but contact-ring membership is not wired in this PoC'
      : 'presence posture is off — select Event (PSK) for the demo wire');
    return false;
  }

  function packForWire(lw2Bytes: Uint8Array): { packet: Uint8Array; alias8: Uint8Array; mac8: Uint8Array; win: number } {
    const w = currentWindow();
    aliasRatchet.advanceTo(w);
    const alias8 = aliasRatchet.aliasFor(memberFp, w);
    return {
      packet: packMeshBlePacket(alias8, lw2Bytes),
      alias8,
      mac8: aliasRatchet.macFor(w, lw2Bytes),
      win: w,
    };
  }

  function fpDescription(fp: Uint8Array): string {
    const hex = bytesToHex(fp);
    const role = bytesEqual(fp, demoFingerprint('Phone A')) ? 'Phone A'
      : bytesEqual(fp, demoFingerprint('Phone B')) ? 'Phone B'
      : 'unknown role';
    return `${role} · fp ${hex.slice(0, 16)}…`;
  }

  async function pushLw2Frame(deviceId: string, frame: Uint8Array, why: string) {
    const packed = packForWire(frame);
    await pushBlob(deviceId, packed.packet);
    say(`${why}: pushed wire ${packed.packet.length}B (LW2 ${frame.length}B) to ${deviceId} · alias ${bytesToHex(packed.alias8)} · mac ${bytesToHex(packed.mac8)}`);
  }

  async function processMeshPacket(blob: Uint8Array, source: string, deviceId?: string): Promise<'not-sm' | 'alias-drop' | 'chunk-incomplete' | 'processed'> {
    const unpacked = unpackMeshBlePacket(blob);
    if (!unpacked) {
      say(`mesh ingress: ${blob.length}B from ${source} is not an SM packet`);
      return 'not-sm';
    }
    const recognized = aliasRatchet.recognize(candidateFps, unpacked.alias8, currentWindow());
    if (!recognized) {
      say(`mesh ingress: unrecognized alias ${bytesToHex(unpacked.alias8)} across {w-1,w,w+1}; dropped ${blob.length}B`);
      return 'alias-drop';
    }

    let lw2Bytes = unpacked.lw2Bytes;
    const isChunk = isLw2ChunkFrame(lw2Bytes);
    if (isChunk) {
      if (!chunkReassemblerRef.current) chunkReassemblerRef.current = createChunkReassembler();
      let whole: Uint8Array | null;
      try {
        whole = chunkReassemblerRef.current.feed(lw2Bytes);
      } catch (e) {
        say(`mesh chunk ingress ${source}: wire ${blob.length}B · alias ${bytesToHex(unpacked.alias8)} recognized w${recognized.window} · chunk error ${e instanceof Error ? e.message : e}`);
        return 'processed';
      }
      if (!whole) {
        say(`mesh chunk ingress ${source}: wire ${blob.length}B (SM 10B + LW2 chunk ${lw2Bytes.length}B) · alias ${bytesToHex(unpacked.alias8)} recognized w${recognized.window} · awaiting more chunks`);
        return 'chunk-incomplete';
      }
      lw2Bytes = whole;
    }

    const state = await ensureHarness();
    const { result, wireBytes } = await ingressLw2Frame(state.harness.session, lw2Bytes, Date.now());
    const mac = aliasRatchet.macFor(recognized.window, lw2Bytes);
    const shape = isChunk
      ? `final chunk wire ${blob.length}B · reassembled LW2 ${wireBytes}B`
      : `wire ${blob.length}B (SM 10B + LW2 ${wireBytes}B)`;
    say(
      `mesh ingress ${source}: ${shape} · alias ${bytesToHex(unpacked.alias8)} ` +
      `recognized w${recognized.window} · mac ${bytesToHex(mac)} · result ${result.kind}`,
    );
    const target = deviceId;
    if (result.kind === 'data') {
      say(`LW2 DATA decrypted (${result.plaintext.length}B plaintext): "${dec.decode(result.plaintext)}"`);
    } else if (result.kind === 'epoch-accepted') {
      if (target) await pushLw2Frame(target, result.ack, 'LW2 epoch ack');
    } else if (result.kind === 'emit') {
      if (target) await pushLw2Frame(target, result.frame, 'LW2 control reply');
    } else if (result.kind === 'card-bound') {
      if (result.maybeEpoch) {
        state.epochFrame = result.maybeEpoch;
        if (target) await pushLw2Frame(target, result.maybeEpoch, 'LW2 epoch');
        else say(`LW2 card bound & epoch minted (${result.maybeEpoch.length}B) — ready to host`);
      } else {
        say('LW2 card bound; this side is not the lower-fp epoch initiator');
      }
    } else if (result.kind === 'drop') {
      say(`LW2 drop reason: ${result.reason}`);
    }
    return 'processed';
  }

  async function onPick() {
    const c = await pickContact();
    if (!c || c.cancelled) { say('pick cancelled'); return; }
    say(`picked: ${c.name} | phones=${c.phones.join(',')} | emails=${c.emails.join(',')}`);
  }

  async function onHost() {
    const payload = enc.encode(`svrnty-local-hello ${Date.now()}`);
    await hostBlob(payload);
    say(`hosting ${payload.length}B on BLE outbox (service 5a7a0001)`);
  }

  async function onScan() {
    say('scanning 8s…');
    const p = await scanPeers(8000);
    setPeers(p);
    say(`scan done: ${p.length} svrnty peer(s)`);
    const lines: Record<string, string> = {};
    const scanWindow = currentWindow();
    for (const peer of p) {
      let line = 'no adv alias';
      if (peer.advAlias) {
        const rec = aliasRatchet.recognize(candidateFps, peer.advAlias, scanWindow);
        line = rec
          ? `adv alias ${bytesToHex(peer.advAlias)} · RECOGNIZED (${fpDescription(rec.memberFp32)} · w#${rec.window})`
          : `adv alias ${bytesToHex(peer.advAlias)} · UNKNOWN (opaque noise)`;
      }
      lines[peer.deviceId] = line;
      say(`scan-only ${peer.deviceId}: ${line}`);
    }
    setPeerAdvLines(lines);
  }

  async function onPull(deviceId: string) {
    try {
      const blob = await pullBlob(deviceId);
      say(`pulled ${blob.length}B from ${deviceId}: "${dec.decode(blob).slice(0, 80)}"`);
    } catch (e) {
      say(`pull failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onPush(deviceId: string) {
    try {
      const payload = enc.encode(`hello-back ${Date.now()}`);
      await pushBlob(deviceId, payload);
      say(`pushed ${payload.length}B to ${deviceId} inbox`);
    } catch (e) {
      say(`push failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onDrain() {
    const r = await drainInbox();
    if (!r) { say('inbox empty'); return; }
    say(`inbox: ${r.payload.length}B from ${r.fromDevice}: "${dec.decode(r.payload).slice(0, 80)}"`);
  }

  async function hostLw2Frame(frame: Uint8Array, label: string) {
    const packed = packForWire(frame);
    if (packed.packet.length <= BLE_READ_VALUE_CAP) {
      await hostBlob(packed.packet, packed.alias8);
      say(`hosting ${label}: wire ${packed.packet.length}B (SM 10B + LW2 ${frame.length}B) · w${packed.win} · alias ${bytesToHex(packed.alias8)} · mac ${bytesToHex(packed.mac8)}`);
      return;
    }
    const chunks = chunkLw2Frame(frame, LW2_BLE_CHUNK_MTU);
    const packets = chunks.map((chunk) => packMeshBlePacket(packed.alias8, chunk));
    const oversize = packets.find((packet) => packet.length > BLE_READ_VALUE_CAP);
    if (oversize) throw new Error(`chunked BLE wire ${oversize.length}B exceeds ${BLE_READ_VALUE_CAP}B read cap`);
    await hostBlobs(packets, packed.alias8);
    const lens = packets.map((packet) => packet.length);
    say(
      `hosting ${label}: chunked LW2 ${frame.length}B into ${chunks.length} · BLE wires ${lens.join('+')}B ` +
      `(total ${lens.reduce((a, b) => a + b, 0)}B) · w${packed.win} · alias ${bytesToHex(packed.alias8)} · mac ${bytesToHex(packed.mac8)}`,
    );
  }

  async function onLw2HostCard() {
    if (!requireEventPosture()) return;
    try {
      const state = await ensureHarness();
      await hostLw2Frame(state.harness.cardFrame, 'LW2 CARD');
    } catch (e) {
      say(`LW2 host card failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2PushCard(deviceId: string) {
    if (!requireEventPosture()) return;
    try {
      const state = await ensureHarness();
      await pushLw2Frame(deviceId, state.harness.cardFrame, 'LW2 CARD');
    } catch (e) {
      say(`LW2 push card failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2HostEpoch() {
    if (!requireEventPosture()) return;
    try {
      const state = await ensureHarness();
      if (!state.epochFrame) {
        say('no locally minted CTRL_EPOCH — bind a peer card first; only the lower-fp side mints the initial epoch');
        return;
      }
      await hostLw2Frame(state.epochFrame, 'LW2 CTRL_EPOCH');
    } catch (e) {
      say(`LW2 host epoch failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2HostMessage() {
    if (!requireEventPosture()) return;
    try {
      const state = await ensureHarness();
      const encoded = await encodeFlatData(state.harness.session, utf8(message));
      await hostLw2Frame(encoded.frame, 'LW2 DATA');
    } catch (e) {
      say(`LW2 host message failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2Pull(deviceId: string) {
    if (!requireEventPosture()) return;
    try {
      // Determine chunk completion with a probe first, but defer LW2 ingress
      // (and especially any ACK/control reply push) until pullBlobSeries has
      // disconnected. Feeding a reply back into the same peer while the read
      // connection is still open races Android's GATT connection state.
      const probe = createChunkReassembler();
      const blobs: Uint8Array[] = [];
      await pullBlobSeries(deviceId, (blob) => {
        blobs.push(blob);
        const unpacked = unpackMeshBlePacket(blob);
        if (!unpacked || !isLw2ChunkFrame(unpacked.lw2Bytes)) return false;
        try {
          return probe.feed(unpacked.lw2Bytes) === null;
        } catch {
          return false;
        }
      }, 70);
      for (const blob of blobs) await processMeshPacket(blob, deviceId, deviceId);
    } catch (e) {
      say(`LW2 pull failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2Push(deviceId: string) {
    if (!requireEventPosture()) return;
    try {
      const state = await ensureHarness();
      const encoded = await encodeFlatData(state.harness.session, utf8(message));
      await pushLw2Frame(deviceId, encoded.frame, 'LW2 DATA reply');
      say(`LW2 DATA reply plaintext ${message.length} chars · LW2 frame ${encoded.wireBytes}B`);
    } catch (e) {
      say(`LW2 push failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onLw2Drain() {
    if (!requireEventPosture()) return;
    try {
      let drained = 0;
      for (let i = 0; i < 10; i++) {
        const r = await drainInbox();
        if (!r) break;
        drained++;
        await processMeshPacket(r.payload, r.fromDevice || 'unknown-inbox-writer');
      }
      if (!drained) say('LW2 inbox empty');
    } catch (e) {
      say(`LW2 drain failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  const btn: React.CSSProperties = {
    border: '1px solid rgba(255,255,255,0.18)', borderRadius: 8,
    padding: '12px 18px', color: '#e8e4d9', fontSize: 13,
    fontFamily: "'Space Grotesk', sans-serif", background: 'transparent',
    cursor: 'pointer',
  };
  const activeBtn: React.CSSProperties = { ...btn, borderColor: '#f9a825', color: '#fbead2' };
  const input: React.CSSProperties = {
    border: '1px solid rgba(255,255,255,0.18)', borderRadius: 8,
    padding: '10px 12px', color: '#e8e4d9', fontSize: 13,
    fontFamily: "'Space Grotesk', sans-serif", background: 'rgba(255,255,255,0.04)',
    width: '100%', boxSizing: 'border-box',
  };

  return (
    <div style={{ minHeight: '100vh', background: '#0a0a0f', color: '#e8e4d9', padding: 24, fontFamily: "'Space Grotesk', sans-serif" }}>
      <h1 style={{ fontSize: 22, fontWeight: 300, letterSpacing: 2 }}>Local transport</h1>
      <p style={{ fontSize: 12, color: 'rgba(255,255,255,0.45)', maxWidth: 520 }}>
        ANDROID-PORT dev surface. Raw blob buttons below remain caller-supplied bytes only.
        Platform: {native ? 'native' : 'web (bridges inert)'} · contacts: {String(hasNativeContacts())} · ble: {String(bleAvailable())}
      </p>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', margin: '16px 0' }}>
        <button style={btn} onClick={onPick}>Pick contact</button>
        <button style={btn} onClick={onHost}>Host blob</button>
        <button style={btn} onClick={stopHosting}>Stop hosting</button>
        <button style={btn} onClick={onScan}>Scan peers</button>
        <button style={btn} onClick={onDrain}>Drain inbox</button>
      </div>

      {peers.length > 0 && (
        <div style={{ marginBottom: 16 }}>
          {peers.map((p) => (
            <div key={p.deviceId} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 6, fontSize: 13 }}>
              <code>{p.deviceId}</code> {p.name ?? ''}
              <span style={{ fontSize: 10, color: 'rgba(255,255,255,0.5)', flexBasis: '100%' }}>{peerAdvLines[p.deviceId] ?? 'no adv alias'}</span>
              <button style={btn} onClick={() => onPull(p.deviceId)}>pull</button>
              <button style={btn} onClick={() => onPush(p.deviceId)}>push</button>
              <button style={btn} onClick={() => onLw2Pull(p.deviceId)}>LW2 pull</button>
              <button style={btn} onClick={() => onLw2Push(p.deviceId)}>LW2 push</button>
              <button style={btn} onClick={() => onLw2PushCard(p.deviceId)}>LW2 push card</button>
            </div>
          ))}
        </div>
      )}

      <section style={{ maxWidth: 720, border: '1px solid rgba(249,168,37,0.24)', borderRadius: 12, padding: 16, margin: '18px 0', background: 'rgba(249,168,37,0.04)' }}>
        <h2 style={{ fontSize: 17, fontWeight: 400, letterSpacing: 1, marginTop: 0 }}>LW2 + Rotating-Alias Mesh</h2>
        <p style={{ fontSize: 12, color: '#fbead2', margin: '4px 0 12px' }}>
          Experimental LW2 PoC (pocCrypto stand-in) · branch exp/android-ble-lw2-mesh — not production TripleRatchet.
        </p>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
          {(['off', 'contacts', 'event'] as PresencePosture[]).map((p) => (
            <button key={p} style={posture === p ? activeBtn : btn} onClick={() => setPosture(p)}>
              {p === 'off' ? 'Off' : p === 'contacts' ? 'Contacts' : 'Event (PSK)'}
            </button>
          ))}
        </div>
        {posture === 'contacts' && (
          <p style={{ fontSize: 11, color: 'rgba(255,255,255,0.48)' }}>
            Contacts posture is selectable here, but contact-ring root/membership integration is not wired in this branch-local PoC.
          </p>
        )}

        <div style={{ display: 'grid', gap: 10, gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', marginBottom: 12 }}>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            Event passphrase
            <input style={input} value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />
          </label>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            Device label or 64-char hex demo fingerprint
            <input style={input} value={deviceLabel} onChange={(e) => setDeviceLabel(e.target.value)} />
          </label>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            LW2 message
            <input style={input} value={message} onChange={(e) => setMessage(e.target.value)} />
          </label>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12, alignItems: 'center' }}>
          <button style={deviceLabel === 'Phone A' ? activeBtn : btn} onClick={() => setDeviceLabel('Phone A')}>Phone A</button>
          <button style={deviceLabel === 'Phone B' ? activeBtn : btn} onClick={() => setDeviceLabel('Phone B')}>Phone B</button>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.58)', display: 'flex', gap: 6, alignItems: 'center' }}>
            <input type="checkbox" checked={coldStart} onChange={(e) => setColdStart(e.target.checked)} />
            Cold start (unbound)
          </label>
        </div>

        <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.62)', marginBottom: 12 }}>
          window <code>#{win}</code> · alias <code>{bytesToHex(alias)}</code> · demo fp <code>{bytesToHex(memberFp).slice(0, 16)}…</code>
          <br />{harnessLine}
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button style={btn} onClick={onLw2HostCard}>Host LW2 card</button>
          <button style={btn} onClick={onLw2HostEpoch}>Host LW2 epoch</button>
          <button style={btn} onClick={onLw2HostMessage}>Host LW2 message</button>
          <button style={btn} onClick={onLw2Drain}>LW2 drain</button>
        </div>
        <p style={{ fontSize: 11, color: 'rgba(255,255,255,0.45)', marginBottom: 0 }}>
          Quick two-phone path: choose complementary Phone A/B roles, use the same event passphrase, host the epoch on the
          lower-fp side, scan + LW2 pull on the other, then host/pull DATA. Wire logs report exact BLE packet and LW2 frame bytes.
        </p>
      </section>

      <pre style={{ fontSize: 11, color: 'rgba(255,255,255,0.55)', whiteSpace: 'pre-wrap' }}>
        {log.join('\n')}
      </pre>
    </div>
  );
}
