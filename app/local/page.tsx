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
  scanPeers, pullBlob, pullBlobSeries, pushBlob, bytesToB64,
  getHostingStatus,
  onHostingStoppedFromNotification,
  stopAllLocalRadio,
  stopScanning,
  type BleAliasScheduleEntry,
  type BlePeer,
} from '@/lib/android/ble';
import {
  ContactsMeshMatcher,
  loadRealMeshDirectory,
  type MeshContactEntry,
} from '@/lib/android/contacts-mesh-directory';
import {
  routeMessageSend,
  type NearbyPeerMatch,
} from '@/lib/android/ble-relay-router';
import { validateRelayOrigin } from '@/lib/android/relay-validation';
import { postRelayJson } from '@/lib/android/native-relay-http';
import {
  DEFAULT_LOCAL_RADIO_PREFS,
  LOCAL_RADIO_PREFS_EVENT,
  epochConfigForLocalRadioPrefs,
  loadLocalRadioPrefs,
  saveLocalRadioPrefs,
  type LocalRadioPrefs,
} from '@/lib/android/local-radio-prefs';
import {
  buildContactRecordFromVerifiedBleCard,
  buildSignedIdentityCard,
  packSignedCardForBle,
  readBleCardChunkHeader,
  unpackSignedCardFromBle,
  verifyBleReceivedCard,
  type BleCardVerifyResult,
} from '@/lib/android/ble-signed-card-exchange';
import {
  Lw2Session,
  pocCrypto,
  type Lw2SessionSnapshot,
} from '@/lib/messaging/lw2-experimental/lw2-session';
import {
  EpochDripSender,
  EpochDripReceiver,
  encodeDripPayload,
  decodeDripPayload,
  DEFAULT_SLICE_BYTES,
} from '@/lib/messaging/lw2-experimental/epoch-drip';
import type { SignedIdentityCard } from '@/lib/identity/identity-card-sign';
import { SVRNTY_BASE_URL } from '@/lib/config/domain';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import {
  createDemoLw2Harness,
  makeDemoCard,
  encodeDemoCard,
  deriveEventSessionSecret,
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
  hexToBytes,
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

interface MeshDirectoryState {
  ownerFp: string | null;
  ownerFp32: Uint8Array | null;
  ownerName: string | null;
  contacts: MeshContactEntry[];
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
  const [meshDirectory, setMeshDirectory] = useState<MeshDirectoryState | null>(null);
  const [selectedContactFp, setSelectedContactFp] = useState('');
  const [meshOnly, setMeshOnly] = useState(false);
  const [radioPrefs, setRadioPrefs] = useState<LocalRadioPrefs>(DEFAULT_LOCAL_RADIO_PREFS);
  const [relayUrl, setRelayUrl] = useState(() => (Capacitor.isNativePlatform() ? `${SVRNTY_BASE_URL}/api/relay` : '/api/relay'));
  const [nearbyContacts, setNearbyContacts] = useState<Record<string, NearbyPeerMatch>>({});
  const [cardPeerId, setCardPeerId] = useState('');
  const [bleCardVerify, setBleCardVerify] = useState<BleCardVerifyResult | null>(null);
  const nearbyContactsRef = useRef<Record<string, NearbyPeerMatch>>({});
  const harnessRef = useRef<HarnessState | null>(null);
  const chunkReassemblerRef = useRef<ChunkReassembler | null>(null);
  const say = (s: string) => setLog((l) => [`${new Date().toISOString().slice(11, 19)} ${s}`, ...l].slice(0, 80));

  async function reloadMeshDirectory() {
    const directory = await loadRealMeshDirectory();
    setMeshDirectory(directory);
    const openContacts = directory.contacts.filter((c) => !c.blocked);
    setSelectedContactFp((prior) => (
      prior && openContacts.some((c) => c.fingerprint === prior)
        ? prior
        : openContacts[0]?.fingerprint ?? ''
    ));
    say(
      directory.ownerFp
        ? `mesh directory: owner ${directory.ownerFp.slice(0, 16)}… · ${openContacts.length} open contact(s) · ${directory.contacts.length - openContacts.length} blocked excluded`
        : 'mesh directory: no local svrnty identity/contact book available; Event PSK demo identity remains active',
    );
  }

  const native = Capacitor.isNativePlatform();

  useEffect(() => {
    setNowTick(Date.now());
    setHydrated(true);
    const id = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const refresh = () => setRadioPrefs(loadLocalRadioPrefs());
    refresh();
    window.addEventListener(LOCAL_RADIO_PREFS_EVENT, refresh);
    window.addEventListener('storage', refresh);
    return () => {
      window.removeEventListener(LOCAL_RADIO_PREFS_EVENT, refresh);
      window.removeEventListener('storage', refresh);
    };
  }, []);

  useEffect(() => {
    setMeshOnly(radioPrefs.transportMode === 'mesh-only');
  }, [radioPrefs.transportMode]);

  useEffect(() => {
    if (!native) return;
    let disposed = false;
    let handle: { remove: () => Promise<void> } | null = null;
    void onHostingStoppedFromNotification(() => {
      void stopScanning().then(() => {
        if (!disposed) say('Local Radio stopped from notification — hosting and scanning stopped');
      });
    }).then((registration) => {
      if (disposed) void registration.remove();
      else handle = registration;
    });
    return () => {
      disposed = true;
      if (handle) void handle.remove();
    };
    // The listener is process-lifetime UI plumbing; say/native do not change independently.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const radioActiveRef = useRef<boolean | null>(null);
  useEffect(() => {
    const active = radioPrefs.enabled && radioPrefs.posture !== 'off';
    const wasActive = radioActiveRef.current;
    radioActiveRef.current = active;
    if (active) return;
    let cancelled = false;
    void stopAllLocalRadio().then(() => {
      if (!cancelled && wasActive === true) say('Local Radio Off — stopped BLE hosting and scanning');
    });
    return () => { cancelled = true; };
  }, [radioPrefs.enabled, radioPrefs.posture]);

  useEffect(() => {
    const storageKey = 'svrnty_exp_lw2_coldstart_v1';
    const api = {
      Lw2Session,
      pocCrypto,
      EpochDripSender,
      EpochDripReceiver,
      encodeDripPayload,
      decodeDripPayload,
      DEFAULT_SLICE_BYTES,
      SvrntyBle: { hostBlob, hostBlobs, stopHosting, getHostingStatus, stopAllLocalRadio, drainInbox, scanPeers, pullBlob, pullBlobSeries, pushBlob },
      createDemoCard: makeDemoCard,
      cardFrameOf: encodeDemoCard,
      deriveEventSessionSecret,
      bytesToHex,
      hexToBytes,
      storageKey,
      saveColdStartState(value: { session: Lw2SessionSnapshot; dripSender?: unknown; dripReceiver?: unknown }) {
        localStorage.setItem(storageKey, JSON.stringify(value));
      },
      loadColdStartRaw(): string | null {
        return localStorage.getItem(storageKey);
      },
      clearColdStartState() {
        localStorage.removeItem(storageKey);
      },
      restoreFromStorage(secretHex: string): { ok: true; session: Lw2Session; dripSender: EpochDripSender | null; dripReceiver: EpochDripReceiver | null; raw: unknown } | { ok: false; reason: string; cleared: boolean } {
        const text = localStorage.getItem(storageKey);
        if (!text) return { ok: false, reason: 'no persisted cold-start state', cleared: false };
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch (err) {
          localStorage.removeItem(storageKey);
          return { ok: false, reason: err instanceof Error ? err.message : String(err), cleared: true };
        }
        try {
          const root = parsed as { session?: unknown; dripSender?: unknown; dripReceiver?: unknown };
          if (!root || typeof root !== 'object' || !root.session) return { ok: false, reason: 'missing session snapshot', cleared: false };
          const restored = Lw2Session.tryRestore(root.session, pocCrypto(hexToBytes(secretHex)));
          if (!restored.ok) return { ok: false, reason: restored.reason, cleared: false };
          return {
            ok: true,
            session: restored.session,
            dripSender: root.dripSender ? EpochDripSender.fromState(root.dripSender as never) : null,
            dripReceiver: root.dripReceiver ? EpochDripReceiver.fromState(root.dripReceiver as never) : null,
            raw: root,
          };
        } catch (err) {
          return { ok: false, reason: err instanceof Error ? err.message : String(err), cleared: false };
        }
      },
    };
    (window as unknown as { __svrntyExpLw2Hw?: unknown }).__svrntyExpLw2Hw = api;
    return () => {
      const w = window as unknown as { __svrntyExpLw2Hw?: unknown };
      if (w.__svrntyExpLw2Hw === api) delete w.__svrntyExpLw2Hw;
    };
  }, []);

  useEffect(() => {
    void reloadMeshDirectory();
    // The directory loader is intentionally mount-only; Reload contacts is the explicit refresh path.
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
  const contactsMatcher = useMemo(() => {
    if (!meshDirectory?.ownerFp32) return null;
    return new ContactsMeshMatcher(meshDirectory.ownerFp32, meshDirectory.contacts, eventBootWindow());
  }, [meshDirectory]);
  const openMeshContacts = useMemo(
    () => (meshDirectory?.contacts ?? []).filter((contact) => !contact.blocked),
    [meshDirectory],
  );
  const blockedMeshContactCount = (meshDirectory?.contacts.length ?? 0) - openMeshContacts.length;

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
    const key = `${passphrase}\n${deviceLabel}\n${coldStart}\n${radioPrefs.loraProfile}`;
    if (harnessRef.current?.key === key) return harnessRef.current;
    const peerSeed = coldStart ? undefined : peerSeedForQuickRole();
    const epochConfig = epochConfigForLocalRadioPrefs(radioPrefs);
    const harness = await createDemoLw2Harness(passphrase, memberFp, peerSeed, epochConfig);
    const epochFrame = harness.bindResult?.kind === 'card-bound' ? harness.bindResult.maybeEpoch : null;
    const state = { key, harness, epochFrame };
    harnessRef.current = state;
    setHarnessLine(
      `LW2 harness ready · card fp ${bytesToHex(harness.card.fromFp).slice(0, 16)}… · ` +
      `${peerSeed ? 'deterministic peer card bound' : 'no deterministic peer card'} · ` +
      `${epochFrame ? `epoch minted (${epochFrame.length}B)` : 'no epoch minted locally'} · ` +
      `${radioPrefs.loraProfile} profile ΔT ${Math.round((epochConfig.deltaTms ?? 0) / 3_600_000)}h`,
    );
    return state;
  }

  function requireMeshPosture(): boolean {
    if (!radioPrefs.enabled) {
      say('Local radio is Off in Settings — enable Local radio first');
      return false;
    }
    if (posture === 'event') return true;
    if (posture === 'contacts') {
      if (contactsMatcher && openMeshContacts.some((contact) => contact.fingerprint === selectedContactFp)) return true;
      say('contacts posture selected — load the contact book and select a non-blocked contact first');
      return false;
    }
    say('presence posture is off — select Event (PSK) or Contacts for the demo wire');
    return false;
  }

  function requireEventPosture(): boolean {
    return requireMeshPosture();
  }

  function packForWire(lw2Bytes: Uint8Array): { packet: Uint8Array; alias8: Uint8Array; mac8: Uint8Array; win: number } {
    const w = currentWindow();
    if (posture === 'contacts' && contactsMatcher && selectedContactFp) {
      const contactAlias = contactsMatcher.aliasForContact(selectedContactFp, w);
      const contactMac = contactAlias
        ? contactsMatcher.macForContact(selectedContactFp, w, lw2Bytes)
        : null;
      if (contactAlias && contactMac) {
        return {
          packet: packMeshBlePacket(contactAlias, lw2Bytes),
          alias8: contactAlias,
          mac8: contactMac,
          win: w,
        };
      }
      throw new Error('pairwise contact alias unavailable for selected contact');
    }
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
    const ingressWindow = currentWindow();
    let recognized = aliasRatchet.recognize(candidateFps, unpacked.alias8, ingressWindow);
    let contactRecognized: { contact: MeshContactEntry; window: number } | null = null;
    if (!recognized && posture === 'contacts' && contactsMatcher) {
      contactRecognized = contactsMatcher.recognize(unpacked.alias8, ingressWindow);
      if (contactRecognized) recognized = { memberFp32: contactRecognized.contact.fp32, window: contactRecognized.window };
    }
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
    const contactMac = contactRecognized && contactsMatcher
      ? contactsMatcher.macForContact(contactRecognized.contact.fingerprint, recognized.window, lw2Bytes)
      : null;
    const mac = contactMac ?? aliasRatchet.macFor(recognized.window, lw2Bytes);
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
    setCardPeerId((prior) => (prior && p.some((peer) => peer.deviceId === prior) ? prior : p[0]?.deviceId ?? ''));
    say(`scan done: ${p.length} svrnty peer(s)`);
    const lines: Record<string, string> = {};
    const nearby: Record<string, NearbyPeerMatch> = {};
    const scanWindow = currentWindow();
    for (const peer of p) {
      let line = 'no adv alias';
      if (peer.advAlias) {
        if (posture === 'contacts') {
          const rec = contactsMatcher?.recognize(peer.advAlias, scanWindow) ?? null;
          if (rec) {
            line = `adv alias ${bytesToHex(peer.advAlias)} · RECOGNIZED (${rec.contact.displayName} · fp ${rec.contact.fingerprint.slice(0, 16)}… · w#${rec.window})`;
            nearby[rec.contact.fingerprint] = {
              contact: rec.contact,
              bleAddress: peer.deviceId,
              window: rec.window,
              matchedBy: 'contacts',
            };
          } else {
            line = `adv alias ${bytesToHex(peer.advAlias)} · UNKNOWN (opaque noise)`;
          }
        } else {
          const rec = aliasRatchet.recognize(candidateFps, peer.advAlias, scanWindow);
          line = rec
            ? `adv alias ${bytesToHex(peer.advAlias)} · RECOGNIZED (${fpDescription(rec.memberFp32)} · w#${rec.window})`
            : `adv alias ${bytesToHex(peer.advAlias)} · UNKNOWN (opaque noise)`;
        }
      }
      lines[peer.deviceId] = line;
      say(`scan-only ${peer.deviceId}: ${line}`);
    }
    nearbyContactsRef.current = nearby;
    setNearbyContacts(nearby);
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

  function presenceAliasSchedule(): BleAliasScheduleEntry[] {
    const firstWindow = currentWindow();
    const aliases = posture === 'contacts' && contactsMatcher && selectedContactFp
      ? contactsMatcher.futureAliasesForContact(selectedContactFp, firstWindow, 12)
      : aliasRatchet.futureAliases(memberFp, firstWindow, 12);
    if (!aliases) throw new Error('future presence alias schedule unavailable');
    return aliases.map((alias8, index) => ({
      startAtMs: (firstWindow + index) * 300_000,
      aliasB64: bytesToB64(alias8),
    }));
  }

  async function hostLw2Frame(frame: Uint8Array, label: string) {
    const packed = packForWire(frame);
    const aliasSchedule = presenceAliasSchedule();
    if (packed.packet.length <= BLE_READ_VALUE_CAP) {
      await hostBlob(packed.packet, packed.alias8, aliasSchedule);
      say(`hosting ${label}: wire ${packed.packet.length}B (SM 10B + LW2 ${frame.length}B) · w${packed.win} · alias ${bytesToHex(packed.alias8)} · mac ${bytesToHex(packed.mac8)}`);
      return;
    }
    const chunks = chunkLw2Frame(frame, LW2_BLE_CHUNK_MTU);
    const packets = chunks.map((chunk) => packMeshBlePacket(packed.alias8, chunk));
    const oversize = packets.find((packet) => packet.length > BLE_READ_VALUE_CAP);
    if (oversize) throw new Error(`chunked BLE wire ${oversize.length}B exceeds ${BLE_READ_VALUE_CAP}B read cap`);
    await hostBlobs(packets, packed.alias8, aliasSchedule);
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

  async function hostSignedCardOverBle(card: SignedIdentityCard, label: string) {
    const started = performance.now();
    const chunks = packSignedCardForBle(card);
    const wireBytes = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
    const payloadBytes = chunks.reduce((sum, chunk) => sum + Math.max(0, chunk.length - 8), 0);
    await hostBlobs(chunks);
    const elapsed = Math.round(performance.now() - started);
    setBleCardVerify(null);
    say(
      `SIGNED-CARD HOST ${label}: SC01 ${chunks.length} chunk(s) · payload ${payloadBytes}B · wire ${wireBytes}B · ` +
      `elapsed ${elapsed}ms · fp ${card.identity.fingerprint} · name ${card.identity.display_name || '(unnamed)'}`,
    );
  }

  async function onHostMySignedCard() {
    try {
      say('SIGNED-CARD local identity: loading active identity and unlocked key…');
      const store = await import('@/lib/identity/client-store');
      const activeFp = await store.getActiveFingerprint();
      const identities = await store.listIdentities();
      const record = identities.find((identity) => identity.fingerprint === activeFp) ?? identities[0];
      if (!record) {
        say('SIGNED-CARD HOST failed: no local svrnty identity on this device; use the clearly labeled ephemeral test-card button');
        return;
      }
      const identity = await store.loadIdentity(record.fingerprint);
      if (!identity) throw new Error('active identity record is unreadable');
      const key = await store.loadKey(record.fingerprint);
      if (!key) throw new Error('identity key unavailable or session locked');
      const card = await buildSignedIdentityCard(identity, key.privateKey, key.passphrase);
      await hostSignedCardOverBle(card, 'local identity');
    } catch (e) {
      say(`SIGNED-CARD HOST local identity failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function buildEphemeralSignedTestCard(): Promise<SignedIdentityCard> {
    const openpgp = await import('openpgp');
    const { generatePQKeypairBundle, uint8ToBase64 } = await import('@/lib/crypto/pq');
    const { mintCanonicalFingerprint } = await import('@/lib/identity/fingerprint');
    const label = `${deviceLabel || 'Phone'} ephemeral BLE test`;
    const passphrase = `ephemeral-${Date.now()}`;
    const { privateKey, publicKey } = await openpgp.generateKey({
      type: 'ecc',
      // @ts-expect-error openpgp v6 curve-type wart: ed25519 is valid at runtime.
      curve: 'ed25519',
      userIDs: [{ name: label, email: 'ephemeral-ble-test@example.invalid' }],
      passphrase,
      format: 'armored',
    });
    const pq = generatePQKeypairBundle();
    const locked = await openpgp.readPrivateKey({ armoredKey: privateKey });
    const unlocked = locked.isDecrypted() ? locked : await openpgp.decryptKey({ privateKey: locked, passphrase });
    const { fingerprint } = await mintCanonicalFingerprint({
      decryptedIdentityKey: unlocked,
      kemPublicKey: pq.kem.publicKey,
      sigPublicKey: pq.signing.publicKey,
    });
    return buildSignedIdentityCard({
      identity: {
        fingerprint,
        public_key: publicKey,
        display_name: label,
        email: 'ephemeral-ble-test@example.invalid',
      },
      post_quantum: {
        kem_public_key: uint8ToBase64(pq.kem.publicKey),
        sig_public_key: uint8ToBase64(pq.signing.publicKey),
      },
      next_authority_commitment: '',
    }, privateKey, passphrase);
  }

  async function onHostEphemeralSignedTestCard() {
    try {
      const started = performance.now();
      say('SIGNED-CARD ephemeral: generating real OpenPGP + PQ test keys and signing a throwaway card…');
      const card = await buildEphemeralSignedTestCard();
      const elapsed = Math.round(performance.now() - started);
      say(`SIGNED-CARD ephemeral generated: fp ${card.identity.fingerprint} · keygen+sign ${elapsed}ms`);
      await hostSignedCardOverBle(card, 'ephemeral test identity');
    } catch (e) {
      say(`SIGNED-CARD HOST ephemeral failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onPullVerifyPeerCard() {
    const peer = peers.find((candidate) => candidate.deviceId === cardPeerId) ?? peers[0];
    if (!peer) {
      say('SIGNED-CARD PULL failed: scan peers first');
      return;
    }
    try {
      const started = performance.now();
      const seen = new Set<number>();
      const blobs = await pullBlobSeries(peer.deviceId, (blob) => {
        try {
          const header = readBleCardChunkHeader(blob);
          seen.add(header.seq);
          return seen.size < header.total;
        } catch {
          return false;
        }
      }, 160);
      const pullElapsed = Math.round(performance.now() - started);
      const wireBytes = blobs.reduce((sum, blob) => sum + blob.length, 0);
      const payloadBytes = blobs.reduce((sum, blob) => sum + Math.max(0, blob.length - 8), 0);
      say(`SIGNED-CARD PULL ${peer.deviceId}: SC01 ${blobs.length} chunk read(s) · payload ${payloadBytes}B · wire ${wireBytes}B · pull ${pullElapsed}ms`);
      const card = unpackSignedCardFromBle(blobs);
      const cardFp = card.identity.fingerprint.trim().toLowerCase();
      const existing = meshDirectory?.contacts.find((contact) => contact.fingerprint === cardFp);
      const verifyStarted = performance.now();
      const result = await verifyBleReceivedCard(card, {
        ...(meshDirectory?.ownerFp ? { ownFingerprint: meshDirectory.ownerFp } : {}),
        ...(existing?.blocked ? { existingBlocked: true } : {}),
      });
      const verifyElapsed = Math.round(performance.now() - verifyStarted);
      setBleCardVerify(result);
      const suite = result.disposition.suite ? ` · suite ${result.disposition.suite}` : '';
      if (result.ok) {
        say(
          `SIGNED-CARD VERIFIED branch ${result.disposition.branch}${suite} · fp ${card.identity.fingerprint} · ` +
          `name ${card.identity.display_name || '(unnamed)'} · verify ${verifyElapsed}ms · total ${Math.round(performance.now() - started)}ms`,
        );
      } else if (result.tamperAlarm) {
        say(`SIGNED-CARD LOUD TAMPER ALARM: ${result.reason} · fp ${card.identity.fingerprint} · verify ${verifyElapsed}ms`);
      } else {
        say(`SIGNED-CARD REFUSED: ${result.reason} · fp ${card.identity.fingerprint} · verify ${verifyElapsed}ms`);
      }
    } catch (e) {
      setBleCardVerify(null);
      say(`SIGNED-CARD PULL/VERIFY failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onAcceptVerifiedBleCard() {
    if (!bleCardVerify?.ok) {
      say('SIGNED-CARD SAVE refused: no verified card is waiting for explicit consent');
      return;
    }
    const ownerFp = meshDirectory?.ownerFp;
    if (!ownerFp) {
      say('SIGNED-CARD SAVE refused: no local owner identity/contact book is unlocked on this device');
      return;
    }
    try {
      const store = await import('@/lib/identity/client-store');
      const payload = buildContactRecordFromVerifiedBleCard(bleCardVerify);
      const saved = await store.addContact(ownerFp, payload);
      say(`SIGNED-CARD SAVED as known contact: ${saved.name || '(unnamed)'} · fp ${saved.fingerprint} · trust_level ${saved.trust_level}`);
      await reloadMeshDirectory();
    } catch (e) {
      say(`SIGNED-CARD SAVE failed: ${e instanceof Error ? e.message : e}`);
    }
  }

  async function onAutoRouteSend() {
    const contact = openMeshContacts.find((c) => c.fingerprint === selectedContactFp);
    if (!contact) {
      say('AUTO-ROUTE Failed/Blocked: no non-blocked contact selected');
      return;
    }
    try {
      const state = await ensureHarness();
      const encoded = await encodeFlatData(state.harness.session, utf8(message));
      const routeWindow = currentWindow();
      let alias8: Uint8Array | null = null;
      if (contactsMatcher) {
        alias8 = contactsMatcher.aliasForContact(contact.fingerprint, routeWindow);
      }
      if (!alias8) throw new Error('pairwise contact alias unavailable for selected contact');
      const payload = packMeshBlePacket(alias8, encoded.frame);
      const result = await routeMessageSend(contact, payload, {
        isBlocked: (fingerprint) => {
          const current = meshDirectory?.contacts.find((c) => c.fingerprint === fingerprint.trim().toLowerCase());
          return !current || current.blocked;
        },
        findNearbyPeer: (fingerprint) => nearbyContactsRef.current[fingerprint.trim().toLowerCase()] ?? null,
        sendViaBle: async (match, bytes) => {
          await pushBlob(match.bleAddress, bytes);
          return { bytes: bytes.length };
        },
        sendViaRelay: async (target, bytes) => {
          const validated = validateRelayOrigin(relayUrl, Capacitor.isNativePlatform());
          if (!validated.ok) throw new Error(validated.error);
          const accepted = await postRelayJson({
            url: validated.endpoint,
            body: JSON.stringify({
              mailbox_id: deriveMailboxId(target.fingerprint),
              blob: bytesToB64(bytes),
            }),
            kind: 'envelope',
            meshOnly,
            allowedOrigin: validated.origin,
          });
          if (!accepted.ok) throw new Error(accepted.error);
          return { status: accepted.status };
        },
      }, { allowRelayFallback: !meshOnly, meshOnly });

      if (result.delivered && result.channel === 'ble') {
        say(`AUTO-ROUTE BLE write accepted by peer GATT inbox (${result.bleBytes ?? payload.length}B) for ${contact.displayName} — local GATT acceptance only, NOT recipient read confirmation · LW2 PoC frame ${encoded.wireBytes}B`);
      } else if (result.delivered && result.fallbackFrom === 'ble') {
        say(`AUTO-ROUTE BLE→Relay fallback accepted by remote mailbox API (status=queued, HTTP ${result.relayStatus}) for ${contact.displayName} — not just local queueing; NOT recipient delivery or read confirmation · BLE failed: ${result.fallbackReason}`);
      } else if (result.delivered) {
        say(`AUTO-ROUTE Relay accepted by remote mailbox API (status=queued, HTTP ${result.relayStatus}) for ${contact.displayName} — not just local queueing; NOT recipient delivery or read confirmation · opaque LW2 PoC payload ${payload.length}B`);
      } else {
        const why = result.error ?? 'unknown route failure';
        const fallback = result.fallbackReason ? ` · BLE first failed: ${result.fallbackReason}` : '';
        say(`AUTO-ROUTE Failed/Blocked for ${contact.displayName}: ${why}${fallback}`);
      }
    } catch (e) {
      say(`AUTO-ROUTE Failed/Blocked: ${e instanceof Error ? e.message : e}`);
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

      <section style={{ maxWidth: 720, border: '1px solid rgba(125,211,252,0.24)', borderRadius: 12, padding: 16, margin: '18px 0', background: 'rgba(125,211,252,0.04)' }}>
        <h2 style={{ fontSize: 17, fontWeight: 400, letterSpacing: 1, marginTop: 0 }}>Contacts & Auto BLE ↔ Relay</h2>
        <p style={{ fontSize: 11, color: 'rgba(255,255,255,0.48)' }}>
          Experimental presence/router seam. Payloads handed to the router are opaque LW2 PoC frames; this card does not implement production messaging or production contact-ring key agreement.
        </p>
        <div style={{ fontSize: 12, color: 'rgba(255,255,255,0.62)', marginBottom: 10 }}>
          {meshDirectory?.ownerFp ? (
            <>owner <code>{meshDirectory.ownerFp.slice(0, 20)}…</code>{meshDirectory.ownerName ? ` · ${meshDirectory.ownerName}` : ''}</>
          ) : (
            'No local svrnty identity yet — using Event PSK demo identity'
          )}
          <br />{openMeshContacts.length} non-blocked contact(s) · {blockedMeshContactCount} blocked excluded
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
          <button style={btn} onClick={reloadMeshDirectory}>Reload contacts</button>
        </div>
        {openMeshContacts.length > 0 ? (
          <div style={{ display: 'grid', gap: 8, marginBottom: 12 }}>
            {openMeshContacts.map((contact) => (
              <div key={contact.fingerprint} style={{ fontSize: 12, color: 'rgba(255,255,255,0.62)' }}>
                <code>{contact.fingerprint.slice(0, 14)}…</code> {contact.displayName}
                <span style={{ marginLeft: 8, color: '#fbead2' }}>{contact.trustLevel}</span>
                {contact.hasPqKem ? <span style={{ marginLeft: 8, color: 'rgba(255,255,255,0.44)' }}>pq-kem</span> : null}
                {nearbyContacts[contact.fingerprint] ? (
                  <span style={{ marginLeft: 8, color: '#7dd3fc' }}>Nearby BLE {nearbyContacts[contact.fingerprint].bleAddress}</span>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <p style={{ fontSize: 12, color: 'rgba(255,255,255,0.45)' }}>No non-blocked real contacts available on this device.</p>
        )}
        <div style={{ display: 'grid', gap: 10, gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', marginBottom: 12 }}>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            Contact
            <select style={input} value={selectedContactFp} onChange={(e) => setSelectedContactFp(e.target.value)}>
              <option value=''>Select contact</option>
              {openMeshContacts.map((contact) => (
                <option key={contact.fingerprint} value={contact.fingerprint}>{contact.displayName} · {contact.fingerprint.slice(0, 12)}…</option>
              ))}
            </select>
          </label>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            Relay URL
            <input style={input} value={relayUrl} onChange={(e) => setRelayUrl(e.target.value)} />
          </label>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.58)', display: 'flex', gap: 6, alignItems: 'center' }}>
            <input
              type="checkbox"
              checked={meshOnly}
              onChange={(e) => saveLocalRadioPrefs({
                ...radioPrefs,
                transportMode: e.target.checked ? 'mesh-only' : 'auto',
              })}
            />
            Mesh-Only (no relay fallback)
          </label>
          <button style={btn} onClick={onAutoRouteSend}>Send (Auto BLE → Relay)</button>
        </div>
      </section>

      <section style={{ maxWidth: 720, border: '1px solid rgba(74,222,128,0.24)', borderRadius: 12, padding: 16, margin: '18px 0', background: 'rgba(74,222,128,0.04)' }}>
        <h2 style={{ fontSize: 17, fontWeight: 400, letterSpacing: 1, marginTop: 0 }}>Signed Contact Card Exchange (BLE)</h2>
        <p style={{ fontSize: 11, color: 'rgba(255,255,255,0.48)' }}>
          Experimental SC01 carrier for fleet-owned signed identity cards. Ephemeral test identities are throwaway, but their OpenPGP signatures and verification are real.
        </p>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
          <button style={btn} onClick={onHostMySignedCard}>Host My Signed Card (BLE)</button>
          <button style={btn} onClick={onHostEphemeralSignedTestCard}>Host Ephemeral Signed Test Card (BLE)</button>
        </div>
        <div style={{ display: 'grid', gap: 10, gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', marginBottom: 12 }}>
          <label style={{ fontSize: 11, color: 'rgba(255,255,255,0.52)' }}>
            BLE card peer
            <select style={input} value={cardPeerId} onChange={(e) => setCardPeerId(e.target.value)}>
              <option value=''>Scan peers first</option>
              {peers.map((peer) => (
                <option key={peer.deviceId} value={peer.deviceId}>{peer.deviceId}{peer.name ? ` · ${peer.name}` : ''}</option>
              ))}
            </select>
          </label>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 12 }}>
          <button style={btn} disabled={!cardPeerId} onClick={onPullVerifyPeerCard}>Pull & Verify Peer Card (BLE)</button>
          <button style={btn} disabled={!bleCardVerify?.ok || !meshDirectory?.ownerFp} onClick={onAcceptVerifiedBleCard}>Accept & Save as Known Contact</button>
        </div>
        {bleCardVerify ? (
          <div style={{
            border: `1px solid ${bleCardVerify.tamperAlarm ? 'rgba(248,113,113,0.7)' : bleCardVerify.ok ? 'rgba(74,222,128,0.45)' : 'rgba(249,168,37,0.45)'}`,
            borderRadius: 8,
            padding: 10,
            fontSize: 12,
            color: bleCardVerify.tamperAlarm ? '#fecaca' : 'rgba(255,255,255,0.68)',
            overflowWrap: 'anywhere',
          }}>
            <strong>{bleCardVerify.tamperAlarm ? 'LOUD TAMPER ALARM' : bleCardVerify.ok ? 'Verified signed card' : 'Card refused'}</strong>
            <br />{bleCardVerify.reason}
            <br />fingerprint <code>{bleCardVerify.card.identity.fingerprint}</code>
            <br />name {bleCardVerify.card.identity.display_name || '(unnamed)'} · branch {String(bleCardVerify.disposition.branch)}{bleCardVerify.disposition.suite ? ` · ${bleCardVerify.disposition.suite}` : ''}
            {!meshDirectory?.ownerFp && bleCardVerify.ok ? <><br />Save disabled: no local owner identity/contact book is unlocked.</> : null}
          </div>
        ) : (
          <p style={{ fontSize: 12, color: 'rgba(255,255,255,0.45)', marginBottom: 0 }}>No peer card verified yet.</p>
        )}
      </section>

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
            Contacts posture scan recognition uses the local contact book projection above. Hosting advertises the selected contact's pairwise alias (one pairwise alias at a time); LW2 encryption remains the Event PSK demo harness.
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
