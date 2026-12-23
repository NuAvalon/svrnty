// src/lib/android/ble.ts — ANDROID-PORT
// BLE local transport: peripheral leg via the native SvrntyBle plugin,
// central leg via @capacitor-community/bluetooth-le.
//
// WHAT MOVES: only already-sealed blobs — the exact bytes the app would POST
// to a relay's dumb mailbox. This module is a byte pipe. It never sees,
// creates, or modifies key material; the envelope format is untouched.
// (Seam note for fleet review: relay.ts speaks HTTP to /api/relay; this
// module is the same shape over BLE — a Transport abstraction both could
// implement is the clean merge point.)
import { Capacitor, registerPlugin, type PluginListenerHandle } from '@capacitor/core';
import { BleClient, numbersToDataView, dataViewToNumbers } from '@capacitor-community/bluetooth-le';

const SERVICE_UUID = '5a7a0001-4f66-4e61-8f4d-8b7f3a1c2e55';
const CHAR_OUTBOX_UUID = '5a7a0002-4f66-4e61-8f4d-8b7f3a1c2e55';
const CHAR_INBOX_UUID = '5a7a0003-4f66-4e61-8f4d-8b7f3a1c2e55';

export type BleAliasScheduleEntry = { startAtMs: number; aliasB64: string };
export const BLE_ALIAS_WINDOW_DURATION_MS = 300_000;

export type BleAdapterState = {
  supported: boolean;
  enabled: boolean;
  advertisingSupported: boolean;
  hosting: boolean;
  serviceRunning: boolean;
  pendingInboxCount?: number;
  passiveScanning?: boolean;
};

export type BleHostingStatus = {
  hosting: boolean;
  advertising: boolean;
  serviceRunning: boolean;
  exhausted: boolean;
  currentAliasHex?: string;
  currentWindowEndMs?: number;
  lastNotificationStopAtMs?: number;
  rotationCount: number;
  scheduledRemaining: number;
  pendingInboxCount?: number;
  passiveScanning?: boolean;
};

export type BleReceivedEnvelope = {
  payload: Uint8Array;
  fromDevice: string;
  receivedAtMs: number;
};

export type BlePassiveSighting = {
  alias: Uint8Array;
  rssi: number;
  seenAtMs: number;
};

interface SvrntyBlePlugin {
  startHosting(opts: { payloadB64: string; aliasB64?: string; aliasSchedule?: BleAliasScheduleEntry[]; windowDurationMs: number }): Promise<{ hosting: boolean; bytes: number }>;
  startHostingChunks(opts: { payloadsB64: string[]; aliasB64?: string; aliasSchedule?: BleAliasScheduleEntry[]; windowDurationMs: number }): Promise<{ hosting: boolean; bytes: number }>;
  stopHosting(): Promise<void>;
  getHostingStatus(): Promise<BleHostingStatus>;
  drainInbox(): Promise<{ pending: boolean; payloadB64?: string; fromDevice?: string; receivedAtMs?: number }>;
  takePendingEnvelope(): Promise<{ payloadB64: string | null; fromDevice?: string; receivedAtMs?: number; remaining: number }>;
  drainPendingEnvelopes(): Promise<{ envelopes: Array<{ payloadB64: string; fromDevice: string; receivedAtMs: number }>; droppedCount: number }>;
  startPassiveScan(): Promise<{ scanning: boolean }>;
  stopPassiveScan(): Promise<{ scanning: boolean }>;
  getPassiveSightings(): Promise<{ scanning: boolean; sightings: Array<{ aliasB64: string; rssi: number; seenAtMs: number }> }>;
  getAdapterState(): Promise<BleAdapterState>;
  addListener(eventName: 'stopFromNotification', listenerFunc: (event: { atMs: number }) => void): Promise<PluginListenerHandle>;
  addListener(eventName: 'peerSighted', listenerFunc: (event: { aliasB64: string; rssi: number; seenAtMs: number }) => void): Promise<PluginListenerHandle>;
}

const native = registerPlugin<SvrntyBlePlugin>('SvrntyBle');

export function bleAvailable(): boolean {
  return Capacitor.isNativePlatform();
}

export function hasNativeBle(): boolean {
  return bleAvailable();
}

export const BLE_ADAPTER_UNAVAILABLE: BleAdapterState = {
  supported: false,
  enabled: false,
  advertisingSupported: false,
  hosting: false,
  serviceRunning: false,
  pendingInboxCount: 0,
  passiveScanning: false,
};

export async function getBleAdapterState(): Promise<BleAdapterState> {
  if (!bleAvailable()) return { ...BLE_ADAPTER_UNAVAILABLE };
  try {
    const state = await native.getAdapterState();
    return {
      ...BLE_ADAPTER_UNAVAILABLE,
      ...state,
      pendingInboxCount: state.pendingInboxCount ?? 0,
      passiveScanning: state.passiveScanning ?? false,
    };
  } catch {
    return { ...BLE_ADAPTER_UNAVAILABLE };
  }
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Peripheral: advertise + serve `payload` on the outbox characteristic. */
export async function hostBlob(
  payload: Uint8Array,
  alias8?: Uint8Array,
  aliasSchedule?: BleAliasScheduleEntry[],
): Promise<void> {
  await native.startHosting({
    payloadB64: bytesToB64(payload),
    windowDurationMs: BLE_ALIAS_WINDOW_DURATION_MS,
    ...(alias8 ? { aliasB64: bytesToB64(alias8) } : {}),
    ...(aliasSchedule ? { aliasSchedule } : {}),
  });
}

export async function stopHosting(): Promise<void> {
  await native.stopHosting();
}

/** Peripheral: advertise + serve a sequence of small blobs. Each remote read
 *  receives the next blob for that reader; Android central reads cannot pull
 *  more than one 512-byte characteristic value. */
export async function hostBlobs(
  payloads: Uint8Array[],
  alias8?: Uint8Array,
  aliasSchedule?: BleAliasScheduleEntry[],
): Promise<void> {
  await native.startHostingChunks({
    payloadsB64: payloads.map(bytesToB64),
    windowDurationMs: BLE_ALIAS_WINDOW_DURATION_MS,
    ...(alias8 ? { aliasB64: bytesToB64(alias8) } : {}),
    ...(aliasSchedule ? { aliasSchedule } : {}),
  });
}

export async function getHostingStatus(): Promise<BleHostingStatus> {
  const status = await native.getHostingStatus();
  return {
    ...status,
    pendingInboxCount: status.pendingInboxCount ?? 0,
    passiveScanning: status.passiveScanning ?? false,
  };
}

/** Subscribe to the foreground-service notification Stop action. */
export function onHostingStoppedFromNotification(
  listener: (event: { atMs: number }) => void,
): Promise<PluginListenerHandle> {
  return native.addListener('stopFromNotification', listener);
}

/** Peripheral: pull the next deposited blob a remote peer wrote to us. */
export async function drainInbox(): Promise<{ payload: Uint8Array; fromDevice: string } | null> {
  const r = await native.drainInbox();
  if (!r.pending || !r.payloadB64) return null;
  return { payload: b64ToBytes(r.payloadB64), fromDevice: r.fromDevice ?? '' };
}

/** Peripheral: dequeue one deposited envelope with queue metadata. */
export async function takePendingEnvelope(): Promise<{ envelope: BleReceivedEnvelope | null; remaining: number }> {
  if (!bleAvailable()) return { envelope: null, remaining: 0 };
  try {
    const r = await native.takePendingEnvelope();
    if (!r.payloadB64) return { envelope: null, remaining: r.remaining ?? 0 };
    return {
      envelope: {
        payload: b64ToBytes(r.payloadB64),
        fromDevice: r.fromDevice ?? '',
        receivedAtMs: r.receivedAtMs ?? 0,
      },
      remaining: r.remaining ?? 0,
    };
  } catch {
    return { envelope: null, remaining: 0 };
  }
}

/** Peripheral: drain all queued deposits and report native drops. */
export async function drainPendingEnvelopes(): Promise<{ envelopes: BleReceivedEnvelope[]; droppedCount: number }> {
  if (!bleAvailable()) return { envelopes: [], droppedCount: 0 };
  try {
    const r = await native.drainPendingEnvelopes();
    return {
      envelopes: (r.envelopes ?? []).map((envelope) => ({
        payload: b64ToBytes(envelope.payloadB64),
        fromDevice: envelope.fromDevice ?? '',
        receivedAtMs: envelope.receivedAtMs ?? 0,
      })),
      droppedCount: r.droppedCount ?? 0,
    };
  } catch {
    return { envelopes: [], droppedCount: 0 };
  }
}

/** Start the foreground-service-backed low-power passive scan. */
export async function startPassiveScan(): Promise<boolean> {
  if (!bleAvailable()) return false;
  try {
    return (await native.startPassiveScan()).scanning === true;
  } catch {
    return false;
  }
}

export async function stopPassiveScan(): Promise<boolean> {
  if (!bleAvailable()) return false;
  try {
    await native.stopPassiveScan();
    return true;
  } catch {
    return false;
  }
}

export async function getPassiveSightings(): Promise<{ scanning: boolean; sightings: BlePassiveSighting[] }> {
  if (!bleAvailable()) return { scanning: false, sightings: [] };
  try {
    const r = await native.getPassiveSightings();
    return {
      scanning: r.scanning === true,
      sightings: (r.sightings ?? []).map((sighting) => ({
        alias: b64ToBytes(sighting.aliasB64),
        rssi: sighting.rssi ?? 0,
        seenAtMs: sighting.seenAtMs ?? 0,
      })),
    };
  } catch {
    return { scanning: false, sightings: [] };
  }
}

export interface BlePeer {
  deviceId: string;
  name?: string;
  advAlias?: Uint8Array;
}

function advertisedAlias(serviceData?: { [key: string]: DataView }): Uint8Array | undefined {
  if (!serviceData) return undefined;
  for (const [uuid, value] of Object.entries(serviceData)) {
    if (uuid.toLowerCase() === SERVICE_UUID && value?.byteLength === 8) {
      return new Uint8Array(dataViewToNumbers(value));
    }
  }
  return undefined;
}

let activeScanCancel: (() => void) | null = null;

/** Stop any in-flight svrnty scan immediately. Safe when no scan is active. */
export async function stopScanning(): Promise<void> {
  const cancel = activeScanCancel;
  activeScanCancel = null;
  cancel?.();
  await BleClient.stopLEScan().catch(() => {});
}

/** Central: scan for svrnty hosts (SERVICE_UUID in the advertisement). */
export async function scanPeers(timeoutMs = 8000): Promise<BlePeer[]> {
  if (activeScanCancel) await stopScanning();
  const found = new Map<string, BlePeer>();
  await BleClient.initialize();
  await BleClient.requestLEScan(
    { services: [SERVICE_UUID], allowDuplicates: false },
    (r) => {
      const prior = found.get(r.device.deviceId);
      const advAlias = advertisedAlias(r.serviceData) ?? prior?.advAlias;
      found.set(r.device.deviceId, {
        deviceId: r.device.deviceId,
        name: r.device.name ?? undefined,
        ...(advAlias ? { advAlias } : {}),
      });
    },
  );
  let timer: ReturnType<typeof setTimeout> | null = null;
  await new Promise<void>((resolve) => {
    activeScanCancel = () => {
      if (timer) clearTimeout(timer);
      resolve();
    };
    timer = setTimeout(() => {
      activeScanCancel = null;
      resolve();
    }, timeoutMs);
  });
  activeScanCancel = null;
  if (timer) clearTimeout(timer);
  await BleClient.stopLEScan().catch(() => {});
  return [...found.values()];
}

/** Stop every local radio leg owned by this module. */
export async function stopAllLocalRadio(): Promise<void> {
  await Promise.allSettled([stopScanning(), stopHosting()]);
}

// The notification Stop action is process-level radio-off behavior, not a
// /local-page-only behavior. Keep one module-lifetime listener so an active
// central scan is cancelled even when the visible UI is Contacts or Settings.
if (Capacitor.isNativePlatform()) {
  void native.addListener('stopFromNotification', () => {
    void stopScanning();
  });
}

async function connectWithFreshServices(deviceId: string): Promise<void> {
  await BleClient.connect(deviceId);
  // Android can otherwise complete connect() with a stale/empty service cache
  // on rapid reconnects, after which every custom characteristic is missing.
  await BleClient.discoverServices(deviceId);
}

/** Central: read a host's outbox blob. Android caps one characteristic read
 *  at 512 bytes; larger logical frames must use pullBlobSeries below. */
export async function pullBlob(deviceId: string): Promise<Uint8Array> {
  await connectWithFreshServices(deviceId);
  try {
    const view = await BleClient.read(deviceId, SERVICE_UUID, CHAR_OUTBOX_UUID);
    return new Uint8Array(dataViewToNumbers(view));
  } finally {
    await BleClient.disconnect(deviceId).catch(() => {});
  }
}

/** Central: read successive small outbox blobs over one connection. The
 *  peripheral advances its sequence after each complete read. `shouldContinue`
 *  is awaited after every blob; returning false ends the series. */
export async function pullBlobSeries(
  deviceId: string,
  shouldContinue: (blob: Uint8Array, index: number) => boolean | Promise<boolean>,
  maxBlobs = 64,
): Promise<Uint8Array[]> {
  await connectWithFreshServices(deviceId);
  const out: Uint8Array[] = [];
  try {
    for (let i = 0; i < maxBlobs; i++) {
      const view = await BleClient.read(deviceId, SERVICE_UUID, CHAR_OUTBOX_UUID);
      const blob = new Uint8Array(dataViewToNumbers(view));
      out.push(blob);
      if (!(await shouldContinue(blob, i))) break;
    }
    return out;
  } finally {
    await BleClient.disconnect(deviceId).catch(() => {});
  }
}

/** Central: deposit a framed blob into a host's inbox characteristic. */
export async function pushBlob(deviceId: string, payload: Uint8Array): Promise<void> {
  await connectWithFreshServices(deviceId);
  try {
    const framed = new Uint8Array(4 + payload.length);
    new DataView(framed.buffer).setUint32(0, payload.length, false);
    framed.set(payload, 4);
    const CHUNK = 508; // conservative default MTU payload
    for (let off = 0; off < framed.length; off += CHUNK) {
      const slice = framed.subarray(off, Math.min(off + CHUNK, framed.length));
      await BleClient.write(deviceId, SERVICE_UUID, CHAR_INBOX_UUID, numbersToDataView([...slice]));
    }
  } finally {
    await BleClient.disconnect(deviceId).catch(() => {});
  }
}
