import { beforeEach, describe, expect, it, vi } from 'vitest';

const bleClient = vi.hoisted(() => ({
  initialize: vi.fn(async () => {}),
  requestLEScan: vi.fn(async () => {}),
  stopLEScan: vi.fn(async () => {}),
}));

const nativeBle = vi.hoisted(() => ({
  startHosting: vi.fn(async () => ({ hosting: true, bytes: 1 })),
  startHostingChunks: vi.fn(async () => ({ hosting: true, bytes: 1 })),
  stopHosting: vi.fn(async () => {}),
  getHostingStatus: vi.fn(),
  drainInbox: vi.fn(),
  takePendingEnvelope: vi.fn(),
  drainPendingEnvelopes: vi.fn(),
  startPassiveScan: vi.fn(),
  stopPassiveScan: vi.fn(),
  getPassiveSightings: vi.fn(),
  getAdapterState: vi.fn(),
  addListener: vi.fn(async () => ({ remove: vi.fn(async () => {}) })),
}));

vi.mock('@capacitor/core', () => ({
  Capacitor: { isNativePlatform: () => true },
  registerPlugin: () => nativeBle,
}));

vi.mock('@capacitor-community/bluetooth-le', () => ({
  BleClient: bleClient,
  numbersToDataView: (values: number[]) => new DataView(new Uint8Array(values).buffer),
  dataViewToNumbers: (view: DataView) => Array.from(new Uint8Array(view.buffer)),
}));

describe('BLE scan cancellation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('stopScanning resolves an in-flight scan immediately and clears its timer', async () => {
    const { scanPeers, stopScanning } = await import('./ble');
    const scan = scanPeers(5_000);
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(bleClient.requestLEScan).toHaveBeenCalledTimes(1);

    const started = Date.now();
    await stopScanning();
    await expect(scan).resolves.toEqual([]);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(bleClient.stopLEScan).toHaveBeenCalled();
  });

  it('a normal scan still stops at its own timeout', async () => {
    const { scanPeers } = await import('./ble');
    const started = Date.now();
    await expect(scanPeers(20)).resolves.toEqual([]);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(bleClient.stopLEScan).toHaveBeenCalled();
  });

  it('stopScanning is safe when no scan is active and swallows platform absence', async () => {
    bleClient.stopLEScan.mockRejectedValueOnce(new Error('not scanning'));
    const { stopScanning } = await import('./ble');
    await expect(stopScanning()).resolves.toBeUndefined();
  });
});

describe('BLE hosting native contract', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('hostBlob passes the exact 5-minute window duration and alias schedule', async () => {
    const { hostBlob, BLE_ALIAS_WINDOW_DURATION_MS } = await import('./ble');
    const aliasSchedule = [{ startAtMs: 300_000, aliasB64: 'AAAAAAAAAAA=' }];
    await hostBlob(new Uint8Array([1, 2, 3]), new Uint8Array(8), aliasSchedule);
    expect(nativeBle.startHosting).toHaveBeenCalledWith(expect.objectContaining({
      windowDurationMs: BLE_ALIAS_WINDOW_DURATION_MS,
      aliasSchedule,
    }));
    expect(BLE_ALIAS_WINDOW_DURATION_MS).toBe(300_000);
  });

  it('hostBlobs passes the exact 5-minute window duration', async () => {
    const { hostBlobs, BLE_ALIAS_WINDOW_DURATION_MS } = await import('./ble');
    await hostBlobs([new Uint8Array([1])]);
    expect(nativeBle.startHostingChunks).toHaveBeenCalledWith(expect.objectContaining({
      windowDurationMs: BLE_ALIAS_WINDOW_DURATION_MS,
    }));
  });

  it('exposes the foreground-service notification Stop event', async () => {
    const { onHostingStoppedFromNotification } = await import('./ble');
    const listener = vi.fn();
    await onHostingStoppedFromNotification(listener);
    expect(nativeBle.addListener).toHaveBeenCalledWith('stopFromNotification', listener);
  });
});

describe('BLE adapter auto-detection', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns the native adapter state with all false defaults for missing fields', async () => {
    nativeBle.getAdapterState.mockResolvedValueOnce({ supported: true, enabled: true });
    const { getBleAdapterState } = await import('./ble');
    await expect(getBleAdapterState()).resolves.toEqual({
      supported: true,
      enabled: true,
      advertisingSupported: false,
      hosting: false,
      serviceRunning: false,
      pendingInboxCount: 0,
      passiveScanning: false,
    });
  });

  it('fails closed to BLE unavailable when the native query rejects', async () => {
    nativeBle.getAdapterState.mockRejectedValueOnce(new Error('adapter unavailable'));
    const { getBleAdapterState } = await import('./ble');
    await expect(getBleAdapterState()).resolves.toEqual({
      supported: false,
      enabled: false,
      advertisingSupported: false,
      hosting: false,
      serviceRunning: false,
      pendingInboxCount: 0,
      passiveScanning: false,
    });
  });
});

describe('BLE background inbox bridge', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('takePendingEnvelope decodes one envelope and remaining count', async () => {
    nativeBle.takePendingEnvelope.mockResolvedValueOnce({
      payloadB64: 'AQID',
      fromDevice: 'peer-device',
      receivedAtMs: 1234,
      remaining: 2,
    });
    const { takePendingEnvelope } = await import('./ble');
    const result = await takePendingEnvelope();
    expect(result.remaining).toBe(2);
    expect(result.envelope?.fromDevice).toBe('peer-device');
    expect(result.envelope?.receivedAtMs).toBe(1234);
    expect(Array.from(result.envelope?.payload ?? [])).toEqual([1, 2, 3]);
  });

  it('takePendingEnvelope handles an empty queue and native failure safely', async () => {
    nativeBle.takePendingEnvelope.mockResolvedValueOnce({ payloadB64: null, remaining: 0 });
    const { takePendingEnvelope } = await import('./ble');
    await expect(takePendingEnvelope()).resolves.toEqual({ envelope: null, remaining: 0 });
    nativeBle.takePendingEnvelope.mockRejectedValueOnce(new Error('native down'));
    await expect(takePendingEnvelope()).resolves.toEqual({ envelope: null, remaining: 0 });
  });

  it('drainPendingEnvelopes decodes all envelopes and preserves droppedCount', async () => {
    nativeBle.drainPendingEnvelopes.mockResolvedValueOnce({
      envelopes: [
        { payloadB64: 'AQ==', fromDevice: 'a', receivedAtMs: 10 },
        { payloadB64: 'AgM=', fromDevice: 'b', receivedAtMs: 20 },
      ],
      droppedCount: 3,
    });
    const { drainPendingEnvelopes } = await import('./ble');
    const result = await drainPendingEnvelopes();
    expect(result.droppedCount).toBe(3);
    expect(result.envelopes).toHaveLength(2);
    expect(Array.from(result.envelopes[0].payload)).toEqual([1]);
    expect(Array.from(result.envelopes[1].payload)).toEqual([2, 3]);
  });
});

describe('BLE passive scan bridge', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('starts and stops passive scanning through the native plugin', async () => {
    nativeBle.startPassiveScan.mockResolvedValueOnce({ scanning: true });
    nativeBle.stopPassiveScan.mockResolvedValueOnce({ scanning: false });
    const { startPassiveScan, stopPassiveScan } = await import('./ble');
    await expect(startPassiveScan()).resolves.toBe(true);
    await expect(stopPassiveScan()).resolves.toBe(true);
    expect(nativeBle.startPassiveScan).toHaveBeenCalledTimes(1);
    expect(nativeBle.stopPassiveScan).toHaveBeenCalledTimes(1);
  });

  it('decodes sightings without exposing device identifiers', async () => {
    nativeBle.getPassiveSightings.mockResolvedValueOnce({
      scanning: true,
      sightings: [{ aliasB64: 'AAECAwQFBgc=', rssi: -61, seenAtMs: 4444 }],
    });
    const { getPassiveSightings } = await import('./ble');
    const result = await getPassiveSightings();
    expect(result.scanning).toBe(true);
    expect(result.sightings).toHaveLength(1);
    expect(Array.from(result.sightings[0].alias)).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
    expect(result.sightings[0].rssi).toBe(-61);
    expect(result.sightings[0]).not.toHaveProperty('deviceId');
  });

  it('passive scan helpers fail closed when native calls reject', async () => {
    nativeBle.startPassiveScan.mockRejectedValueOnce(new Error('denied'));
    nativeBle.stopPassiveScan.mockRejectedValueOnce(new Error('denied'));
    nativeBle.getPassiveSightings.mockRejectedValueOnce(new Error('denied'));
    const { startPassiveScan, stopPassiveScan, getPassiveSightings } = await import('./ble');
    await expect(startPassiveScan()).resolves.toBe(false);
    await expect(stopPassiveScan()).resolves.toBe(false);
    await expect(getPassiveSightings()).resolves.toEqual({ scanning: false, sightings: [] });
  });
});
