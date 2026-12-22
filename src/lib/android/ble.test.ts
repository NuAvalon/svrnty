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
    });
  });
});
