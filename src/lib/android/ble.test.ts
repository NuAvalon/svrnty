import { beforeEach, describe, expect, it, vi } from 'vitest';

const bleClient = vi.hoisted(() => ({
  initialize: vi.fn(async () => {}),
  requestLEScan: vi.fn(async () => {}),
  stopLEScan: vi.fn(async () => {}),
}));

vi.mock('@capacitor/core', () => ({
  Capacitor: { isNativePlatform: () => true },
  registerPlugin: () => ({
    startHosting: vi.fn(),
    startHostingChunks: vi.fn(),
    stopHosting: vi.fn(),
    getHostingStatus: vi.fn(),
    drainInbox: vi.fn(),
  }),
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
