// @vitest-environment jsdom
import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { BleCardExchangeDialog } from './BleCardExchangeDialog';

const ble = vi.hoisted(() => ({
  getBleAdapterState: vi.fn(),
  hostBlobs: vi.fn(async () => {}),
  scanPeers: vi.fn(),
  pullBlobSeries: vi.fn(),
  stopAllLocalRadio: vi.fn(async () => {}),
  stopHosting: vi.fn(async () => {}),
}));

const store = vi.hoisted(() => ({
  getActiveFingerprint: vi.fn(async () => 'own-fingerprint'),
  loadIdentity: vi.fn(async () => ({ identity: { fingerprint: 'own-fingerprint', public_key: 'pub' } })),
  loadKey: vi.fn(async () => ({ privateKey: 'private-key', passphrase: 'passphrase' })),
}));

const exchange = vi.hoisted(() => ({
  buildSignedIdentityCard: vi.fn(),
  packSignedCardForBle: vi.fn(),
  readBleCardChunkHeader: vi.fn(() => ({ seq: 0, total: 1 })),
  unpackSignedCardFromBle: vi.fn(),
  verifyBleReceivedCard: vi.fn(),
}));

vi.mock('@/lib/android/ble', () => ble);
vi.mock('@/lib/identity/client-store', () => store);
vi.mock('@/lib/android/ble-signed-card-exchange', () => exchange);

const card = {
  identity: {
    fingerprint: 'abcdef0123456789abcdef0123456789abcdef01',
    public_key: 'peer-public-key',
    display_name: 'BLE Alice',
  },
};

function renderDialog(onSave = vi.fn()) {
  const onOpenChange = vi.fn();
  render(
    <BleCardExchangeDialog
      open
      onOpenChange={onOpenChange}
      ownFingerprint="own-fingerprint"
      isBlockedFingerprint={() => false}
      onSaveVerifiedCard={onSave}
    />,
  );
  return { onOpenChange, onSave };
}

describe('BleCardExchangeDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    ble.getBleAdapterState.mockResolvedValue({
      supported: true,
      enabled: true,
      advertisingSupported: true,
      hosting: false,
      serviceRunning: false,
    });
    exchange.buildSignedIdentityCard.mockResolvedValue(card);
    exchange.packSignedCardForBle.mockReturnValue([new Uint8Array([0x53, 0x43, 0x30, 0x31, 0, 0, 0, 1, 1])]);
    exchange.unpackSignedCardFromBle.mockReturnValue(card);
    ble.scanPeers.mockResolvedValue([{ deviceId: 'AA:BB', name: 'Nearby Alice' }]);
    ble.pullBlobSeries.mockImplementation(async (_deviceId: string, shouldContinue: (chunk: Uint8Array, index: number) => boolean | Promise<boolean>) => {
      const chunk = new Uint8Array([1, 2, 3]);
      await shouldContinue(chunk, 0);
      return [chunk];
    });
  });

  afterEach(() => cleanup());

  it('host mode builds, packs, hosts the signed card, and stops sharing', async () => {
    renderDialog();
    fireEvent.click(await screen.findByTestId('ble-card-share-start'));

    await waitFor(() => expect(ble.hostBlobs).toHaveBeenCalledTimes(1));
    expect(store.getActiveFingerprint).not.toHaveBeenCalled(); // ownFingerprint prop is authoritative
    expect(store.loadIdentity).toHaveBeenCalledWith('own-fingerprint');
    expect(exchange.buildSignedIdentityCard).toHaveBeenCalledWith(
      { identity: { fingerprint: 'own-fingerprint', public_key: 'pub' } },
      'private-key',
      'passphrase',
    );
    expect(screen.getByTestId('ble-card-share-info').textContent).toContain('1 SC01 chunk · 9 bytes');

    fireEvent.click(screen.getByTestId('ble-card-share-stop'));
    await waitFor(() => expect(ble.stopHosting).toHaveBeenCalledTimes(1));
  });

  it('stops dialog-started local radio when closed', async () => {
    const { onOpenChange } = renderDialog();
    fireEvent.click(await screen.findByTestId('ble-card-share-start'));
    await waitFor(() => expect(ble.hostBlobs).toHaveBeenCalledTimes(1));

    fireEvent.click(screen.getByRole('button', { name: /close/i }));
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
    expect(ble.stopAllLocalRadio).toHaveBeenCalledTimes(1);
  });

  it('receive mode scans, pulls, verifies, previews, and saves a verified card', async () => {
    const verified = {
      ok: true,
      card,
      disposition: { branch: '4b', suite: 'ML-KEM-1024' },
      tamperAlarm: false,
      reason: 'verified signed card (branch 4b · ML-KEM-1024)',
    };
    exchange.verifyBleReceivedCard.mockResolvedValue(verified);
    const onSave = vi.fn(async () => {});
    renderDialog(onSave);

    fireEvent.click(await screen.findByTestId('ble-card-tab-receive'));
    fireEvent.click(screen.getByTestId('ble-card-scan-start'));
    expect(await screen.findByTestId('ble-card-pull-AA:BB')).toBeTruthy();

    fireEvent.click(screen.getByTestId('ble-card-pull-AA:BB'));
    expect((await screen.findByTestId('ble-card-verified-preview')).textContent).toContain('BLE Alice');
    expect(screen.getByTestId('ble-card-verified-preview').textContent).toContain(card.identity.fingerprint);
    expect(screen.getByTestId('ble-card-verified-preview').textContent).toContain('branch 4b · ML-KEM-1024');
    expect(ble.pullBlobSeries).toHaveBeenCalledWith('AA:BB', expect.any(Function));
    expect(exchange.verifyBleReceivedCard).toHaveBeenCalledWith(card, {
      ownFingerprint: 'own-fingerprint',
      existingBlocked: false,
    });

    fireEvent.click(screen.getByTestId('ble-card-save'));
    await waitFor(() => expect(onSave).toHaveBeenCalledWith(verified));
  });

  it('tamper or rejection renders a loud alarm and never renders Save', async () => {
    exchange.verifyBleReceivedCard.mockResolvedValue({
      ok: false,
      card,
      disposition: { branch: 3 },
      tamperAlarm: true,
      reason: 'TAMPER ALARM: invalid card signature (branch 3)',
    });
    renderDialog();

    fireEvent.click(await screen.findByTestId('ble-card-tab-receive'));
    fireEvent.click(screen.getByTestId('ble-card-scan-start'));
    fireEvent.click(await screen.findByTestId('ble-card-pull-AA:BB'));

    expect((await screen.findByTestId('ble-card-rejection-banner')).textContent).toContain('TAMPER ALARM: invalid card signature');
    expect(screen.queryByTestId('ble-card-save')).toBeNull();
  });

  it('Bluetooth Off state shows guidance and disables sharing', async () => {
    ble.getBleAdapterState.mockResolvedValue({
      supported: true,
      enabled: false,
      advertisingSupported: false,
      hosting: false,
      serviceRunning: false,
    });
    renderDialog();

    expect((await screen.findByTestId('ble-card-bluetooth-off')).textContent).toContain('turn Bluetooth on first');
    expect((screen.getByTestId('ble-card-share-start') as HTMLButtonElement).disabled).toBe(true);
  });
});
