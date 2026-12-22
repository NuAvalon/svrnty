'use client';

import React, { useCallback, useEffect, useRef, useState, type CSSProperties } from 'react';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  getBleAdapterState,
  hostBlobs,
  pullBlobSeries,
  scanPeers,
  stopAllLocalRadio,
  stopHosting,
  type BleAdapterState,
  type BlePeer,
} from '@/lib/android/ble';
import {
  buildSignedIdentityCard,
  packSignedCardForBle,
  readBleCardChunkHeader,
  unpackSignedCardFromBle,
  verifyBleReceivedCard,
  type BleCardVerifyResult,
} from '@/lib/android/ble-signed-card-exchange';
import { getActiveFingerprint, loadIdentity, loadKey } from '@/lib/identity/client-store';

const buttonBase: CSSProperties = {
  fontFamily: E.fontSans,
  fontSize: 12,
  padding: '8px 11px',
  borderRadius: 9,
  cursor: 'pointer',
  border: `1px solid ${E.borderLit}`,
  background: 'transparent',
  color: E.text,
};

const primaryButton: CSSProperties = {
  ...buttonBase,
  border: `1px solid ${E.accent}`,
  color: E.accent,
  background: 'color-mix(in srgb, var(--se-accent) 12%, transparent)',
};

const dangerButton: CSSProperties = {
  ...buttonBase,
  border: `1px solid ${E.danger}`,
  color: E.danger,
};

const mono: CSSProperties = {
  fontFamily: E.fontMono,
  overflowWrap: 'anywhere',
};

function bytesTotal(chunks: Uint8Array[]): number {
  return chunks.reduce((sum, chunk) => sum + chunk.length, 0);
}

function aliasPrefix(peer: BlePeer): string | null {
  if (!peer.advAlias) return null;
  return [...peer.advAlias].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 8);
}

export interface BleCardExchangeDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  ownFingerprint?: string;
  isBlockedFingerprint?: (fingerprint: string) => boolean;
  onSaveVerifiedCard: (result: BleCardVerifyResult) => void | Promise<void>;
}

export function BleCardExchangeDialog({
  open,
  onOpenChange,
  ownFingerprint,
  isBlockedFingerprint,
  onSaveVerifiedCard,
}: BleCardExchangeDialogProps) {
  const [tab, setTab] = useState<'share' | 'receive'>('share');
  const [adapter, setAdapter] = useState<BleAdapterState | null>(null);
  const [radioStartedHere, setRadioStartedHere] = useState(false);
  const radioStartedRef = useRef(false);
  const radioGenerationRef = useRef(0);
  const [shareBusy, setShareBusy] = useState(false);
  const [sharing, setSharing] = useState(false);
  const [shareInfo, setShareInfo] = useState<string | null>(null);
  const [shareError, setShareError] = useState<string | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [peers, setPeers] = useState<BlePeer[]>([]);
  const [scanError, setScanError] = useState<string | null>(null);
  const [pullingDevice, setPullingDevice] = useState<string | null>(null);
  const [verified, setVerified] = useState<BleCardVerifyResult | null>(null);
  const [receiveError, setReceiveError] = useState<string | null>(null);
  const [saveNote, setSaveNote] = useState<string | null>(null);

  const refreshAdapter = useCallback(async () => {
    setAdapter(await getBleAdapterState());
  }, []);

  useEffect(() => {
    if (!open) return;
    radioStartedRef.current = false;
    setRadioStartedHere(false);
    void refreshAdapter();
  }, [open, refreshAdapter]);

  const close = useCallback(() => {
    radioGenerationRef.current += 1;
    if (radioStartedRef.current || radioStartedHere) void stopAllLocalRadio();
    radioStartedRef.current = false;
    setRadioStartedHere(false);
    onOpenChange(false);
  }, [radioStartedHere, onOpenChange]);

  const bluetoothOff = adapter?.supported === true && adapter.enabled !== true;

  const startShare = async () => {
    setShareBusy(true);
    setShareError(null);
    setShareInfo(null);
    try {
      const state = await getBleAdapterState();
      setAdapter(state);
      if (!state.enabled) throw new Error('Bluetooth is off — turn Bluetooth on first.');
      const activeFp = ownFingerprint ?? await getActiveFingerprint();
      if (!activeFp) throw new Error('Unlock or select an identity before sharing a signed card.');
      const identityData = await loadIdentity(activeFp);
      if (!identityData) throw new Error('Active identity record unavailable.');
      const key = await loadKey(activeFp);
      if (!key) throw new Error('Identity key unavailable — unlock the identity first.');
      const card = await buildSignedIdentityCard(identityData, key.privateKey, key.passphrase);
      const chunks = packSignedCardForBle(card);
      radioStartedRef.current = true;
      setRadioStartedHere(true);
      const radioGeneration = radioGenerationRef.current;
      await hostBlobs(chunks);
      if (radioGeneration !== radioGenerationRef.current) {
        void stopAllLocalRadio();
        return;
      }
      setSharing(true);
      setShareInfo(`${chunks.length} SC01 chunk${chunks.length === 1 ? '' : 's'} · ${bytesTotal(chunks)} bytes on the BLE wire`);
    } catch (err) {
      setSharing(false);
      setShareError(err instanceof Error ? err.message : 'Signed-card share failed.');
    } finally {
      setShareBusy(false);
    }
  };

  const stopShare = async () => {
    await stopHosting().catch(() => {});
    setSharing(false);
    setShareInfo(null);
  };

  const scan = async () => {
    setScanBusy(true);
    radioStartedRef.current = true;
    setRadioStartedHere(true);
    setScanError(null);
    setReceiveError(null);
    setVerified(null);
    setSaveNote(null);
    try {
      const radioGeneration = radioGenerationRef.current;
      const found = await scanPeers(5000);
      if (radioGeneration !== radioGenerationRef.current) {
        void stopAllLocalRadio();
        return;
      }
      setPeers(found);
    } catch (err) {
      setPeers([]);
      setScanError(err instanceof Error ? err.message : 'Nearby card scan unavailable.');
    } finally {
      setScanBusy(false);
    }
  };

  const pullAndVerify = async (peer: BlePeer) => {
    setPullingDevice(peer.deviceId);
    setReceiveError(null);
    setVerified(null);
    setSaveNote(null);
    try {
      const chunks = await pullBlobSeries(peer.deviceId, (chunk) => {
        const header = readBleCardChunkHeader(chunk);
        return header.seq + 1 < header.total;
      });
      const card = unpackSignedCardFromBle(chunks);
      const result = await verifyBleReceivedCard(card, {
        ownFingerprint,
        existingBlocked: isBlockedFingerprint?.(card.identity.fingerprint) === true,
      });
      setVerified(result);
    } catch (err) {
      setReceiveError(err instanceof Error ? err.message : 'Card pull or verification failed closed.');
    } finally {
      setPullingDevice(null);
    }
  };

  const saveVerified = async () => {
    if (!verified?.ok) return;
    setReceiveError(null);
    try {
      await onSaveVerifiedCard(verified);
      setSaveNote('Verified card saved to Contacts.');
    } catch (err) {
      setSaveNote(null);
      setReceiveError(err instanceof Error ? err.message : 'Verified card was not saved.');
    }
  };

  if (!open) return null;

  return (
    <Dialog open={open} onOpenChange={(next) => { if (next) onOpenChange(true); else close(); }}>
      <DialogContent
        data-testid="ble-card-exchange-dialog"
        className="max-w-xl border-0"
        style={{
          zIndex: 80,
          background: 'var(--se-surface-solid)',
          color: E.text,
          border: `1px solid ${E.border}`,
          boxShadow: 'var(--se-glass-shadow)',
          fontFamily: E.fontSans,
        }}
      >
        <DialogHeader>
          <DialogTitle style={{ color: E.text, fontFamily: E.fontSerif, fontSize: 24, fontWeight: 300 }}>
            Exchange card via BLE
          </DialogTitle>
          <DialogDescription style={{ color: E.muted }}>
            Experimental · BLE SC01 signed-card exchange (offline, no cellular or relay)
          </DialogDescription>
        </DialogHeader>

        <div role="tablist" aria-label="BLE card exchange mode" style={{ display: 'flex', gap: 8 }}>
          {(['share', 'receive'] as const).map((name) => (
            <button
              key={name}
              type="button"
              role="tab"
              aria-selected={tab === name}
              data-testid={`ble-card-tab-${name}`}
              onClick={() => setTab(name)}
              style={{
                ...buttonBase,
                border: `1px solid ${tab === name ? E.accent : E.border}`,
                color: tab === name ? E.accent : E.muted,
              }}
            >
              {name === 'share' ? 'Share my card' : 'Receive nearby card'}
            </button>
          ))}
        </div>

        {tab === 'share' ? (
          <section data-testid="ble-card-share-pane" style={{ display: 'grid', gap: 10 }}>
            <p style={{ margin: 0, color: E.muted, fontSize: 13, lineHeight: 1.45 }}>
              Hosts your already-signed identity card over BLE while this dialog remains open. Sharing is explicit and uses the local-radio foreground service with its Stop control.
            </p>
            {bluetoothOff ? (
              <p data-testid="ble-card-bluetooth-off" style={{ margin: 0, color: E.danger, fontSize: 13 }}>
                Bluetooth is off — turn Bluetooth on first.
              </p>
            ) : null}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                data-testid="ble-card-share-start"
                disabled={shareBusy || sharing || bluetoothOff}
                onClick={() => void startShare()}
                style={{ ...primaryButton, opacity: shareBusy || sharing || bluetoothOff ? 0.55 : 1 }}
              >
                {shareBusy ? 'Preparing…' : sharing ? 'Sharing signed card' : 'Share my signed card over BLE'}
              </button>
              {sharing ? (
                <button type="button" data-testid="ble-card-share-stop" onClick={() => void stopShare()} style={dangerButton}>
                  Stop sharing
                </button>
              ) : null}
            </div>
            {shareInfo ? <p data-testid="ble-card-share-info" style={{ margin: 0, color: E.ok, fontSize: 12 }}>{shareInfo}</p> : null}
            {shareError ? <p data-testid="ble-card-share-error" role="alert" style={{ margin: 0, color: E.danger, fontSize: 12 }}>{shareError}</p> : null}
          </section>
        ) : (
          <section data-testid="ble-card-receive-pane" style={{ display: 'grid', gap: 10 }}>
            <p style={{ margin: 0, color: E.muted, fontSize: 13, lineHeight: 1.45 }}>
              Scans for nearby SVRNTY BLE hosts, pulls their SC01 chunks, and verifies the signed card fail-closed before any contact is written.
            </p>
            <button type="button" data-testid="ble-card-scan-start" disabled={scanBusy} onClick={() => void scan()} style={{ ...primaryButton, justifySelf: 'start', opacity: scanBusy ? 0.55 : 1 }}>
              {scanBusy ? 'Scanning…' : 'Scan for nearby cards'}
            </button>
            {scanError ? <p role="alert" style={{ margin: 0, color: E.danger, fontSize: 12 }}>{scanError}</p> : null}
            {!scanBusy && peers.length === 0 ? <p style={{ margin: 0, color: E.dim, fontSize: 12 }}>No nearby cards discovered yet.</p> : null}
            {peers.length ? (
              <ul data-testid="ble-card-peer-list" style={{ listStyle: 'none', margin: 0, padding: 0, display: 'grid', gap: 7 }}>
                {peers.map((peer) => (
                  <li key={peer.deviceId} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, border: `1px solid ${E.border}`, borderRadius: 8, padding: 8 }}>
                    <span style={{ ...mono, fontSize: 11, color: E.text }}>
                      {peer.name || 'SVRNTY BLE peer'} · {peer.deviceId}
                      {aliasPrefix(peer) ? ` · alias ${aliasPrefix(peer)}` : ''}
                    </span>
                    <button
                      type="button"
                      data-testid={`ble-card-pull-${peer.deviceId}`}
                      disabled={pullingDevice !== null}
                      onClick={() => void pullAndVerify(peer)}
                      style={{ ...primaryButton, padding: '6px 9px', flexShrink: 0 }}
                    >
                      {pullingDevice === peer.deviceId ? 'Pulling…' : 'Pull & verify card'}
                    </button>
                  </li>
                ))}
              </ul>
            ) : null}
            {receiveError ? <p data-testid="ble-card-receive-error" role="alert" style={{ margin: 0, color: E.danger, fontSize: 12 }}>{receiveError}</p> : null}
            {verified ? (
              verified.ok ? (
                <div data-testid="ble-card-verified-preview" style={{ border: `1px solid ${E.ok}`, borderRadius: 10, padding: 10, display: 'grid', gap: 6 }}>
                  <strong style={{ color: E.ok, fontSize: 13 }}>{verified.reason}</strong>
                  <span style={{ color: E.text, fontSize: 15 }}>{verified.card.identity.display_name || '(unnamed contact)'}</span>
                  <span style={{ ...mono, color: E.muted, fontSize: 11 }}>{verified.card.identity.fingerprint}</span>
                  <button type="button" data-testid="ble-card-save" onClick={() => void saveVerified()} style={{ ...primaryButton, justifySelf: 'start' }}>
                    Save to Contacts
                  </button>
                  {saveNote ? <span style={{ color: E.ok, fontSize: 12 }}>{saveNote}</span> : null}
                </div>
              ) : (
                <div
                  data-testid="ble-card-rejection-banner"
                  role="alert"
                  style={{
                    border: `2px solid ${E.danger}`,
                    borderRadius: 10,
                    padding: 11,
                    color: E.danger,
                    background: 'color-mix(in srgb, var(--se-danger) 10%, transparent)',
                    fontWeight: verified.tamperAlarm ? 700 : 500,
                  }}
                >
                  {verified.reason}
                </div>
              )
            ) : null}
          </section>
        )}
      </DialogContent>
    </Dialog>
  );
}
