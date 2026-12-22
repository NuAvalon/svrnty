'use client';

import { useCallback, useEffect, useState, type CSSProperties } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { getBleAdapterState, type BleAdapterState } from '@/lib/android/ble';
import { LOCAL_RADIO_PREFS_EVENT } from '@/lib/android/local-radio-prefs';

function labelFor(state: BleAdapterState): string {
  if (state.hosting || state.serviceRunning) return 'Hosting Active';
  if (state.enabled) return 'BLE Ready';
  if (state.supported) return 'Bluetooth Off';
  return 'BLE Unavailable';
}

function colorFor(label: string): string {
  if (label === 'Hosting Active') return E.accent;
  if (label === 'BLE Ready') return E.ok;
  if (label === 'Bluetooth Off') return E.muted;
  return E.dim;
}

export function BleAdapterStatusPill() {
  const [state, setState] = useState<BleAdapterState | null>(null);
  const refresh = useCallback(async () => {
    setState(await getBleAdapterState());
  }, []);

  useEffect(() => {
    void refresh();
    const onFocus = () => void refresh();
    window.addEventListener('focus', onFocus);
    window.addEventListener(LOCAL_RADIO_PREFS_EVENT, onFocus);
    return () => {
      window.removeEventListener('focus', onFocus);
      window.removeEventListener(LOCAL_RADIO_PREFS_EVENT, onFocus);
    };
  }, [refresh]);

  const label = state ? labelFor(state) : 'BLE Unavailable';
  const color = colorFor(label);
  const style: CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 6,
    marginTop: 10,
    padding: '5px 9px',
    borderRadius: 999,
    border: `1px solid ${color}`,
    color,
    background: 'color-mix(in srgb, currentColor 8%, transparent)',
    fontFamily: E.fontSans,
    fontSize: 11,
    lineHeight: 1,
    letterSpacing: '0.04em',
    textTransform: 'uppercase',
  };

  return (
    <span data-testid="ble-adapter-status-pill" style={style} aria-live="polite">
      <span aria-hidden="true" style={{ width: 6, height: 6, borderRadius: 999, background: color }} />
      {label}
    </span>
  );
}
