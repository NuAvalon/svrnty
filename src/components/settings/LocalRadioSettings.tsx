'use client';

import { useEffect, useState, type CSSProperties } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { BleAdapterStatusPill } from '@/components/ble/BleAdapterStatusPill';
import { hasNativeBle, stopAllLocalRadio } from '@/lib/android/ble';
import {
  DEFAULT_LOCAL_RADIO_PREFS,
  loadLocalRadioPrefs,
  applyLocalRadioStopIfOff,
  epochConfigForLocalRadioPrefs,
  saveLocalRadioPrefs,
  type LocalRadioPrefs,
  type LocalRadioPosture,
  type LocalRadioTransportMode,
  type LoraEpochProfile,
} from '@/lib/android/local-radio-prefs';

const rowLabel: CSSProperties = {
  display: 'block',
  margin: '12px 0 6px',
  fontSize: 11,
  letterSpacing: '0.06em',
  textTransform: 'uppercase',
  color: E.muted,
};

const segmentWrap: CSSProperties = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 6,
};

function segmentStyle(active: boolean): CSSProperties {
  return {
    fontFamily: E.fontSans,
    fontSize: 12,
    padding: '7px 10px',
    borderRadius: 8,
    cursor: 'pointer',
    border: `1px solid ${active ? E.accent : E.border}`,
    background: active ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)' : 'transparent',
    color: active ? E.accent : E.text,
  };
}

function Segments<T extends string>({
  value,
  options,
  onChoose,
  testid,
}: {
  value: T;
  options: Array<{ value: T; label: string }>;
  onChoose: (value: T) => void;
  testid: string;
}) {
  return (
    <div data-testid={testid} style={segmentWrap} role="group">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={value === option.value}
          style={segmentStyle(value === option.value)}
          onClick={() => onChoose(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function LocalRadioSettings() {
  const [prefs, setPrefs] = useState<LocalRadioPrefs>(DEFAULT_LOCAL_RADIO_PREFS);

  useEffect(() => {
    setPrefs(loadLocalRadioPrefs());
  }, []);

  const update = (patch: Partial<LocalRadioPrefs>) => {
    const next = { ...prefs, ...patch };
    setPrefs(next);
    saveLocalRadioPrefs(next);
    void applyLocalRadioStopIfOff(next, () => (hasNativeBle() ? stopAllLocalRadio() : Promise.resolve()));
  };

  const toggleEnabled = () => {
    if (!prefs.enabled) update({ enabled: true });
    else update({ enabled: false, posture: 'off' });
  };

  return (
    <section
      data-testid="local-radio-settings"
      aria-label="Local radio"
      style={{
        marginTop: 16,
        padding: '16px 18px',
        background: E.surface,
        border: `1px solid ${E.border}`,
        borderRadius: 12,
        backdropFilter: 'blur(16px)',
        WebkitBackdropFilter: 'blur(16px)',
        maxWidth: 420,
        marginLeft: 'auto',
        marginRight: 'auto',
        textAlign: 'left',
        fontFamily: E.fontSans,
      }}
    >
      <h3
        style={{
          margin: '0 0 4px',
          fontSize: 13,
          fontWeight: 600,
          letterSpacing: '0.08em',
          textTransform: 'uppercase',
          color: E.accent,
        }}
      >
        Local radio
      </h3>
      <p style={{ margin: '0 0 12px', fontSize: 13, color: E.text }}>
        Experimental nearby transport. Off by default and stored only on this device.
      </p>

      <BleAdapterStatusPill />

      <button
        type="button"
        data-testid="local-radio-enable-toggle"
        aria-pressed={prefs.enabled}
        onClick={toggleEnabled}
        style={{
          fontFamily: E.fontSans,
          fontSize: 13,
          padding: '8px 13px',
          borderRadius: 10,
          cursor: 'pointer',
          border: `1px solid ${prefs.enabled ? E.accent : E.border}`,
          background: prefs.enabled ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)' : 'transparent',
          color: prefs.enabled ? E.accent : E.text,
        }}
      >
        {prefs.enabled ? 'Local radio: On' : 'Local radio: Off'}
      </button>

      {(() => {
        const epoch = epochConfigForLocalRadioPrefs(prefs);
        return (
          <p data-testid="local-radio-operational-config" style={{ margin: '10px 0 0', fontSize: 11, lineHeight: 1.45, color: E.dim }}>
            Operational in the /local experimental harness: {prefs.transportMode} · {prefs.loraProfile} epoch · ΔT{' '}
            {Math.round((epoch.deltaTms ?? 0) / 3_600_000)} h · K {epoch.maxMsgs} · dual-epoch {String(epoch.dualEpoch === true)}
          </p>
        );
      })()}

      {prefs.enabled ? (
        <>
          <span style={rowLabel}>Presence posture</span>
          <Segments<LocalRadioPosture>
            testid="local-radio-posture"
            value={prefs.posture}
            options={[
              { value: 'off', label: 'Off' },
              { value: 'contacts', label: 'Contacts only' },
              { value: 'event', label: 'Event PSK (harness only)' },
            ]}
            onChoose={(posture) => update({ posture })}
          />

          <span style={rowLabel}>Transport mode — /local experimental harness only</span>
          <Segments<LocalRadioTransportMode>
            testid="local-radio-transport-mode"
            value={prefs.transportMode}
            options={[
              { value: 'auto', label: 'Auto (BLE → Relay)' },
              { value: 'mesh-only', label: 'Mesh-Only' },
            ]}
            onChoose={(transportMode) => update({ transportMode })}
          />

          <span style={rowLabel}>LoRa epoch profile — /local experimental harness only</span>
          <Segments<LoraEpochProfile>
            testid="local-radio-lora-profile"
            value={prefs.loraProfile}
            options={[
              { value: 'ble', label: 'BLE (1 h)' },
              { value: 'lora', label: 'LoRa (24 h)' },
              { value: 'loraSparse', label: 'LoRa Sparse (7 d)' },
            ]}
            onChoose={(loraProfile) => update({ loraProfile })}
          />

          <p style={{ margin: '12px 0 0', fontSize: 11, lineHeight: 1.45, color: E.dim }}>
            Transport mode and epoch profile are /local experimental harness controls only — they are
            not enforced by main app messaging yet.
          </p>

          <p
            data-testid="local-radio-helper"
            style={{ margin: '12px 0 0', fontSize: 12, lineHeight: 1.45, color: E.muted }}
          >
            Experimental local radio PoC (not production cryptography). When hosting in the /local
            harness with Contacts posture, rotates an 8-byte experimental BLE alias every 5 min
            (stand-in derivation; not yet fleet-reviewed for anonymity). Blocked contacts are excluded.
          </p>

          <a
            data-testid="local-radio-open-lab"
            href="/local"
            style={{
              display: 'inline-block',
              marginTop: 12,
              fontSize: 12,
              color: E.accent,
              textDecoration: 'none',
              borderBottom: `1px solid ${E.accent}`,
            }}
          >
            Open local radio lab
          </a>
        </>
      ) : null}
    </section>
  );
}
