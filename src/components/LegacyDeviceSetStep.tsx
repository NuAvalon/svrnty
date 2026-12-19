'use client';
// src/components/LegacyDeviceSetStep.tsx: the one-time "set a passphrase for this device" step, shown ONLY for a 'legacy-only' owner (deviceKeyState): its key record is the
// old plaintext form and nothing of it is under any passphrase. The store decides everything (sealLegacyDevice refuses anything but legacy-only, writes nothing on a
// refusal and ends locked); this screen only collects the passphrase twice under genesis's own rule. No skip control: such a device already fails every sealed write.

import { useState } from 'react';
import { sealLegacyDevice, type LegacyDeviceResult } from '@/lib/identity/client-store';
import { EntropyMeter } from '@/components/recovery/EntropyMeter';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { GENESIS_PASSPHRASE_RULE, LEGACY_DEVICE_COPY as C, setStepError } from './legacy-device-copy';

const inputStyle = (error: boolean) => ({
  width: '100%',
  background: E.inputBg,
  border: `1px solid ${error ? 'rgba(255, 143, 122, 0.45)' : E.border}`,
  borderRadius: '8px',
  padding: '14px 16px',
  color: E.text,
  fontSize: '14px',
  fontFamily: E.fontSans,
  outline: 'none',
  marginBottom: '8px',
  boxSizing: 'border-box' as const,
});
const lineStyle = (color: string) => ({ fontFamily: E.fontSans, fontSize: '12px', color, margin: '0 0 8px', lineHeight: 1.5 });
const buttonStyle = (live: boolean) => ({
  width: '100%',
  background: live ? 'rgba(249, 168, 37, 0.14)' : 'rgba(249, 168, 37, 0.04)',
  border: `1px solid ${live ? E.borderLit : E.border}`,
  borderRadius: '8px',
  padding: '14px 20px',
  color: live ? E.accent : E.dim,
  fontSize: '12px',
  fontWeight: 500,
  fontFamily: E.fontSans,
  letterSpacing: '2px',
  textTransform: 'uppercase' as const,
  cursor: live ? 'pointer' : 'default',
  marginTop: '8px',
});

/**
 * onDone: the key is sealed and opens under the new passphrase (377h was shown first when not every heal finished). result.open says whether the session is still
 *   open and verifies the owner: the caller runs the waiting action ONLY then; otherwise it goes to its own lock / passphrase view.
 * onRecheck(notice?): what the device holds is not what this step started from: the caller re-reads deviceKeyState and routes again. No line when it is simply no
 *   longer legacy-only (377i-2); after 'changed-after-seal' the notice is 379b, which the caller shows ONCE on the lock view it routes to (later lock screens can't tell).
 */
export function LegacyDeviceSetStep({ fingerprint, onDone, onRecheck }: { fingerprint: string; onDone: (r: LegacyDeviceResult) => void; onRecheck?: (notice?: string) => void }) {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [notFinished, setNotFinished] = useState<LegacyDeviceResult | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ruleLine = setStepError(passphrase, confirm);
    if (ruleLine) { setError(ruleLine); return; } // nothing is written for a pair the rule refuses
    setBusy(true);
    setError('');
    try {
      const result = await sealLegacyDevice(fingerprint, passphrase);
      setPassphrase('');
      setConfirm('');
      if (result.finished) onDone(result);
      else setNotFinished(result);
    } catch (err) {
      // 377i-2: the device is not legacy-only any more: no line; the caller re-reads what the device holds and routes. 'changed-after-seal': what it holds is not
      // known here ("Try again" / "nothing was changed" would be false): the same routing, carrying 379b for the lock view. Every other cause left nothing: 377i-1.
      const reason = (err as { reason?: unknown })?.reason;
      if (reason === 'not-legacy-only') onRecheck?.();
      else if (reason === 'changed-after-seal') { setPassphrase(''); setConfirm(''); onRecheck?.(C.setNotReturned); }
      else setError(C.setRefused);
    } finally {
      setBusy(false);
    }
  };

  if (notFinished) {
    return (
      <div data-testid="legacy-set-step-not-finished">
        <p style={lineStyle(E.text)}>{C.notFinished}</p>
        <button type="button" onClick={() => onDone(notFinished)} style={buttonStyle(true)}>{C.continueButton}</button>
      </div>
    );
  }

  const live = !busy && !!passphrase && !!confirm;
  return (
    <form onSubmit={submit} data-testid="legacy-set-step">
      <h2 style={{ fontFamily: E.fontSerif, fontSize: '20px', fontWeight: 300, color: E.text, margin: '0 0 12px' }}>{C.setTitle}</h2>
      <p style={lineStyle(E.text)}>{C.setWhy}</p>
      <p style={lineStyle(E.muted)}>{C.setBound}</p>
      <input type="password" placeholder={C.newPlaceholder} value={passphrase} onChange={(e) => { setPassphrase(e.target.value); setError(''); }} autoFocus style={inputStyle(!!error)} />
      <input type="password" placeholder={C.confirmPlaceholder} value={confirm} onChange={(e) => { setConfirm(e.target.value); setError(''); }} style={inputStyle(!!error)} />
      <EntropyMeter value={passphrase} label={GENESIS_PASSPHRASE_RULE.meterLabel} />
      {error && <p style={lineStyle(E.danger)}>{error}</p>}
      <button type="submit" disabled={!live} style={buttonStyle(live)}>{C.setButton}</button>
    </form>
  );
}
