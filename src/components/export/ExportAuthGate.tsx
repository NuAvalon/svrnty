"use client";

// Export-behind-auth prompt (CUR-4 / L4) — Solar Ember glass.
// Re-enter unlock passphrase before private-key / vault / sensitive export.
// Crypto: verifyUnlockPassphrase → the store's checkPassphraseFor + loadKey only; what is typed here never becomes the live key.

import React, { useEffect, useRef, useState } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Eye, EyeOff, Lock, RefreshCw } from 'lucide-react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { verifyUnlockPassphrase, exportUnlockErrorLine } from './verifyUnlock';
import { LegacyDeviceSetStep } from '@/components/LegacyDeviceSetStep';
import { LEGACY_DEVICE_COPY } from '@/components/legacy-device-copy';
import { lockSession } from '@/lib/identity/client-store';

export interface ExportAuthGateProps {
  open: boolean;
  fingerprint: string;
  /** What the user is about to export — shown in the body for honesty. */
  exportLabel: string;
  onClose: () => void;
  /** Called only after unlock passphrase verifies (or legacy plaintext skip). */
  onAuthenticated: () => void;
  /** Wrong attempt locked the session — parent should bounce to unlock screen. */
  onSessionLocked?: () => void;
}

export function ExportAuthGate({
  open,
  fingerprint,
  exportLabel,
  onClose,
  onAuthenticated,
  onSessionLocked,
}: ExportAuthGateProps) {
  const [passphrase, setPassphrase] = useState('');
  const [show, setShow] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // 377f: the key record is plaintext (legacy-only): no passphrase here can be checked, so the set step comes first. Its two entries are the re-entry this gate asks for.
  const [needsSetStep, setNeedsSetStep] = useState(false);
  const [setStepOpen, setSetStepOpen] = useState(false);
  // Which question an answer belongs to. Closing it, by this dialog or by the parent, moves the number on: a pass that arrives later opens nothing, now or at the next opening.
  const asked = useRef(0);
  const [setStepAsked, setSetStepAsked] = useState(0);

  const reset = () => {
    setPassphrase('');
    setShow(false);
    setLoading(false);
    setError(null);
    setNeedsSetStep(false);
    setSetStepOpen(false);
  };

  // The parent keeps this dialog mounted, so a close by the parent has to clear it as well: the typed passphrase, and the "Checking…" that a late answer no longer ends.
  useEffect(() => () => { asked.current += 1; reset(); }, [open, fingerprint]);

  const handleClose = () => {
    asked.current += 1;
    reset();
    onClose();
  };

  const handleConfirm = async () => {
    if (!fingerprint) return;
    const mine = asked.current;
    const late = () => asked.current !== mine;
    setLoading(true);
    setError(null);
    try {
      const result = await verifyUnlockPassphrase(fingerprint, passphrase);
      if (result === 'ok' || result === 'skipped-plaintext') {
        if (late()) return;
        asked.current += 1; // one question, one pass: a second check that is still running comes too late
        reset();
        onAuthenticated();
        return;
      }
      if (result === 'needs-passphrase') {
        if (!late()) {
          setPassphrase('');
          setNeedsSetStep(true);
        }
        onSessionLocked?.();
        return;
      }
      if (!late()) setError(exportUnlockErrorLine(result));
      onSessionLocked?.();
    } catch {
      if (!late()) setError('Could not verify unlock passphrase.');
      lockSession();
      onSessionLocked?.();
    } finally {
      if (!late()) setLoading(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) handleClose();
      }}
    >
      <DialogContent
        className="sm:max-w-md"
        style={{
          background: E.surfaceSolid,
          color: E.text,
          border: `1px solid ${E.border}`,
          fontFamily: E.fontSans,
        }}
      >
        <DialogHeader>
          <DialogTitle
            className="flex items-center gap-2"
            style={{ color: E.text, fontFamily: E.fontSans }}
          >
            <Lock className="h-5 w-5" style={{ color: E.accent }} />
            Confirm it&apos;s you
          </DialogTitle>
          <DialogDescription style={{ color: E.muted }}>
            Before exporting <span style={{ color: E.text }}>{exportLabel}</span>,
            re-enter your unlock passphrase. This keeps a stolen unlocked session
            from quietly downloading your keys.
          </DialogDescription>
        </DialogHeader>

        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {needsSetStep && fingerprint && (
          <div data-testid="export-legacy-gate" className="py-2">
            {!setStepOpen ? (
              <>
                <p className="text-sm" style={{ color: E.text, marginBottom: 8 }}>{LEGACY_DEVICE_COPY.exportNeedsPassphrase}</p>
                <Button type="button" variant="outline" onClick={() => { setSetStepAsked(asked.current); setSetStepOpen(true); }}>{LEGACY_DEVICE_COPY.openSetStep}</Button>
              </>
            ) : (
              <LegacyDeviceSetStep
                fingerprint={fingerprint}
                onDone={(r) => { if (r.open) { if (asked.current !== setStepAsked) return; asked.current += 1; reset(); onAuthenticated(); } else { setNeedsSetStep(false); setSetStepOpen(false); onSessionLocked?.(); } }}
                onRecheck={(notice) => { setNeedsSetStep(false); setSetStepOpen(false); if (notice) setError(notice); }}
              />
            )}
          </div>
        )}

        <div className="space-y-2 py-2">
          <Label htmlFor="export-auth-pass" style={{ color: E.muted }}>
            Unlock passphrase
          </Label>
          <div className="flex gap-2">
            <Input
              id="export-auth-pass"
              type={show ? 'text' : 'password'}
              value={passphrase}
              onChange={(e) => {
                setPassphrase(e.target.value);
                setError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && passphrase) void handleConfirm();
              }}
              placeholder="Your everyday unlock passphrase"
              autoFocus
              autoComplete="current-password"
              style={{
                background: E.inputBg,
                borderColor: E.border,
                color: E.text,
                fontFamily: E.fontSans,
              }}
            />
            <Button
              type="button"
              variant="outline"
              onClick={() => setShow(!show)}
              aria-label={show ? 'Hide passphrase' : 'Show passphrase'}
            >
              {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </Button>
          </div>
          <p className="text-xs" style={{ color: E.dim }}>
            Not your recovery code — the passphrase you use to unlock this device.
          </p>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={handleClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            onClick={() => void handleConfirm()}
            disabled={loading || !passphrase}
            style={{
              background: 'color-mix(in srgb, var(--se-accent) 18%, transparent)',
              color: E.accent,
              border: `1px solid ${E.borderLit}`,
              fontFamily: E.fontSans,
              opacity: loading || !passphrase ? 0.5 : 1,
            }}
          >
            {loading ? (
              <>
                <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                Checking…
              </>
            ) : (
              'Continue'
            )}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
