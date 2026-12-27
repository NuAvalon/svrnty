'use client';

/**
 * Shared guided verify sheet — Galaxy + address book.
 *
 * Know → Verify (private, this device) → Trust. Verify is never shown to
 * anyone else and never hits the wire. The sheet only calls onConfirm(method, compared) after a
 * fingerprint match (in-person QR) or an explicit "the code matches" tick
 * (another channel).
 */

import { useCallback, useEffect, useState, type ReactNode } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  VerificationKeyChanged,
  formatFingerprintForVerify,
  TRUST_RECIPE_COPY,
} from '@/lib/trust/trust-recipe';
import { QrScanCamera, type QrScanOutcome } from '@/components/scan/QrScanCamera';
import {
  extractFingerprintFromScan,
  fingerprintsMatch,
} from './fingerprint-from-scan';
import { VERIFY_ENTRY_COPY, VERIFY_SHEET_COPY, boundVerifyName } from './verify-copy';
import { confirmByTickEnabled, tickBoxEnabled } from './verify-gate';

// The two ways in the sheet, and the two stamp values it writes: the scan is the optional proof ('in_person'); the box is the owner's own confirmation ('owner_confirmed').
type Path = 'in_person' | 'other_channel';
type Method = 'in_person' | 'owner_confirmed';

type Props = {
  open: boolean;
  onClose: () => void;
  displayName: string;
  fingerprint: string;
  onConfirm: (method: Method, compared: string) => Promise<void | false>;
  /** True only when the sheet was opened by tapping Trust: one line says why Verify comes first. */
  beforeTrust?: boolean;
};

function sheetBtn(opts: {
  label: string;
  onClick: () => void;
  primary?: boolean;
  disabled?: boolean;
  testId?: string;
}): ReactNode {
  return (
    <button
      type="button"
      data-testid={opts.testId}
      onClick={opts.onClick}
      disabled={opts.disabled}
      style={{
        fontSize: 12,
        fontFamily: E.fontSans,
        fontWeight: opts.primary ? 600 : 400,
        padding: '10px 12px',
        borderRadius: 8,
        border: `1px solid ${E.borderLit}`,
        background: opts.primary
          ? 'color-mix(in srgb, var(--se-accent) 14%, transparent)'
          : 'transparent',
        color: E.accent,
        cursor: opts.disabled ? 'default' : 'pointer',
        opacity: opts.disabled ? 0.45 : 1,
        letterSpacing: opts.primary ? '0.06em' : undefined,
        width: '100%',
      }}
    >
      {opts.label}
    </button>
  );
}

export function VerifySheet(props: Props) {
  // A different number or a new opening starts with no comparison evidence.
  return props.open ? <Comparison key={props.fingerprint} {...props} /> : null;
}

function Comparison({
  open,
  onClose,
  displayName,
  fingerprint: openedWith,
  onConfirm,
  beforeTrust,
}: Props) {
  const name = boundVerifyName(displayName);
  const [replacement, setReplacement] = useState<string | null>(null);
  const fingerprint = replacement ?? openedWith;
  const grouped = formatFingerprintForVerify(fingerprint);
  const [path, setPath] = useState<Path | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scanMatched, setScanMatched] = useState(false);
  const [codeMatches, setCodeMatches] = useState(false);
  const [mismatch, setMismatch] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setPath(null);
    setScanning(false);
    setScanMatched(false);
    setCodeMatches(false);
    setMismatch(null);
    setSaved(false);
    setBusy(false);
  }, [open, fingerprint]);

  const handleDecoded = useCallback(
    (text: string): QrScanOutcome | void => {
      const scanned = extractFingerprintFromScan(text);
      if (fingerprintsMatch(fingerprint, scanned)) {
        setScanMatched(true);
        setScanning(false);
        setMismatch(null);
        return { done: true };
      }
      const msg = VERIFY_SHEET_COPY.mismatch(name);
      setMismatch(msg);
      setScanMatched(false);
      return { error: msg };
    },
    [fingerprint, name],
  );

  const confirm = async (method: Method) => {
    if (busy) return;
    if (method === 'in_person' && !scanMatched) return;
    if (method === 'owner_confirmed') {
      if (!confirmByTickEnabled(grouped, codeMatches, false)) return;
    }
    setBusy(true);
    try {
      if (await onConfirm(method, fingerprint) === false) return;
      setSaved(true);
      setScanning(false);
    } catch (error) {
      if (!(error instanceof VerificationKeyChanged)) throw error;
      setReplacement(error.current);
      setScanMatched(false);
      setCodeMatches(false);
      setScanning(false);
      setMismatch(null);
      setPath(null);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <DialogContent
        data-testid="verify-sheet"
        className="gap-0 overflow-y-auto p-0 sm:rounded-2xl [&>button]:z-20"
        style={{
          width: 'min(28rem, calc(100vw - 1rem))',
          maxWidth: 'calc(100vw - 1rem)',
          maxHeight: 'min(92dvh, 40rem)',
          background: E.surfaceSolid,
          border: `1px solid ${E.border}`,
          color: E.text,
          fontFamily: E.fontSans,
        }}
      >
        <DialogHeader className="space-y-1 px-4 pb-2 pt-4 pr-12 text-left">
          <DialogTitle style={{ color: E.text, fontFamily: E.fontSans, fontSize: 18 }}>
            {VERIFY_SHEET_COPY.title}
            {name ? ` · ${name}` : ''}
          </DialogTitle>
          <DialogDescription style={{ color: E.muted, fontSize: 12, lineHeight: 1.45 }}>
            {TRUST_RECIPE_COPY.verifyWhy}
          </DialogDescription>
        </DialogHeader>

        <div style={{ padding: '8px 16px 16px', display: 'flex', flexDirection: 'column', gap: 12 }}>
          {beforeTrust ? (
            <p
              data-testid="verify-before-trust"
              style={{ margin: 0, fontSize: 13, color: E.text, lineHeight: 1.45 }}
            >{VERIFY_ENTRY_COPY.beforeTrust}</p>
          ) : null}
          <p
            data-testid="verify-fingerprint"
            style={{
              margin: 0,
              fontSize: 18,
              lineHeight: 1.45,
              letterSpacing: '0.08em',
              fontFamily: E.fontMono,
              color: E.text,
              wordBreak: 'break-word',
            }}
          >
            {grouped}
          </p>
          <p style={{ margin: 0, fontSize: 12, color: E.dim, lineHeight: 1.45 }}>
            {TRUST_RECIPE_COPY.verifyPrivate}
          </p>

          {saved ? (
            <p
              data-testid="verify-saved"
              style={{ margin: 0, fontSize: 12, color: E.muted, lineHeight: 1.45 }}
            >
              {TRUST_RECIPE_COPY.verifiedHere}
            </p>
          ) : null}

          {!saved && fingerprint && replacement !== null ? (
            <p role="status">{VERIFY_SHEET_COPY.keysChanged(name)}</p>
          ) : null}

          {mismatch ? (
            <p
              data-testid="verify-mismatch"
              role="status"
              style={{ margin: 0, fontSize: 12, color: E.danger, lineHeight: 1.5 }}
            >
              {mismatch}
            </p>
          ) : null}

          {!saved && !path ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {sheetBtn({
                label: TRUST_RECIPE_COPY.verifyInPerson,
                testId: 'verify-path-in-person',
                primary: true,
                onClick: () => {
                  setPath('in_person');
                  setMismatch(null);
                },
              })}
              {sheetBtn({
                label: TRUST_RECIPE_COPY.verifyOtherChannel,
                testId: 'verify-path-other-channel',
                onClick: () => {
                  setPath('other_channel');
                  setMismatch(null);
                },
              })}
            </div>
          ) : null}

          {!saved && path === 'in_person' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <p style={{ margin: 0, fontSize: 12, color: E.dim, lineHeight: 1.45 }}>
                {TRUST_RECIPE_COPY.verifyConfirmBody}
              </p>
              {scanning ? (
                <>
                  <QrScanCamera
                    onDecoded={handleDecoded}
                    videoTestId="verify-scan-video"
                    errorTestId="verify-scan-error"
                    ariaLabel="Camera preview for scanning their identity QR"
                  />
                  {sheetBtn({
                    label: VERIFY_SHEET_COPY.notYet,
                    testId: 'verify-scan-cancel',
                    onClick: () => setScanning(false),
                  })}
                </>
              ) : (
                sheetBtn({
                  label: scanMatched ? VERIFY_SHEET_COPY.scanAgain : VERIFY_SHEET_COPY.scanTheirQr,
                  testId: 'verify-scan-start',
                  primary: !scanMatched,
                  onClick: () => {
                    setScanMatched(false);
                    setMismatch(null);
                    setScanning(true);
                  },
                })
              )}
              {sheetBtn({
                label: busy ? '…' : TRUST_RECIPE_COPY.verifyConfirm,
                testId: 'verify-confirm',
                primary: scanMatched,
                disabled: !scanMatched || busy,
                onClick: () => void confirm('in_person'),
              })}
            </div>
          ) : null}

          {!saved && path === 'other_channel' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  fontSize: 13,
                  color: E.muted,
                  cursor: 'pointer',
                }}
              >
                <input
                  type="checkbox"
                  data-testid="verify-code-matches"
                  checked={codeMatches}
                  disabled={!tickBoxEnabled(grouped, busy)}
                  onChange={(e) => setCodeMatches(e.target.checked)}
                />
                {VERIFY_SHEET_COPY.checkedWithThem}
              </label>
              {sheetBtn({
                label: busy ? '…' : VERIFY_SHEET_COPY.confirmOther,
                testId: 'verify-confirm',
                primary: true,
                disabled: !confirmByTickEnabled(grouped, codeMatches, busy),
                onClick: () => void confirm('owner_confirmed'),
              })}
            </div>
          ) : null}

          {saved
            ? sheetBtn({
                label: VERIFY_SHEET_COPY.close,
                testId: 'verify-close',
                onClick: onClose,
              })
            : path
              ? sheetBtn({
                  label: VERIFY_SHEET_COPY.notYet,
                  testId: 'verify-back',
                  onClick: () => {
                    setPath(null);
                    setScanning(false);
                    setScanMatched(false);
                    setCodeMatches(false);
                    setMismatch(null);
                  },
                })
              : null}
        </div>
      </DialogContent>
    </Dialog>
  );
}
