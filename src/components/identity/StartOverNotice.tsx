'use client';

// The way out for one of the owner's own records that can't be opened: start a new one, keep the old one, and delete the old one later. Every write is the owner's own tap.
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { deleteSetAsideRow, getSetAsideRow, type SealedRow } from '@/lib/identity/client-store';
import { mayStartOver, ownerRowCannot, startOwnerRowOver, type OwnerRowSpec } from '@/lib/identity/owner-data';
import type { SetAsideRow } from '@/lib/identity/owner-data-rows';
import { useOwnerDataVersion } from '@/lib/identity/use-owner-data';
import { LOCAL_METHODS_ROW } from './local-methods';
import { METHOD_HISTORY_ROW } from './method-history';
import { OWNER_CARD_ROW } from './owner-card';
import { START_OVER_ALREADY, START_OVER_COPY, START_OVER_KEYS_CHANGED, START_OVER_NOTHING, START_OVER_NOT_REMOVED } from './owner-data-copy';

const SPECS: Record<SetAsideRow, OwnerRowSpec<unknown>> = {
  'method-history': METHOD_HISTORY_ROW as unknown as OwnerRowSpec<unknown>,
  'local-methods': LOCAL_METHODS_ROW as unknown as OwnerRowSpec<unknown>,
  'owner-card': OWNER_CARD_ROW as unknown as OwnerRowSpec<unknown>,
};

/** The older record kept for this row, or null for none. undefined = not looked yet, or couldn't look: never taken for "none". */
export function useKeptAside(row: SetAsideRow, ownerFingerprint: string): [SealedRow | null | undefined, () => void] {
  const version = useOwnerDataVersion();
  const [kept, setKept] = useState<SealedRow | null | undefined>(undefined);
  const [asked, setAsked] = useState(0);
  useEffect(() => {
    let live = true;
    getSetAsideRow(ownerFingerprint, row).then((k) => { if (live) setKept(k); }, () => { if (live) setKept(undefined); });
    return () => { live = false; };
  }, [ownerFingerprint, row, version, asked]);
  return [kept, useCallback(() => setAsked((n) => n + 1), [])];
}

const btn = { alignSelf: 'flex-start', fontSize: 12, padding: '6px 12px', borderRadius: 8, background: 'transparent', cursor: 'pointer' } as const;

export function StartOverNotice({ row, ownerFingerprint }: { row: SetAsideRow; ownerFingerprint: string }) {
  useOwnerDataVersion();
  const words = START_OVER_COPY[row];
  const spec = SPECS[row];
  const [kept, lookAgain] = useKeptAside(row, ownerFingerprint);
  const [line, setLine] = useState<string | null>(null);
  const [asking, setAsking] = useState<SealedRow | null>(null); // the record the question is about: only that one may go
  const [busy, setBusy] = useState(false);
  const running = useRef(false); // two taps before the next draw: one runs

  const once = async (work: () => Promise<string>) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setLine(null);
    try {
      setLine(await work());
    } finally {
      running.current = false;
      setBusy(false);
      setAsking(null);
      lookAgain();
    }
  };
  const start = () => once(async () => {
    const outcome = await startOwnerRowOver(spec, ownerFingerprint);
    if (outcome === 'done') return words.done;
    if (outcome === 'keys-changed') return START_OVER_KEYS_CHANGED;
    return outcome === 'already' ? START_OVER_ALREADY : START_OVER_NOTHING;
  });
  const remove = (about: SealedRow) => once(() => deleteSetAsideRow(ownerFingerprint, row, about).then((gone) => (gone ? words.removed : START_OVER_NOT_REMOVED), () => START_OVER_NOT_REMOVED));

  const offer = mayStartOver(spec, ownerFingerprint);
  const cantRead = ownerRowCannot(spec, ownerFingerprint) === 'not-understood';
  if (!offer && !cantRead && !kept && line === null) return null;
  return (
    <div data-testid={`start-over-${row}`} style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: 12, borderRadius: 10, border: `1px solid ${E.border}`, fontSize: 12, lineHeight: 1.5, color: E.muted }}>
      {offer ? (
        <>
          <p style={{ margin: 0 }}>{words.offer}</p>
          <button type="button" data-testid={`start-over-${row}-go`} disabled={busy} onClick={() => void start()} style={{ ...btn, border: `1px solid ${E.borderLit}`, color: E.accent }}>
            {words.action}
          </button>
        </>
      ) : null}
      {cantRead ? <p style={{ margin: 0 }}>{words.cantRead}</p> : null}
      {line !== null ? <p role="status" data-testid={`start-over-${row}-line`} style={{ margin: 0, color: E.text }}>{line}</p> : null}
      {kept ? (
        <>
          <p style={{ margin: 0 }} data-testid={`start-over-${row}-kept`}>{words.kept}</p>
          {asking ? (
            <div role="alertdialog" aria-label={words.remove} style={{ display: 'flex', flexDirection: 'column', gap: 8, color: E.text }}>
              <p style={{ margin: 0 }}>{words.removeConfirm}</p>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button type="button" data-testid={`start-over-${row}-remove-confirm`} disabled={busy} onClick={() => void remove(asking)} style={{ ...btn, border: `1px solid ${E.borderLit}`, color: E.danger }}>
                  {words.remove}
                </button>
                <button type="button" disabled={busy} onClick={() => setAsking(null)} style={{ ...btn, border: `1px solid ${E.border}`, color: E.muted }}>
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <button type="button" data-testid={`start-over-${row}-remove`} disabled={busy} onClick={() => setAsking(kept)} style={{ ...btn, border: `1px solid ${E.border}`, color: E.muted }}>
              {words.remove}
            </button>
          )}
        </>
      ) : null}
    </div>
  );
}
