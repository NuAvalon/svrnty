'use client';

// CUR-2 — version-history + one-tap restore-previous chrome (Solar Ember).
// Signing / deposit stay stubbed.

import React, { useMemo, useState } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  type MethodRevision,
  forgetRecipientsAndOlder,
  latestRevision,
  lookForOlderHistory,
  METHOD_HISTORY_ROW,
  requestRestorePrevious,
  summarizeRevision,
} from './method-history';
import { FORGET_NOT_FINISHED, FORGET_OLDER_KEPT, OWNER_DATA_COPY, START_OVER_NOTHING, forgetAlso, historyClosedLine, refusedSaveLine } from './owner-data-copy';
import { OWED_GIVE_UP_DAYS } from '@/lib/contacts/owed-updates';
import { StartOverNotice } from './StartOverNotice';
import type { SealedRow } from '@/lib/identity/client-store';
import { ownerRowCannot, readOwnerRow } from '@/lib/identity/owner-data';


function owedFieldOf(kind: MethodRevision['kind']): string {
  if (kind === 'email') return 'email';
  if (kind === 'site') return 'website';
  if (kind === 'signal') return 'Signal number';
  return `${kind} number`;
}

/** H1/H2/H3. The name is supplied from the book at render time; neither the owed row nor the history row stores it. */
function owedOutcomeLine(r: MethodRevision, bookName: string | undefined): string | null {
  if (!r.owedOutcome) return null;
  const field = owedFieldOf(r.kind);
  if (r.owedOutcome.result === 'sent') return `Sent your new ${field} to ${bookName || 'Unnamed'}.`;
  if (r.owedOutcome.result === 'not-sent') return `Not sent your new ${field} to ${bookName || 'Unnamed'}.`;
  const people = r.owedOutcome.people ?? r.recipientFingerprints.length;
  return `svrnty stopped trying after ${OWED_GIVE_UP_DAYS} days. ${people} people didn't get your new ${field}.`;
}

export function MethodHistoryPanel({
  ownerFingerprint,
  peerFingerprint,
  peerName,
  revisions,
  peerWireVersion,
  onHistoryChange,
}: {
  ownerFingerprint: string;
  peerFingerprint?: string;
  revisions: MethodRevision[];
  /** The fresh book name for peerFingerprint, used only at draw time for owed outcome lines. */
  peerName?: string;
  /** Peer's last accepted wire version (bookkeeping) — display only. */
  peerWireVersion?: number | null;
  onHistoryChange?: () => void;
}) {
  const [status, setStatus] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  // The question on the screen: which revision, and which older record it was about (null = none, undefined = couldn't look).
  const [confirmForget, setConfirmForget] = useState<{ id: string; older: SealedRow | null | undefined } | null>(null);
  const confirmForgetId = confirmForget?.id ?? null;

  // "Forget who I told": the recipient list is pending until the owed row is clear, then the forgotten mark lands. Nothing is sent.
  const [noticeTurn, setNoticeTurn] = useState(0); // a new turn makes the notice look again: Forget may have deleted what it shows
  // The look comes first, so the question never rests on one that isn't back yet.
  const askForget = async (id: string) => {
    const older = await lookForOlderHistory(ownerFingerprint);
    setConfirmForget({ id, older });
  };
  // An older history that can't be opened goes too, as the question said. The line on the screen waits for the write.
  const forgetAndSay = async (revisionId: string, older: SealedRow | null | undefined) => {
    const ended = await forgetRecipientsAndOlder(ownerFingerprint, revisionId, older);
    setNoticeTurn((n) => n + 1);
    if (ended === 'refused') {
      // The history is not open here: nothing was written; say why.
      setStatus(refusedSaveLine(readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).state));
      return;
    }
    if (ended === 'not-written') {
      setStatus(START_OVER_NOTHING);
      return;
    }
    if (ended === 'not-finished') {
      setStatus(FORGET_NOT_FINISHED);
      onHistoryChange?.(); // the names are gone already, so the list is drawn again
      return;
    }
    setStatus(ended === 'forgotten' ? OWNER_DATA_COPY.forgotten : FORGET_OLDER_KEPT);
    onHistoryChange?.();
  };
  const forget = (revisionId: string) => {
    const older = confirmForget?.older; // the record the question was about, not the newest look
    setConfirmForget(null);
    void forgetAndSay(revisionId, older);
  };

  const ordered = useMemo(
    () => [...revisions].sort((a, b) => b.localVersion - a.localVersion),
    [revisions]
  );
  const current = latestRevision(revisions);
  const cannot = ownerRowCannot(METHOD_HISTORY_ROW, ownerFingerprint);
  const noticeSaysIt = cannot === 'wont-open' || cannot === 'not-understood'; // the notice below says why, so the short line would say it twice
  const historyState = readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).state; // an empty list means "none yet" only when this is 'ok'

  const restore = async (revisionId: string) => {
    setBusyId(revisionId);
    setStatus(null);
    try {
      const result = await requestRestorePrevious({
        ownerFingerprint,
        revisionId,
      });
      setStatus(result.message);
      onHistoryChange?.();
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div
      style={{
        fontSize: 12,
        color: E.muted,
        padding: 12,
        borderRadius: 8,
        border: `1px solid ${E.border}`,
        background: 'color-mix(in srgb, var(--se-accent) 5%, transparent)',
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
      }}
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'baseline' }}>
        <strong style={{ color: E.text, fontWeight: 600, fontSize: 13 }}>
          Version history
        </strong>
        {current ? (
          <span style={{ color: E.accent, fontFamily: E.fontMono, fontSize: 11 }}>
            local v{current.localVersion}
          </span>
        ) : historyState === 'ok' ? (
          <span style={{ fontSize: 11 }}>no local revisions yet</span>
        ) : null}
        {typeof peerWireVersion === 'number' && peerWireVersion > 0 && (
          <span style={{ fontSize: 11, color: E.dim }}>
            peer card wire v{peerWireVersion}
          </span>
        )}
      </div>

      <p style={{ margin: 0, lineHeight: 1.45, fontSize: 11 }}>
        Correct or retract a method update here. Restore writes a{' '}
        <em style={{ color: E.text, fontStyle: 'normal' }}>new</em> local
        revision with the prior value — never rolls a wire version backward.
        {peerFingerprint
          ? ' Showing your log (filtered to this peer when audience-tagged).'
          : null}
      </p>

      {ordered.length === 0 ? (
        <p style={{ margin: 0, fontSize: 11, color: E.dim }}>
          {historyState === 'ok'
            ? 'Empty. After you revise a contact method (and optionally notify peers), revisions appear here for one-tap restore.'
            : noticeSaysIt ? null : historyClosedLine(historyState)}
        </p>
      ) : (
        <ul
          style={{
            listStyle: 'none',
            margin: 0,
            padding: 0,
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
            maxHeight: 220,
            overflowY: 'auto',
          }}
        >
          {ordered.map((r, i) => (
            <li
              key={r.id}
              style={{
                padding: '8px 10px',
                borderRadius: 6,
                border: `1px solid ${i === 0 ? E.borderLit : E.border}`,
                background: 'color-mix(in srgb, var(--se-surface-solid) 80%, transparent)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  gap: 8,
                  alignItems: 'center',
                }}
              >
                <span style={{ color: E.text, fontFamily: E.fontMono, fontSize: 11 }}>
                  v{r.localVersion}
                  {i === 0 ? ' · current' : ''}
                </span>
                <span style={{ fontSize: 10, color: E.dim }}>
                  {r.status === 'local-only' ? 'local draft' : r.status}
                </span>
              </div>
              <div style={{ marginTop: 4, color: E.muted, lineHeight: 1.4 }}>
                {summarizeRevision(r)}
              </div>
              {owedOutcomeLine(r, peerName) ? (
                <div style={{ marginTop: 2, fontSize: 10, color: E.dim }}>{owedOutcomeLine(r, peerName)}</div>
              ) : r.note ? (
                <div style={{ marginTop: 2, fontSize: 10, color: E.dim }}>{r.note}</div>
              ) : null}
              <div style={{ marginTop: 6, fontSize: 10, color: E.dim }}>
                {new Date(r.created_at).toLocaleString()}
                {r.recipientsForgotten
                  ? ` · ${OWNER_DATA_COPY.forgotten}`
                  : r.recipientFingerprints.length > 0
                    ? ` · ${OWNER_DATA_COPY.told(r.recipientFingerprints.length)}`
                    : null /* nobody told: nothing is said (never "told 0 people") */}
              </div>
              {!r.recipientsForgotten && (r.recipientFingerprints.length > 0 || r.recipientsForgetPending === true) && confirmForgetId !== r.id && (
                <button
                  type="button"
                  data-testid="forget-who-i-told"
                  onClick={() => void askForget(r.id)}
                  style={{ marginTop: 6, fontSize: 11, padding: 0, border: 'none', background: 'none', color: E.muted, textDecoration: 'underline', cursor: 'pointer' }}
                >
                  {OWNER_DATA_COPY.forgetAction}
                </button>
              )}
              {confirmForgetId === r.id && (
                <div role="alertdialog" aria-label={OWNER_DATA_COPY.forgetAction} style={{ marginTop: 6, fontSize: 11, color: E.text, lineHeight: 1.4 }}>
                  <p style={{ margin: '0 0 6px' }}>{OWNER_DATA_COPY.forgetConfirm}{forgetAlso(confirmForget?.older)}</p>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button
                      type="button"
                      data-testid="forget-who-i-told-confirm"
                      onClick={() => forget(r.id)}
                      style={{ fontSize: 11, padding: '4px 10px', borderRadius: 6, border: `1px solid ${E.borderLit}`, background: 'transparent', color: E.accent, cursor: 'pointer' }}
                    >
                      {OWNER_DATA_COPY.forgetAction}
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmForget(null)}
                      style={{ fontSize: 11, padding: '4px 10px', borderRadius: 6, border: `1px solid ${E.border}`, background: 'transparent', color: E.muted, cursor: 'pointer' }}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
              {(r.previousValue !== undefined || i < ordered.length - 1) && (
                <button
                  type="button"
                  disabled={busyId === r.id}
                  onClick={() => void restore(r.id)}
                  style={{
                    marginTop: 8,
                    fontSize: 11,
                    padding: '5px 10px',
                    borderRadius: 6,
                    border: `1px solid ${E.borderLit}`,
                    background: 'color-mix(in srgb, var(--se-accent) 14%, transparent)',
                    color: E.accent,
                    cursor: busyId === r.id ? 'wait' : 'pointer',
                    opacity: busyId === r.id ? 0.6 : 1,
                  }}
                >
                  {busyId === r.id ? '…' : 'Restore previous'}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}

      <StartOverNotice key={`${ownerFingerprint}:${noticeTurn}`} row="method-history" ownerFingerprint={ownerFingerprint} />

      {status && (
        <p
          style={{
            margin: 0,
            fontSize: 11,
            lineHeight: 1.45,
            color: status.includes('not live') ? E.accent2 : E.muted,
          }}
          role="status"
        >
          {status}
        </p>
      )}
    </div>
  );
}
