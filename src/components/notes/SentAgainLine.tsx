'use client';
// src/components/notes/SentAgainLine.tsx
// One quiet line at the end of a person's chat: their phone asked for letters it could not open, and this app sent {n} of them again (send-again.ts). It asks for nothing.
// One line per person with a running total, shown when no round is running here; dismissing it tells those, and letters sent later make a new line that counts only them.
import { useCallback, useEffect, useRef, useState } from 'react';
import { dismissSentAgain, sentAgainUntold } from '@/lib/sync/send-again-live';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { NOTES_COPY, sentAgainLine } from './notes-copy';

const REFRESH_MS = 5000;

/** Mounted with a key per owner and person, so a number never shows in somebody else's chat. */
export function SentAgainLine({ ownerFingerprint, peerFingerprint, peerName, storeReady }: { ownerFingerprint: string; peerFingerprint: string; peerName: string; storeReady: boolean }) {
  const [n, setN] = useState(0);
  const seq = useRef(0);
  const load = useCallback(async () => {
    const mine = ++seq.current;
    const v = storeReady ? await sentAgainUntold(ownerFingerprint, peerFingerprint).catch(() => 0) : 0;
    if (mine === seq.current) setN(v);
  }, [ownerFingerprint, peerFingerprint, storeReady]);
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), REFRESH_MS);
    return () => { clearInterval(t); seq.current += 1; };
  }, [load]);
  const dismiss = async () => {
    seq.current += 1; // a read already under way must not bring it back
    const shown = n;
    setN(0);
    try { await dismissSentAgain(ownerFingerprint, peerFingerprint, shown); } catch { /* not saved: the line comes back at the next look, the safe direction */ }
  };
  return n > 0 ? <SentAgainView text={sentAgainLine(n, peerName)} onDismiss={() => void dismiss()} /> : null;
}

export function SentAgainView({ text, onDismiss }: { text: string; onDismiss: () => void }) {
  return (
    <div role="status" data-testid="notes-sent-again" style={{ display: 'flex', gap: 8, alignItems: 'flex-start', justifyContent: 'center', margin: '8px 0', fontSize: 12, lineHeight: 1.45, color: E.muted }}>
      <span style={{ minWidth: 0, overflowWrap: 'anywhere' }}>{text}</span>
      <button type="button" data-testid="notes-sent-again-dismiss" aria-label={NOTES_COPY.dismissSentAgain} onClick={onDismiss} style={{ background: 'none', border: 'none', padding: '0 6px', color: E.muted, cursor: 'pointer', font: 'inherit' }}>
        ×
      </button>
    </div>
  );
}
