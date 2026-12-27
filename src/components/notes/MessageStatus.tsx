'use client';
// src/components/notes/MessageStatus.tsx
// The line under a message: its time and, on our own messages, one icon for what we KNOW about it. Empty circle = being sent from this tab right now, one check in a
// circle = the relay took it, two = a verified receipt, one check in a DASHED circle = taken but unconfirmed for longer than the relay holds a letter, X = not sent, dash = saved here and nothing more known. Never filled and never blue: elsewhere that means "read".
// The words are statusLabel's own. "Not sent" always shows them; the other icons are buttons named by them, and a tap opens them under the message.
import { useState, type ReactNode } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { NOTES_COPY } from './notes-copy';
import { statusLabel, type NoteBubbleStatus } from './notes-status';

/** 'sending' is not a stored status: storedNoteStatus() cannot return it, so no saved message can say it. */
export type ShownStatus = NoteBubbleStatus | 'sending';

const CIRCLE = <circle cx="7" cy="7" r="5.5" />;
const SHAPES: Record<Exclude<ShownStatus, 'inbound'>, { width: number; shape: ReactNode }> = {
  sending: { width: 14, shape: CIRCLE },
  'sent-unconfirmed': { width: 14, shape: <>{CIRCLE}<path d="M4.4 7.2l1.8 1.8 3.4-3.8" /></> },
  delivered: { width: 21, shape: <><path d="M10.5 2.76A5.5 5.5 0 1 0 10.5 11.24" /><path d="M3.8 7.2l1.6 1.6 2.6-3.2" /><circle cx="14" cy="7" r="5.5" /><path d="M11.4 7.2l1.8 1.8 3.4-3.8" /></> },
  'no-confirmation': { width: 14, shape: <><circle cx="7" cy="7" r="5.5" strokeDasharray="1.9 2.42" /><path d="M4.4 7.2l1.8 1.8 3.4-3.8" /></> },
  'not-sent': { width: 14, shape: <>{CIRCLE}<path d="M4.9 4.9l4.2 4.2M9.1 4.9l-4.2 4.2" /></> },
  saved: { width: 14, shape: <path d="M3.5 7h7" /> },
};

export function StatusIcon({ status }: { status: Exclude<ShownStatus, 'inbound'> }) {
  const { width, shape } = SHAPES[status];
  return (
    <svg data-icon={status} aria-hidden="true" width={width} height={14} viewBox={`0 0 ${width} 14`} fill="none" stroke={status === 'not-sent' ? E.danger : E.muted} strokeWidth={1.4} strokeLinecap="round" strokeLinejoin="round" style={{ display: 'block', flexShrink: 0 }}>
      {shape}
    </svg>
  );
}

export function MessageStatusView({ status, time, open, onToggle }: { status: ShownStatus; time: string; open: boolean; onToggle: () => void }) {
  const words = status === 'sending' ? NOTES_COPY.sendingAction : statusLabel(status);
  const wordsInRow = status === 'not-sent' || status === 'sending';
  return (
    <>
      <div style={{ margin: 0, fontSize: 11, color: E.muted, display: 'flex', gap: 6, alignItems: 'center', justifyContent: status === 'inbound' ? 'flex-start' : 'flex-end' }}>
        {time ? <span style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>{time}</span> : null}
        {status === 'inbound' ? null : wordsInRow ? (
          <>
            <span data-testid="notes-sent-status">{words}</span>
            <StatusIcon status={status} />
          </>
        ) : (
          // 24 px high and at least 24 wide to hit with a thumb; the negative margin keeps the line as low as its text
          <button type="button" data-testid="notes-status-icon" aria-label={words} aria-expanded={open} onClick={onToggle} style={{ display: 'inline-flex', alignItems: 'center', justifyContent: 'center', minWidth: 24, height: 24, margin: '-5px 0', padding: 0, background: 'none', border: 'none', cursor: 'pointer' }}>
            <StatusIcon status={status} />
          </button>
        )}
      </div>
      {open && status !== 'inbound' && !wordsInRow ? (
        <p data-testid="notes-sent-status" style={{ margin: '4px 0 0', fontSize: 11, color: E.muted, textAlign: 'right' }}>{words}</p>
      ) : null}
    </>
  );
}

export function MessageStatus({ status, time }: { status: ShownStatus; time: string }) {
  const [open, setOpen] = useState(false);
  return <MessageStatusView status={status} time={time} open={open} onToggle={() => setOpen((o) => !o)} />;
}

/** The line under the Send button, about the latest send. Green ONLY when the relay took it (exactly true); anything else is muted, whatever the words say. */
export function SendLine({ taken, text }: { taken: boolean; text: string }) {
  return (
    <p data-testid="notes-send-status" style={{ color: taken === true ? E.ok : E.muted, fontSize: 13, margin: '10px 0 0' }}>
      {text}
    </p>
  );
}
