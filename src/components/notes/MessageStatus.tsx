'use client';
// src/components/notes/MessageStatus.tsx
// The line under a message: its time and, on our own messages, one icon for what we KNOW about it. Empty circle = being sent from this tab right now, one check in a
// circle = the relay took it, two = a verified receipt, one check in a DASHED circle = taken but unconfirmed for longer than the relay holds a letter, X in a circle = not sent, plain X = not delivered,
// a small clock = waiting, dash = saved here and nothing more known. Never filled and never blue: elsewhere that means "read".
// The words are statusLabel's own. "Not sent" always shows them; waiting and not-delivered keep their words in the row, and a tap opens what waiting means.
import { useState, type ReactNode } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { NOTES_COPY } from './notes-copy';
import { statusLabel, type NoteBubbleStatus } from './notes-status';

/** 'sending' is not a stored status: storedNoteStatus() cannot return it, so no saved message can say it. */
export type ShownStatus = NoteBubbleStatus | 'sending';

const CIRCLE = <circle cx="7" cy="7" r="5.5" />;
const X_IN_CIRCLE = <>{CIRCLE}<path d="M4.9 4.9l4.2 4.2M9.1 4.9l-4.2 4.2" /></>;
const PLAIN_X = <path d="M4 4l6 6M10 4l-6 6" />;
const SHAPES: Record<Exclude<ShownStatus, 'inbound'>, { width: number; shape: ReactNode }> = {
  sending: { width: 14, shape: CIRCLE },
  'sent-unconfirmed': { width: 14, shape: <>{CIRCLE}<path d="M4.4 7.2l1.8 1.8 3.4-3.8" /></> },
  delivered: { width: 21, shape: <><path d="M10.5 2.76A5.5 5.5 0 1 0 10.5 11.24" /><path d="M3.8 7.2l1.6 1.6 2.6-3.2" /><circle cx="14" cy="7" r="5.5" /><path d="M11.4 7.2l1.8 1.8 3.4-3.8" /></> },
  'no-confirmation': { width: 14, shape: <><circle cx="7" cy="7" r="5.5" strokeDasharray="1.9 2.42" /><path d="M4.4 7.2l1.8 1.8 3.4-3.8" /></> },
  'not-sent': { width: 14, shape: X_IN_CIRCLE },
  'not-delivered': { width: 14, shape: PLAIN_X },
  waiting: { width: 14, shape: <>{CIRCLE}<path d="M7 4.4v2.8l1.9 1.2" /></> },
  saved: { width: 14, shape: <path d="M3.5 7h7" /> },
};

export function StatusIcon({ status }: { status: Exclude<ShownStatus, 'inbound'> }) {
  const { width, shape } = SHAPES[status];
  const danger = status === 'not-sent' || status === 'not-delivered';
  return (
    <svg data-icon={status} aria-hidden="true" width={width} height={14} viewBox={`0 0 ${width} 14`} fill="none" stroke={danger ? E.danger : E.muted} strokeWidth={1.4} strokeLinecap="round" strokeLinejoin="round" style={{ display: 'block', flexShrink: 0 }}>
      {shape}
    </svg>
  );
}

type MessageStatusProps = {
  status: ShownStatus;
  time: string;
  onSendAgain?: () => void;
  sendAgainUsed?: boolean;
  /** One of the phone's own tries before this row ended may have arrived. */
  maybeTaken?: boolean;
  sendAgainLast?: 'refused' | 'unclear';
  /** The take-back could not be written even after its one fresh retry. */
  sendAgainWriteFailed?: boolean;
  /** At the retry floor: show the still-pending line and the sender's three choices. */
  floorAsk?: boolean;
  onRetryKeep?: () => void;
  onRetryRemind?: () => void;
  onRetryDrop?: () => void;
};

function sendAgainTerminalLine(status: ShownStatus, writeFailed: boolean | undefined): string | null {
  return status === 'not-delivered' && writeFailed === true ? NOTES_COPY.sendAgainWriteFailed : null;
}

export function MessageStatusView({ status, time, open, onToggle, onSendAgain, sendAgainUsed, maybeTaken, sendAgainLast, sendAgainWriteFailed, floorAsk, onRetryKeep, onRetryRemind, onRetryDrop }: MessageStatusProps & { open: boolean; onToggle: () => void }) {
  const terminalLine = sendAgainTerminalLine(status, sendAgainWriteFailed);
  const words = terminalLine ?? (status === 'sending' ? NOTES_COPY.sendingAction : status === 'waiting' && floorAsk ? NOTES_COPY.stillPending : ((status === 'not-delivered' || status === 'not-sent') && sendAgainLast === 'unclear') || (status === 'not-sent' && sendAgainUsed) ? NOTES_COPY.sendAgainUnclear : status === 'not-sent' && maybeTaken ? NOTES_COPY.triedUnclear : status === 'not-delivered' && (sendAgainUsed || sendAgainLast) ? NOTES_COPY.notDeliveredSentAgain : statusLabel(status));
  const wordsInRow = status === 'not-sent' || status === 'sending' || status === 'waiting' || status === 'not-delivered';
  const explain = status === 'waiting' || status === 'not-delivered';
  return (
    <>
      <div style={{ margin: 0, fontSize: 11, color: E.muted, display: 'flex', gap: 6, alignItems: 'center', justifyContent: status === 'inbound' ? 'flex-start' : 'flex-end', flexWrap: 'wrap' }}>
        {time ? <span style={{ whiteSpace: 'nowrap', flexShrink: 0 }}>{time}</span> : null}
        {status === 'inbound' ? null : explain ? (
          <>
            <button type="button" data-testid="notes-status-icon" aria-label={words} aria-expanded={open} onClick={onToggle} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, minHeight: 24, margin: '-3px 0', padding: 0, background: 'none', border: 'none', cursor: 'pointer', color: status === 'not-delivered' ? E.danger : E.muted, fontSize: 11 }}>
              <span data-testid="notes-sent-status">{words}</span>
              <StatusIcon status={status} />
            </button>
          </>
        ) : wordsInRow ? (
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
        {onSendAgain && (status === 'not-delivered' || status === 'not-sent') && !sendAgainUsed && !terminalLine ? (
          <button type="button" data-testid="notes-send-again" onClick={onSendAgain} style={{ minHeight: 24, padding: '0 8px', background: 'none', border: `1px solid ${E.muted}`, borderRadius: 8, color: E.text, cursor: 'pointer', fontSize: 11 }}>
            {NOTES_COPY.sendAgain}
          </button>
        ) : null}
        {status === 'waiting' && floorAsk ? (
          <span data-testid="notes-retry-floor-actions" style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>
            <button type="button" data-testid="notes-retry-keep" onClick={onRetryKeep} style={{ minHeight: 24, padding: '0 8px', background: 'none', border: `1px solid ${E.muted}`, borderRadius: 8, color: E.text, cursor: 'pointer', fontSize: 11 }}>{NOTES_COPY.retryKeep}</button>
            <button type="button" data-testid="notes-retry-remind" onClick={onRetryRemind} style={{ minHeight: 24, padding: '0 8px', background: 'none', border: `1px solid ${E.muted}`, borderRadius: 8, color: E.text, cursor: 'pointer', fontSize: 11 }}>{NOTES_COPY.retryRemind}</button>
            <button type="button" data-testid="notes-retry-drop" onClick={onRetryDrop} style={{ minHeight: 24, padding: '0 8px', background: 'none', border: `1px solid ${E.danger}`, borderRadius: 8, color: E.text, cursor: 'pointer', fontSize: 11 }}>{NOTES_COPY.retryDrop}</button>
          </span>
        ) : null}
      </div>
      {open && status !== 'inbound' && explain ? (
        <p data-testid="notes-waiting-info" style={{ margin: '4px 0 0', fontSize: 11, color: E.muted, textAlign: 'right' }}>{NOTES_COPY.waitingInfo}</p>
      ) : open && status !== 'inbound' && !wordsInRow ? (
        <p data-testid="notes-sent-status" style={{ margin: '4px 0 0', fontSize: 11, color: E.muted, textAlign: 'right' }}>{words}</p>
      ) : null}
    </>
  );
}

export function MessageStatus(props: MessageStatusProps) {
  const [open, setOpen] = useState(false);
  return <MessageStatusView {...props} open={open} onToggle={() => setOpen((o) => !o)} />;
}

/** The line under the Send button, about the latest send. Green ONLY when the relay took it (exactly true); anything else is muted, whatever the words say. */
export function SendLine({ taken, text }: { taken: boolean; text: string }) {
  return (
    <p data-testid="notes-send-status" style={{ color: taken === true ? E.ok : E.muted, fontSize: 13, margin: '10px 0 0' }}>
      {text}
    </p>
  );
}
