'use client';

// The question a sender gets once tries for a changed detail have slowed to about once a day: one line per changed detail, never one per person,
// with Keep trying, Remind me and Stop trying. No answer changes nothing: the app keeps trying.

import React, { useEffect, useState } from 'react';
import { solarEmber as E } from '../recovery/solar-ember';
import { emptyOwedUpdatesRow, owedPendingAsks, type OwedPendingAsk } from '@/lib/contacts/owed-updates';
import { admittedPeopleNow, answerOwedPending, readOwedUpdatesForUi, type OwedAnswerWriteResult } from '@/lib/sync/owed-live';
import { RETRY_DROP, RETRY_KEEP, RETRY_REMIND } from '@/lib/messaging/retry-policy';
import { mayAlreadyHaveLine, owedAnswerFailureLine } from './method-revise-copy';

const LOOK_AGAIN_MS = 30_000;

export function owedFieldWord(method: string): string {
  if (method === 'email') return 'email';
  if (method === 'site') return 'website';
  if (method === 'signal') return 'Signal number';
  return `${method} number`;
}

/** The detail is named by its kind, never by its value: the screen may be seen by somebody else. */
export function stillPendingLine(ask: OwedPendingAsk): string {
  const n = ask.people.length;
  return `Your new ${owedFieldWord(ask.method)} is still pending for ${n.toLocaleString('en-US')} ${n === 1 ? 'person' : 'people'}. The app keeps trying while it's open.`;
}

export function stopTryingLine(ask: OwedPendingAsk): string {
  return ask.mayHave.length > 0 ? mayAlreadyHaveLine(owedFieldWord(ask.method)) : `They keep your old ${owedFieldWord(ask.method)}.`;
}

const btn: React.CSSProperties = { minHeight: 32, padding: '0 10px', background: 'none', border: `1px solid ${E.muted}`, borderRadius: 8, color: E.text, cursor: 'pointer', fontSize: 12 };

/** One question. It holds the people it was drawn with, so an answer acts on the number the owner read. */
export function OwedPendingQuestion({ ask, stopping, failure, onAnswer, onStopAsk }: {
  ask: OwedPendingAsk;
  stopping: boolean;
  failure?: string | null;
  onAnswer: (ask: OwedPendingAsk, choice: 'keep' | 'remind' | 'stop') => void;
  onStopAsk: (ask: OwedPendingAsk) => void;
}) {
  return (
    <div data-testid="owed-still-pending" style={{ border: `1px solid ${E.border}`, borderRadius: 12, padding: '12px 14px', marginBottom: 12, maxWidth: 440, width: '100%', fontSize: 13, color: E.text, lineHeight: 1.5 }}>
      <div>{stillPendingLine(ask)}</div>
      {stopping ? <div data-testid="owed-pending-stop-line" style={{ marginTop: 6, color: E.muted }}>{stopTryingLine(ask)}</div> : null}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
        <button type="button" data-testid="owed-pending-keep" onClick={() => onAnswer(ask, 'keep')} style={btn}>{RETRY_KEEP}</button>
        <button type="button" data-testid="owed-pending-remind" onClick={() => onAnswer(ask, 'remind')} style={btn}>{RETRY_REMIND}</button>
        <button type="button" data-testid="owed-pending-stop" onClick={() => (stopping ? onAnswer(ask, 'stop') : onStopAsk(ask))} style={{ ...btn, borderColor: E.danger }}>{RETRY_DROP}</button>
      </div>
      {failure ? <div data-testid="owed-pending-refused" style={{ marginTop: 6, color: E.danger }}>{failure}</div> : null}
    </div>
  );
}

/** The question being stopped keeps the people it counted, while what it says about them follows the list: a try may have gone unanswered since the first tap. */
export function stoppingAsk(held: OwedPendingAsk, now: OwedPendingAsk): OwedPendingAsk {
  const may = new Set([...held.mayHave, ...now.mayHave]);
  return { ...held, mayHave: held.people.filter((person) => may.has(person)) };
}

const keyOf = (ask: OwedPendingAsk) => `${ask.method}\0${ask.value}`;

/** A first tap on Stop trying ends with its question: one that comes back later starts again at the first tap. */
export function keptStopping(held: OwedPendingAsk | null, asks: readonly OwedPendingAsk[]): OwedPendingAsk | null {
  return held && asks.some((ask) => keyOf(ask) === keyOf(held)) ? held : null;
}

export function OwedStillPending({ ownerFingerprint }: { ownerFingerprint: string }) {
  const [asks, setAsks] = useState<OwedPendingAsk[]>([]);
  // The question being stopped stays as it was drawn at the first tap: the second tap stops exactly the people that line counted.
  const [stopping, setStopping] = useState<OwedPendingAsk | null>(null);
  const [failure, setFailure] = useState<{ key: string; line: string } | null>(null);
  const [turn, setTurn] = useState(0);

  useEffect(() => {
    let live = true;
    const look = async () => {
      const held = await readOwedUpdatesForUi(ownerFingerprint);
      const row = held.state === 'ok' ? held.value : emptyOwedUpdatesRow();
      // The book is read only when somebody in the list has slowed down that far.
      const anybody = owedPendingAsks(row, Date.now(), new Set(row.people.map((p) => p.person))).length > 0;
      const next = anybody ? owedPendingAsks(row, Date.now(), await admittedPeopleNow(ownerFingerprint)) : [];
      if (!live) return;
      setAsks(next);
      setStopping((held) => keptStopping(held, next));
    };
    void look().catch(() => undefined);
    const timer = setInterval(() => void look().catch(() => undefined), LOOK_AGAIN_MS);
    return () => { live = false; clearInterval(timer); };
  }, [ownerFingerprint, turn]);

  const answer = async (ask: OwedPendingAsk, choice: 'keep' | 'remind' | 'stop') => {
    setFailure(null);
    let write: OwedAnswerWriteResult;
    try {
      write = await answerOwedPending(ownerFingerprint, { method: ask.method, value: ask.value, people: ask.people, choice });
    } catch {
      write = { ok: false, reason: 'failed' };
    }
    if (!write.ok) {
      setFailure({ key: keyOf(ask), line: owedAnswerFailureLine(write.reason === 'locked' ? { reason: 'locked' } : { reason: 'other' }, 'answer again') });
      return;
    }
    setStopping(null);
    setAsks((held) => held.filter((x) => keyOf(x) !== keyOf(ask)));
    setTurn((n) => n + 1);
  };

  return (
    <>
      {asks.map((drawn) => {
        const isStopping = stopping !== null && keyOf(stopping) === keyOf(drawn);
        return (
          <OwedPendingQuestion
            key={keyOf(drawn)}
            ask={isStopping ? stoppingAsk(stopping, drawn) : drawn}
            stopping={isStopping}
            failure={failure?.key === keyOf(drawn) ? failure.line : null}
            onAnswer={(ask, choice) => void answer(ask, choice)}
            onStopAsk={setStopping}
          />
        );
      })}
    </>
  );
}
