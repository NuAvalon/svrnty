// The words and the taps of the still-pending question, driven through the component that draws it.
// Run: node --import tsx --test src/components/identity/owed-still-pending.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { OwedPendingQuestion, keptStopping, stoppingAsk } from './OwedStillPending';
import { emptyOwedUpdatesRow, mergeOwedSend, settleOwedTrying, unselectedMayHaveIt, type OwedPendingAsk } from '@/lib/contacts/owed-updates';
import { unselectedWaitingLine } from './method-revise-copy';

const ask = (people: number, mayHave = 0, method = 'email'): OwedPendingAsk => {
  const ids = Array.from({ length: people }, (_, i) => i.toString(16).padStart(64, '0'));
  return { method, value: 'secret@new.example', people: ids, mayHave: ids.slice(0, mayHave) };
};
const words = (a: OwedPendingAsk, stopping = false) =>
  renderToStaticMarkup(createElement(OwedPendingQuestion, { ask: a, stopping, onAnswer: () => undefined, onStopAsk: () => undefined })).replace(/&#x27;/g, "'").replace(/<[^>]+>/g, '|').replace(/\|+/g, '|');

test('the line names the detail by its kind, counts people in plain words, and never shows the value', () => {
  assert.equal(words(ask(3)), "|Your new email is still pending for 3 people. The app keeps trying while it's open.|Keep trying|Remind me|Stop trying|");
  assert.match(words(ask(1)), /still pending for 1 person\./);
  assert.match(words(ask(1234, 0, 'signal')), /^\|Your new Signal number is still pending for 1,234 people\./);
  for (const stopping of [false, true]) assert.doesNotMatch(words(ask(2, 1), stopping), /secret/);
});

test('stopping says who may already have it: only when an earlier try went unanswered', () => {
  assert.match(words(ask(3), true), /\|They keep your old email\.\|/);
  assert.match(words(ask(3, 1), true), /\|Some of them may already have your new email\. Your phone couldn't tell if an earlier try got through\.\|/);
  assert.doesNotMatch(words(ask(3, 1), true), /They keep/);
  assert.doesNotMatch(words(ask(3, 1)), /may already have/, 'said at the stop, not before');
});

test('a try that goes unanswered after the first tap changes what the open question says, not whom it stops', () => {
  const held = ask(3);
  const now = { ...held, people: [...held.people, 'f'.repeat(64)], mayHave: [held.people[1], 'f'.repeat(64)] };
  const shown = stoppingAsk(held, now);
  assert.deepEqual(shown.people, held.people, 'somebody who joined later is not stopped');
  assert.deepEqual(shown.mayHave, [held.people[1]]);
  assert.match(words(shown, true), /may already have your new email/);
  assert.deepEqual(stoppingAsk(shown, held).mayHave, [held.people[1]], 'once unanswered, always said');
});

test('a first tap on Stop trying ends with its question; while the question stands it stays, whoever is counted now', () => {
  const held = ask(3);
  assert.equal(keptStopping(held, [ask(2)]), held, 'same detail, fewer people');
  assert.equal(keptStopping(held, []), null, 'gone');
  assert.equal(keptStopping(held, [{ ...held, value: 'newer@example.test' }]), null, 'another value');
  assert.equal(keptStopping(null, [held]), null);
});

test('people left out of a new change: the line claims nothing about delivery once an earlier try of theirs went unanswered', () => {
  const [a, b] = ask(2).people;
  const sent = mergeOwedSend(emptyOwedUpdatesRow(), { method: 'email', value: 'x@new.example', people: [a, b], at: '2026-12-29T00:00:00.000Z' }).row;
  const row = settleOwedTrying(settleOwedTrying(sent, a, sent.people[0].methods, 'refused'), b, sent.people[1].methods, 'unanswered');
  assert.equal(unselectedMayHaveIt(row, 'email', [b]), false, 'only the people left out count');
  assert.equal(unselectedMayHaveIt(row, 'email', [a]), true);
  assert.equal(unselectedWaitingLine(2, false), "2 people you're not sending this to haven't got your earlier change either. They'll keep your old details.");
  assert.equal(unselectedWaitingLine(2, true), "2 people you're not sending this to were still waiting for your earlier change. Some of them may already have it. Your phone couldn't tell if an earlier try got through.");
});

test('the first tap on Stop trying only asks; the second hands over the people the question was drawn with', () => {
  const drawn = ask(3);
  const calls: unknown[] = [];
  const tap = (stopping: boolean, id: string) => {
    const find = (node: ReactNode): ReactElement<{ onClick: () => void }> | null => {
      if (Array.isArray(node)) { for (const x of node) { const hit = find(x); if (hit) return hit; } return null; }
      if (!node || typeof node !== 'object' || !('props' in node)) return null;
      const el = node as ReactElement<{ 'data-testid'?: string; children?: ReactNode; onClick: () => void }>;
      return el.props['data-testid'] === id ? el : find(el.props.children);
    };
    const button = find(OwedPendingQuestion({ ask: drawn, stopping, onAnswer: (a, choice) => calls.push([choice, a.people]), onStopAsk: () => calls.push('asked') }));
    assert.ok(button, id);
    button.props.onClick();
  };
  tap(false, 'owed-pending-stop');
  tap(true, 'owed-pending-stop');
  tap(false, 'owed-pending-keep');
  tap(false, 'owed-pending-remind');
  assert.deepEqual(calls, ['asked', ['stop', drawn.people], ['keep', drawn.people], ['remind', drawn.people]]);
});
