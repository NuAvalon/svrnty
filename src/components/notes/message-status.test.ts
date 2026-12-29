// src/components/notes/message-status.test.ts
// The status icons: each state has its own shape, the words behind an icon are statusLabel's own, and nothing looks like "read". Run: npx tsx --test src/components/notes/message-status.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MessageStatusView, SendLine, type ShownStatus } from './MessageStatus';
import { NOTES_COPY } from './notes-copy';
import { storedNoteStatus, statusLabel, type NoteBubbleStatus } from './notes-status';

const draw = (status: ShownStatus, open = false) => renderToStaticMarkup(createElement(MessageStatusView, { status, time: '12:34', open, onToggle: () => {} }));
const TAPPED: NoteBubbleStatus[] = ['sent-unconfirmed', 'delivered', 'saved', 'no-confirmation'];
const RETRYING: NoteBubbleStatus[] = ['waiting', 'not-delivered'];
const ALL: ShownStatus[] = [...TAPPED, ...RETRYING, 'not-sent', 'sending'];
const svg = (h: string) => /<svg.*<\/svg>/.exec(h)?.[0] ?? '';

test('I1 every state has its own shape, never filled; only the refusal states are red', () => {
  const inner = ALL.map((s) => svg(draw(s)).replace(/^<svg[^>]*>/, ''));
  assert.equal(new Set(inner).size, ALL.length, 'every state has its own shape');
  for (const s of ALL) {
    const h = svg(draw(s));
    assert.match(h, /^<svg[^>]* fill="none"/); // one fill in the whole icon, and it is none
    assert.equal((h.match(/fill=/g) ?? []).length, 1, s);
    assert.match(h, s === 'not-sent' || s === 'not-delivered' ? /stroke="var\(--se-danger\)"/ : /stroke="var\(--se-muted\)"/, s);
    assert.match(h, /aria-hidden="true"/);
  }
  const checks = (s: ShownStatus) => (svg(draw(s)).match(/<path d="M[\d.]+ 7\.2l/g) ?? []).length;
  assert.deepEqual(ALL.map(checks), [1, 2, 0, 1, 0, 0, 0, 0], 'one check, two checks, one on the unconfirmed, and none on the others');
  assert.deepEqual(ALL.filter((s) => /stroke-dasharray/.test(svg(draw(s)))), ['no-confirmation'], 'its broken circle tells it from the plain check');
  assert.ok(svg(draw('not-sent')).includes('<circle'), 'not-sent keeps the X in a circle');
  assert.ok(!svg(draw('not-delivered')).includes('<circle'), 'not-delivered is the plain X');
});

test('I2 the icon is a button named by the words; closed it shows none, open it shows exactly them', () => {
  for (const s of TAPPED) {
    const closed = draw(s), open = draw(s, true), words = statusLabel(s);
    assert.ok(closed.includes(`aria-label="${words}" aria-expanded="false"`), s);
    assert.doesNotMatch(closed, /notes-sent-status/);
    assert.ok(open.includes('aria-expanded="true"') && open.includes(`>${words}</p>`), s);
    assert.match(closed, /min-width:24px;height:24px/, 'big enough for a thumb');
  }
});

test('I2b waiting and not-delivered show their own words; a tap shows what waiting means', () => {
  for (const s of RETRYING) {
    const closed = draw(s), open = draw(s, true), words = statusLabel(s);
    assert.ok(closed.includes(`aria-label="${words}" aria-expanded="false"`), s);
    assert.ok(closed.includes(words), s);
    const infoHtml = NOTES_COPY.waitingInfo.replaceAll("'", '&#x27;');
    assert.equal(closed.includes(infoHtml), false, s);
    assert.ok(open.includes('aria-expanded="true"') && open.includes(infoHtml), s);
  }
});


test('I2d at the retry floor the still-pending line and exactly the three sender choices show', () => {
  const h = renderToStaticMarkup(createElement(MessageStatusView, { status: 'waiting', time: '12:34', open: false, onToggle: () => {}, floorAsk: true, onRetryKeep: () => {}, onRetryRemind: () => {}, onRetryDrop: () => {} }));
  const drawn = NOTES_COPY.stillPending.replaceAll("'", '&#x27;'); // as the page writes it
  assert.ok(h.includes(drawn));
  assert.ok(h.includes('notes-retry-keep') && h.includes(NOTES_COPY.retryKeep));
  assert.ok(h.includes('notes-retry-remind') && h.includes(NOTES_COPY.retryRemind));
  assert.ok(h.includes('notes-retry-drop') && h.includes(NOTES_COPY.retryDrop));
  assert.doesNotMatch(h, /inactive|blocked/i);
  const plain = draw('waiting');
  assert.equal(plain.includes(drawn), false, 'before the floor the ordinary waiting line stays');
});

test('I2c no confirmation offers no Send again: it is an end-of-hold view, not a failed send', () => {
  const h = renderToStaticMarkup(createElement(MessageStatusView, { status: 'no-confirmation', time: '12:34', open: true, onToggle: () => {}, onSendAgain: () => {}, sendAgainUsed: false }));
  assert.doesNotMatch(h, /notes-send-again|Send again/);
  assert.ok(h.includes(NOTES_COPY.noConfirmation), 'only its own words');
});

test('I3 "not sent" always shows its words, with no tap', () => {
  for (const open of [false, true]) {
    const h = draw('not-sent', open);
    assert.equal(h.split(NOTES_COPY.notSent).length, 2, 'once');
    assert.doesNotMatch(h, /<button/);
  }
});

test('I4 "Sending…" is never a stored state, and a message from somebody else has no mark', () => {
  assert.ok(draw('sending').includes(NOTES_COPY.sendingAction));
  for (const relay of [undefined, 'taken', 'not-sent', 'sending']) assert.notEqual(storedNoteStatus({ direction: 'outbound', relay }) as ShownStatus, 'sending');
  assert.doesNotMatch(draw('inbound', true), /<svg|<button|notes-sent-status/);
  assert.match(draw('inbound'), /12:34/);
  assert.match(draw('not-sent'), /<span style="[^"]*white-space:nowrap[^"]*">[^<]*12:34/, 'the time stays on one line beside the long words, on a phone too');
  for (const s of [...ALL, 'inbound'] as ShownStatus[]) assert.doesNotMatch(draw(s, true), /--se-dim/, 'dim is too faint for text this small');
});

test('I5 the chat: stored notes by their own status; the one being sent only in its own chat, and gone at every answer', () => {
  const src = readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
  assert.match(src, /const statusView = \{ nowMs: Date\.now\(\), agentContact: !!selectedFp && peerIsAgent\(threads, notes, selectedFp\) \};/);
  assert.match(src, /const status = storedNoteStatus\(n, statusView\);/);
  assert.match(src, /<MessageStatus status=\{status\} time=\{formatNoteClock\(n\.sent_at\)\} sendAgainUsed=\{n\.send_again_used === true\} sendAgainLast=\{n\.send_again_last\} sendAgainWriteFailed=\{sendAgainWriteFailed\[n\.note_id\] === true\} onSendAgain=/);
  assert.equal((src.match(/status="sending"/g) ?? []).length, 1);
  assert.match(src, /const sendingHere = sending && sending\.owner === fp && sending\.peer === selectedFp \? sending : null;/);
  assert.match(src, /\{sendingHere \? \(/);
  assert.match(src, /notes\.length === 0 && !sendingHere \? \(/, 'a send to somebody else does not hide "no messages yet" here');
  assert.match(src, /threadId: opts\.threadId \?\? existing\?\.thread_id,\s*again: opts\.again,\s*\}\);\s*if \(result\.ok\) opts\.captureResult\?\.\(result\);\s*setSending\(null\);\s*if \(!result\.ok\)/);
  assert.match(src, /finally \{\s*setSending\(null\);/);
  assert.match(src, /showAwaitingHint\(\{\s*outbound,\s*status,/, 'the line below comes from the same status as the icon');
});

test('I6 the line under Send is green only when the relay took the message, and never because of its words', () => {
  const line = (taken: unknown, text: string) => renderToStaticMarkup(createElement(SendLine, { taken: taken as boolean, text }));
  for (const taken of [true, false, undefined, null, 1, 'unclear']) {
    for (const text of [NOTES_COPY.sentToRelay, NOTES_COPY.notSent]) {
      assert.match(line(taken, text), taken === true ? /color:var\(--se-ok\)/ : /color:var\(--se-muted\)/, `${String(taken)}: ${text}`);
    }
  }
  const src = readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
  assert.equal((src.match(/setStatus\(\{ taken: result\.deposited, text: /g) ?? []).length, 4, 'from the relay\'s answer to this send');
  assert.equal((src.match(/setStatus\((?!null\)|\{ taken: result\.deposited, text: )/g) ?? []).length, 0, 'no line without it');
  assert.match(src, /<SendLine taken=\{status\.taken\} text=\{status\.text\} \/>/);
});

test('no line on this screen is a leftover placeholder such as KEEP or STILL_PENDING_LINE', () => {
  const left = Object.entries(NOTES_COPY).filter(([, v]) => typeof v === 'string' && /^[A-Z][A-Z_]+$/.test(v));
  assert.deepEqual(left, []);
});
