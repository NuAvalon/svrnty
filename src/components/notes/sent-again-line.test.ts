// src/components/notes/sent-again-line.test.ts
// The line about letters sent again: its words, its place, and what it reads and tells, over the real encrypted settings store. Run: npx tsx --test src/components/notes/sent-again-line.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { initNotesStore, putEncryptedSetting } from '@/lib/messaging/store';
import { dismissSentAgain, liveSendAgainPorts, queueSendAgain, sentAgainUntold } from '@/lib/sync/send-again-live';
import type { NoteRecord } from '@/lib/messaging/types';
import { sentAgainLine } from './notes-copy';
import { SentAgainView } from './SentAgainLine';

const OWNER = '9'.repeat(64), PEER = 'a'.repeat(64), ME = { fingerprint: OWNER, publicKeyArmored: '' };
before(async () => { await initNotesStore('pw', OWNER, { reconcile: false }); });

test('N1 the words, one form for every number, and a name is never read as a pattern', () => {
  assert.equal(sentAgainLine(3, 'Alice'), 'Your app sent 3 of your messages to Alice again, because their phone asked for them.');
  assert.match(sentAgainLine(1, 'Alice'), /sent 1 of your messages to Alice again/);
  assert.match(sentAgainLine(2, "$& {n} $'"), /to \$& \{n\} \$' again/);
});

test('N2 it is drawn as a quiet status line with its own dismiss button', () => {
  const html = renderToStaticMarkup(createElement(SentAgainView, { text: 'T <b>', onDismiss: () => {} }));
  assert.match(html, /role="status"/);
  assert.match(html, /T &lt;b&gt;/);
  assert.match(html, /<button type="button"[^>]*aria-label="Dismiss this line about messages sent again"/);
});

test('N3 no line while a round runs here; then the total; a dismissal tells it; another owner or a row that cannot be read shows none', async () => {
  let go = () => {}; const gate = new Promise<void>((r) => { go = r; });
  const ports = liveSendAgainPorts(ME, undefined, {
    pause: async () => {}, getNote: async (id) => ({ note_id: id, direction: 'outbound', to_fingerprints: [PEER], sent_at: new Date(Date.now() - 1000).toISOString() }) as NoteRecord,
    send: async (n) => { if (n.note_id === 'b') await gate; return 'taken'; },
  });
  assert.equal(await sentAgainUntold(OWNER, PEER), 0);
  const round = queueSendAgain(ME, PEER, ['a', 'b'], ports);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(await sentAgainUntold(OWNER, PEER), 0, 'nobody watches it count up');
  go(); assert.equal(await round, 2);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(await sentAgainUntold(OWNER, PEER), 2);
  assert.equal(await sentAgainUntold('8'.repeat(64), PEER), 0);
  await assert.rejects(dismissSentAgain('8'.repeat(64), PEER, 2));
  await dismissSentAgain(OWNER, PEER, 2);
  assert.equal(await sentAgainUntold(OWNER, PEER), 0);
  await putEncryptedSetting(`send_again:${PEER}`, { junk: true });
  assert.equal(await sentAgainUntold(OWNER, PEER), 0);
});

test('N3b dismissed after the first round, then the second round sends 7: the new line says 7, not the total', async () => {
  const peer = 'b'.repeat(64); let now = Date.now();
  const ports = liveSendAgainPorts(ME, undefined, {
    now: () => now, pause: async () => {}, send: async () => 'taken',
    getNote: async (id) => ({ note_id: id, direction: 'outbound', to_fingerprints: [peer], sent_at: new Date(now - 1000).toISOString() }) as NoteRecord,
  });
  const ids = Array.from({ length: 10 }, (_, i) => `n${i}`);
  assert.equal(await queueSendAgain(ME, peer, ids.slice(0, 3), ports), 3);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(await sentAgainUntold(OWNER, peer), 3);
  await dismissSentAgain(OWNER, peer, 3);
  now += 2 * 3_600_000;
  assert.equal(await queueSendAgain(ME, peer, ids, ports), 7);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(await sentAgainUntold(OWNER, peer), 7);
});

test('N4 STATIC: at the end of the open chat, one component per owner and person', () => {
  const src = readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
  assert.equal(src.match(/<SentAgainLine /g)?.length, 1);
  const from = src.indexOf('data-testid="notes-timeline"'), line = src.indexOf('<SentAgainLine '), compose = src.indexOf('className="notes-field-compose"');
  assert.ok(from > 0 && from < line && line < compose);
  assert.ok(src.indexOf('data-testid={`notes-bubble-') < line, 'after the messages');
  assert.match(src, /<SentAgainLine key=\{`\$\{ownerFp\}\|\$\{selectedFp\}`\} ownerFingerprint=\{ownerFp\} peerFingerprint=\{selectedFp\}/);
});
