// A waiting note that ends without an answer: the row may say "Not sent" only when no earlier try can have arrived.
// The real queue, the real Send again and the real status words; the store, the relay and the clock are stand-ins.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { NoteRecord } from '@/lib/messaging/types';
import { runWaitingRetryOnce, dropWaitingNote, RetryPacer, RETRY_FLOOR_MS, type WaitingRetryPorts } from '@/lib/messaging/retry-queue';
import { sendNotDeliveredAgainOnce, type SendAgainOutcome } from './send-again-once';
import { storedNoteStatus, sendAgainNotSentLine } from './notes-status';
import { MessageStatusView } from './MessageStatus';
import { NOTES_COPY } from './notes-copy';

const T0 = 1_800_000_000_000, peer = 'b'.repeat(64);
const note = (over: Partial<NoteRecord> = {}): NoteRecord => ({
  note_id: 'n', thread_id: 't', direction: 'outbound', from_fingerprint: 'a'.repeat(64), to_fingerprints: [peer], sent_at: new Date(T0).toISOString(), body: 'hi',
  participant_kind: 'human', retention: { expires_at: null }, wire_type: 'svrnty-note-v0', relay: 'waiting', receipt_key: 'ab'.repeat(32), ...over } as NoteRecord);
const sealedRetry = (over = {}) => ({ sealed_blob: 'x', mailbox_id: 'box', tries: 1, step: 1, peer_public_key_armored: 'k', peer_pq_kem_public_key: 'kem', peer_pq_sig_public_key: 'sig', ...over });
function rig(rows: NoteRecord[], status: () => number) {
  const db = rows.map((n) => structuredClone(n)); const c = { now: T0, seals: 0, posts: [] as string[] };
  const ports: WaitingRetryPorts = {
    now: () => c.now, random: () => 0.999, listNotes: async () => structuredClone(db),
    writeNote: async (n, e) => { const i = db.findIndex((x) => x.note_id === n.note_id); if (i < 0 || (e && JSON.stringify(db[i]) !== JSON.stringify(e))) return false; db[i] = structuredClone(n); return true; },
    readNote: async (id) => structuredClone(db.find((x) => x.note_id === id) ?? null),
    loadRecipientGate: async () => () => true, readContact: async () => ({ publicKeyArmored: 'k', pqKemPublicKey: 'kem', pqSigPublicKey: 'sig' }),
    seal: async () => { c.seals += 1; return { blob: `sealed-${c.seals}`, mailbox_id: 'box' }; }, post: async (_m, b) => { c.posts.push(b); return status(); }, pacer: new RetryPacer(),
  };
  return { db, c, ports };
}
const words = (n: NoteRecord, nowMs: number) => renderToStaticMarkup(createElement(MessageStatusView, { status: storedNoteStatus(n, { nowMs, agentContact: false }), time: '12:34', open: true, onToggle: () => {},
  sendAgainUsed: n.send_again_used === true, maybeTaken: n.maybe_taken === true, sendAgainLast: n.send_again_last })).replace(/&#x27;/g, "'");
async function again(start: NoteRecord, outcome: SendAgainOutcome) {
  let row = structuredClone(start);
  await sendNotDeliveredAgainOnce(row, { writeIfUnchanged: async (n, e) => { if (JSON.stringify(row) !== JSON.stringify(e)) return false; row = structuredClone(n); return true; },
    reload: async () => {}, readNote: async () => structuredClone(row), sendAgain: async () => ({ outcome }), now: () => T0 });
  return row;
}
const plain = (n: NoteRecord, at = T0) => words(n, at).replace(/<svg.*?<\/svg>/g, '').replace(/<[^>]+>/g, '|');
/** Send again, and the app is closed while the letter is in the air: only the mark written before the send is on the row. */
async function closedInTheAir(start: NoteRecord) {
  let row = structuredClone(start); let sent = () => {}; const gone = new Promise<void>((r) => { sent = r; });
  void sendNotDeliveredAgainOnce(row, { writeIfUnchanged: async (n) => { row = structuredClone(n); return true; }, reload: async () => {}, readNote: async () => structuredClone(row),
    sendAgain: () => { sent(); return new Promise(() => {}); }, now: () => T0 });
  await gone; return row;
}
async function takeBackFails(start: NoteRecord, outcome: SendAgainOutcome) {
  let row = structuredClone(start); let writes = 0;
  await sendNotDeliveredAgainOnce(row, { writeIfUnchanged: async (n) => { if (writes++ > 0) return false; row = structuredClone(n); return true; }, reload: async () => {}, readNote: async () => structuredClone(row),
    sendAgain: async () => ({ outcome }), now: () => T0 });
  return row;
}
const dropped = async () => { const h = rig([note({ retry: sealedRetry() })], () => 429); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true); return h.db[0]; };
test('MT1 CONTROL a not-delivered note, app closed while Send again is in the air: the line says it was sent again', async () => {
  const w = plain(await closedInTheAir(note({ relay: 'not-delivered', retry: undefined }))); assert.match(w, /Sent again/);
});
test('MT1 a DROPPED note, app closed while Send again is in the air: the line never says "Not sent"', async () => {
  const row = await closedInTheAir(await dropped()); const w = plain(row);
  assert.ok(!w.includes(NOTES_COPY.notSent), 'the letter may have arrived');
  assert.ok(w.includes(NOTES_COPY.sendAgainUnclear));
});
test('MT2 a DROPPED note the relay TOOK on Send again, the write after it fails: the line never says "Not sent"', async () => {
  const w = plain(await takeBackFails(await dropped(), 'taken')); assert.ok(!w.includes(NOTES_COPY.notSent), 'the relay has it');
  assert.ok(w.includes(NOTES_COPY.sendAgainUnclear));
});
test('MT3 CONTROL a try refused with 429, then Drop: "Not sent" is true', async () => {
  const h = rig([note({ retry: sealedRetry() })], () => 429); await runWaitingRetryOnce(h.ports); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true);
  assert.ok(plain(h.db[0]).includes(NOTES_COPY.notSent));
});
test('MT3 a try whose answer was LOST (the relay may hold it), then Drop: the line never says "Not sent"', async () => {
  const h = rig([note({ retry: sealedRetry() })], () => { throw new Error('answer lost'); }); await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'waiting'); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true);
  const w = plain(h.db[0]); assert.ok(!w.includes(NOTES_COPY.notSent), 'the letter may have arrived');
  assert.ok(w.includes(NOTES_COPY.triedUnclear));
});
const lostThen = async () => { let first = true; const h = rig([note({ retry: sealedRetry() })], () => { if (first) { first = false; throw new Error('answer lost'); } return 429; });
  await runWaitingRetryOnce(h.ports); h.c.now += RETRY_FLOOR_MS; return h; };
test('MT4 an answer lost, then a clean 429, then Drop: the first try may still have arrived', async () => {
  const h = await lostThen(); await runWaitingRetryOnce(h.ports); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true);
  assert.ok(!plain(h.db[0]).includes(NOTES_COPY.notSent));
  assert.ok(plain(h.db[0]).includes(NOTES_COPY.triedUnclear));
});
test('MT5 an answer lost, then the recipient is no longer allowed: the note ends, and the line does not say "Not sent"', async () => {
  const h = await lostThen(); h.ports.loadRecipientGate = async () => () => false; await runWaitingRetryOnce(h.ports);
  assert.equal(h.db[0].relay, 'not-sent'); assert.ok(!plain(h.db[0]).includes(NOTES_COPY.notSent));
  assert.ok(plain(h.db[0]).includes(NOTES_COPY.triedUnclear));
});
test('MT6 an answer lost, Drop, Send again definitely refused: the first try may still have arrived', async () => {
  const h = await lostThen(); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true);
  assert.ok(!plain(await again(h.db[0], 'definite-no')).includes(NOTES_COPY.notSent));
  assert.ok(plain(await again(h.db[0], 'definite-no')).includes(NOTES_COPY.triedUnclear));
});
test('MT7 CONTROL Drop after 429, Send again definitely refused: "Not sent" is true', async () => {
  const h = rig([note({ retry: sealedRetry() })], () => 429); await runWaitingRetryOnce(h.ports); await dropWaitingNote(structuredClone(h.db[0]), h.ports);
  assert.ok(plain(await again(h.db[0], 'definite-no')).includes(NOTES_COPY.notSent));
});
test('MT8 the line under the box agrees with the note: an answer lost, Drop, then Send again that does not go out is never "Not sent"', async () => {
  const h = await lostThen(); assert.equal(await dropWaitingNote(structuredClone(h.db[0]), h.ports), true);
  assert.equal(sendAgainNotSentLine(h.db[0]), NOTES_COPY.triedUnclear);
  assert.ok(plain(h.db[0]).includes(sendAgainNotSentLine(h.db[0])), 'the note and the line under the box say the same');
});
test('MT8 CONTROL without the mark the line under the box stays "Not sent"', async () => {
  assert.equal(sendAgainNotSentLine(await dropped()), NOTES_COPY.notSent);
});
test('MT9 all three places that speak about a Send again that did not go out ask the note', () => {
  const src = readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
  assert.match(src, /setError\(outcome === 'unclear' \? NOTES_COPY\.sendUnconfirmed : sendAgainNotSentLine\(opts\.again\)\)/, 'the send failed');
  assert.match(src, /if \(opts\.again\) \{\s*setError\(sendAgainNotSentLine\(opts\.again\)\);/, 'the relay refused it');
  assert.match(src, /if \(result === 'offline'\) setError\(sendAgainNotSentLine\(n\)\);/, 'offline');
  assert.equal((src.match(/setError\(NOTES_COPY\.notSent\)/g) ?? []).length, 0, 'no place says it without asking');
});
