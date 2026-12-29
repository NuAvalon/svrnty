// The one user-consumed fresh try for a not-delivered note. Run: npx tsx --test src/components/notes/send-again-once.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import type { NoteRecord } from '@/lib/messaging/types';
import { sendNotDeliveredAgainOnce } from './send-again-once';
import { MessageStatusView } from './MessageStatus';
import { NOTES_COPY } from './notes-copy';

function note(over: Partial<NoteRecord> = {}): NoteRecord {
  return {
    note_id: 'n1', thread_id: 't1', direction: 'outbound', from_fingerprint: 'a'.repeat(64), to_fingerprints: ['b'.repeat(64)],
    sent_at: new Date().toISOString(), body: 'the letter', participant_kind: 'human', retention: { expires_at: null }, wire_type: 'svrnty-note-v0', relay: 'not-delivered', ...over,
  } as NoteRecord;
}

test('SA1 two taps on the same read send one note: the first compare-and-write consumes the one fresh try, the second loses the race', async () => {
  const n = note();
  let version = 1;
  const readVersions = new WeakMap<NoteRecord, number>([[n, version]]);
  let sends = 0;
  let reloads = 0;
  const ports = {
    writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
      await new Promise((r) => setTimeout(r, 1)); // let both taps reach the compare
      if (readVersions.get(expected) !== version) return false;
      version++;
      readVersions.set(next, version);
      return true;
    },
    reload: async () => { reloads++; },
    sendAgain: async () => { sends++; return 'taken' as const; },
  };
  const [first, second] = await Promise.all([sendNotDeliveredAgainOnce(n, ports), sendNotDeliveredAgainOnce(n, ports)]);
  assert.deepEqual([first, second].sort(), ['not-claimed', 'sent']);
  assert.equal(sends, 1, 'exactly one fresh try is spent');
  assert.equal(reloads, 2, 'both taps refresh what they show');
  assert.equal(await sendNotDeliveredAgainOnce({ ...n, send_again_used: true }, ports), 'already-used');
  assert.equal(sends, 1, 'a row already marked used sends nothing');
});

function oncePorts(write: (next: NoteRecord, expected: NoteRecord) => boolean | Promise<boolean>, outcome: 'taken' | 'definite-no' | 'unclear' = 'taken') {
  const sent: NoteRecord[] = [];
  const written: NoteRecord[] = [];
  return {
    sent,
    written,
    ports: {
      writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
        const ok = await write(next, expected);
        if (ok) written.push(next);
        return ok;
      },
      reload: async () => {},
      sendAgain: async (n: NoteRecord) => { sent.push(n); return outcome; },
    },
  };
}

test('SA4 gate-no/400/429 definite noes retract the mark with a compare-and-write; timeout/502 unclear outcomes keep it spent', async () => {
  for (const outcome of ['definite-no', 'unclear'] as const) {
    const n = note();
    let current: NoteRecord = n;
    const h = oncePorts((next, expected) => {
      if (expected !== current) return false;
      current = next;
      return true;
    }, outcome);
    const result = await sendNotDeliveredAgainOnce(n, h.ports);
    assert.equal(h.sent.length, 1);
    if (outcome === 'definite-no') {
      assert.equal(result, 'not-sent');
      assert.equal(current.send_again_used, undefined, 'the button comes back because nothing may have arrived');
      assert.equal(current.send_again_last, 'refused', 'but the row still tells the truth: it was sent again');
      assert.equal(h.written.length, 2, 'mark then retract, each by compare-and-write');
    } else {
      assert.equal(result, 'sent');
      assert.equal(current.send_again_used, true, 'the unclear try may have arrived, so the mark stays spent');
      assert.equal(current.send_again_last, 'unclear');
      assert.equal(h.written.length, 2, 'mark then the unclear ending, each by compare-and-write');
    }
  }
});


test('R4-2 a taken Send again compare-writes relay=taken over the marked row and keeps the mark; a Delivered racing in is never overwritten', async () => {
  const n = note();
  let current: NoteRecord = n;
  const h = oncePorts((next, expected) => {
    if (expected !== current) return false;
    current = next;
    return true;
  }, 'taken');
  assert.equal(await sendNotDeliveredAgainOnce(n, h.ports), 'sent');
  assert.equal(current.relay, 'taken', 'the ordinary road starts again');
  assert.equal(current.send_again_used, true, 'the one fresh try stays spent');
  assert.equal(current.send_again_last, undefined);
  assert.equal(h.written.length, 2, 'the consume and the taken write are separate compare-and-writes');

  const raced = note({ note_id: 'raced' });
  let row: NoteRecord = raced;
  const writes: NoteRecord[] = [];
  let racedWrite = false;
  const ports = {
    writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
      if (expected !== row) return false;
      if (next.relay === 'taken' && !racedWrite) {
        racedWrite = true;
        row = { ...row, delivered: true }; // the verified receipt lands before the taken compare-and-write
        return false;
      }
      row = next;
      writes.push(next);
      return true;
    },
    readNote: async () => row,
    reload: async () => {},
    sendAgain: async () => 'taken' as const,
  };
  assert.equal(await sendNotDeliveredAgainOnce(raced, ports), 'sent');
  assert.equal(row.delivered, true, 'the receipt is merged, never overwritten');
  assert.equal(row.relay, 'taken', 'the retried take-back still puts the letter back on the ordinary road');
  assert.equal(row.send_again_used, true);
  assert.match(row.send_again_taken_at ?? '', /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(writes.length, 2, 'the consume and the retried taken write both committed');
});

test('SA5 offline sends and marks nothing; when the row has no receipt material the same write makes it durable and the sent row carries it', async () => {
  const nav = globalThis.navigator;
  const n = note({ receipt_nonce: undefined, receipt_key: undefined });
  let writes = 0;
  let sends = 0;
  const ports = {
    writeIfUnchanged: async () => { writes++; return true; },
    reload: async () => {},
    sendAgain: async () => { sends++; return 'taken' as const; },
  };
  Object.defineProperty(globalThis, 'navigator', { value: { onLine: false }, configurable: true });
  try {
    assert.equal(await sendNotDeliveredAgainOnce(n, ports), 'offline');
  } finally {
    Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true });
  }
  assert.equal(writes, 0);
  assert.equal(sends, 0);

  let current: NoteRecord = n;
  const h = oncePorts((next, expected) => {
    if (expected !== current) return false;
    current = next;
    return true;
  });
  assert.equal(await sendNotDeliveredAgainOnce(n, h.ports), 'sent');
  const written = h.written[0];
  assert.equal(written.send_again_used, true);
  assert.match(written.receipt_nonce ?? '', /^[0-9a-f]+$/i);
  assert.match(written.receipt_key ?? '', /^[0-9a-f]{64}$/i);
  assert.equal(h.sent[0], written, 'the send uses the updated row, not the stale pre-write read');
  assert.equal(h.sent[0].receipt_nonce, written.receipt_nonce);
  assert.equal(h.sent[0].receipt_key, written.receipt_key);
});

test('R4-5 a row with already-sealed bytes is not given new receipt material: those bytes sign the material they were made with', async () => {
  const n = note({
    receipt_nonce: undefined,
    receipt_key: undefined,
    send_again_sealed: { sealed_blob: 'c2VhbGVk', mailbox_id: 'box' },
  });
  let current: NoteRecord = n;
  const h = oncePorts((next, expected) => {
    if (expected !== current) return false;
    current = next;
    return true;
  });
  assert.equal(await sendNotDeliveredAgainOnce(n, h.ports), 'sent');
  assert.equal(h.written[0].receipt_nonce, undefined);
  assert.equal(h.written[0].receipt_key, undefined);
  assert.equal(h.sent[0].send_again_sealed?.sealed_blob, 'c2VhbGVk');
});

test('SA2 the drawn line: before the use there is one Send again button; after it the exact ending words, with no button once the try is spent', () => {
  const draw = (used: boolean, sendAgainLast?: 'refused' | 'unclear') => renderToStaticMarkup(createElement(MessageStatusView, { status: 'not-delivered', time: '12:34', open: false, onToggle: () => {}, onSendAgain: () => {}, sendAgainUsed: used, sendAgainLast }));
  const before = draw(false);
  assert.match(before, /data-testid="notes-send-again"/);
  assert.match(before, new RegExp(NOTES_COPY.sendAgain));
  const after = draw(true);
  assert.match(after, /Not delivered\. Sent again\./);
  assert.doesNotMatch(after, /data-testid="notes-send-again"/);
  assert.doesNotMatch(after, new RegExp(`>${NOTES_COPY.sendAgain}<`));
  const refused = draw(false, 'refused');
  assert.match(refused, /Not delivered\. Sent again\./);
  assert.match(refused, /data-testid="notes-send-again"/, 'a definite no lets the button come back');
  const unclear = draw(true, 'unclear');
  assert.ok(unclear.includes(NOTES_COPY.sendAgainUnclear.replaceAll("'", '&#x27;')));
  assert.doesNotMatch(unclear, /data-testid="notes-send-again"/);
});

test('R7-UNCLEAR-AFTER-DROP: Drop then Send again with a lost answer shows the unclear line on the not-sent row', async () => {
  const dropped = note({ note_id: 'dropped-unclear', relay: 'not-sent', dropped_waiting: true, receipt_key: undefined });
  let current: NoteRecord = dropped;
  const h = oncePorts((next, expected) => {
    if (expected !== current) return false;
    current = next;
    return true;
  }, 'unclear');

  assert.equal(await sendNotDeliveredAgainOnce(dropped, h.ports), 'sent');
  assert.equal(current.relay, 'not-sent', 'the lost answer cannot upgrade the row to taken');
  assert.equal(current.send_again_used, true, 'the one fresh try stays spent because the bytes may have arrived');
  assert.equal(current.send_again_last, 'unclear');

  const html = renderToStaticMarkup(createElement(MessageStatusView, {
    status: 'not-sent', time: '12:34', open: false, onToggle: () => {}, onSendAgain: () => {},
    sendAgainUsed: current.send_again_used === true, sendAgainLast: current.send_again_last,
  }));
  assert.ok(html.includes(NOTES_COPY.sendAgainUnclear.replaceAll("'", '&#x27;')), 'the row says it was sent again and the phone could not tell');
  assert.doesNotMatch(html, /Not sent\. Saved on this device\./, 'the possibly-arrived note does not claim Not sent');
  assert.doesNotMatch(html, /data-testid="notes-send-again"/);
});

test('SA3 static wiring: the inbox spends the flag through the store compare-and-write before sendBody, and passes the original row as `again`', () => {
  const src = readFileSync(new URL('./NotesInbox.tsx', import.meta.url), 'utf8');
  const helperAt = src.indexOf('sendNotDeliveredAgainOnce(n');
  const casAt = src.indexOf('putNoteIfUnchangedSinceRead(next, expected, fp, notesStoreGeneration())', helperAt);
  const sendAt = src.indexOf('sendBody(original.body', helperAt);
  assert.ok(helperAt > 0 && casAt > helperAt && sendAt > casAt, 'consume before send');
  assert.match(src, /again: original/);
  assert.match(src, /try \{\s*result = await sendNotDeliveredAgainOnce\(n, \{/, 'the tap path catches write and port failures');
  assert.match(src, /\} catch \{\s*result = 'write-failed';\s*\}/, 'a failure resolves as write-failed rather than an unhandled rejection');
  assert.match(src, /readNote: \(\) => getNote\(n\.note_id\)/, 'the take-back reads the row after the send');
  assert.match(src, /captureResult: \(sent\) => \{ sendAgainSealed = sent\.sendAgainSealed; \}/, 'the inbox port returns the freshly sealed bytes');
  assert.match(src, /return \{ outcome, \.\.\.\(sendAgainSealed \? \{ sendAgainSealed \} : \{\}\) \};/);
  assert.match(src, /sendAgainUsed=\{n\.send_again_used === true\} sendAgainLast=\{n\.send_again_last\} sendAgainWriteFailed=\{sendAgainWriteFailed\[n\.note_id\] === true\}/);
  assert.match(src, /\(status === 'not-delivered' \|\| \(status === 'not-sent' && n\.dropped_waiting === true\)\) && n\.send_again_used !== true && sendAgainWriteFailed\[n\.note_id\] !== true/, 'the used or write-failed row has no button callback');
});

test('R5-1 the take-back is built from the row after the send and keeps the freshly sealed bytes of a definite no', async () => {
  const n = note();
  let current: NoteRecord = n;
  const freshBytes = { sealed_blob: 'ZnJlc2g', mailbox_id: 'box', peer_pq_kem_public_key: 'kem' };
  const h = oncePorts((next, expected) => {
    if (expected !== current) return false;
    current = next;
    return true;
  }, 'definite-no');
  const ports = {
    ...h.ports,
    readNote: async () => current,
    sendAgain: async (original: NoteRecord) => {
      h.sent.push(original);
      current = { ...current, delivered: true }; // a verified receipt lands while the send is in flight
      return { outcome: 'definite-no' as const, sendAgainSealed: freshBytes };
    },
  };
  assert.equal(await sendNotDeliveredAgainOnce(n, ports), 'not-sent');
  assert.equal(current.delivered, true, 'the post-send row is the one the take-back compares and preserves');
  assert.equal(current.send_again_used, undefined, 'a definite no lets the button come back');
  assert.equal(current.send_again_last, 'refused');
  assert.deepEqual(current.send_again_sealed, freshBytes, 'the bytes made for this refused try are kept for the next one');
});

test('R5-1b refusals never take Send again away: after twenty definite noes the button is still there and no count is kept', async () => {
  let current = note();
  const bytes = { sealed_blob: 'ZnJlc2g', mailbox_id: 'box', peer_pq_kem_public_key: 'kem' };
  const ports = {
    writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
      if (expected !== current) return false;
      current = next;
      return true;
    },
    readNote: async () => current,
    reload: async () => {},
    sendAgain: async () => ({ outcome: 'definite-no' as const, sendAgainSealed: bytes }),
  };
  const before = Object.keys(current);
  for (let tap = 1; tap <= 20; tap++) {
    assert.equal(await sendNotDeliveredAgainOnce(current, ports), 'not-sent');
    assert.equal(current.send_again_used, undefined, `the button can come back after refusal ${tap}`);
  }
  assert.deepEqual(Object.keys(current).filter((k) => !before.includes(k)).sort(), ['receipt_key', 'receipt_nonce', 'send_again_last', 'send_again_sealed'], 'the row holds the receipt fields, the last answer and the sealed copy, no count');
  const drawn = renderToStaticMarkup(createElement(MessageStatusView, {
    status: 'not-delivered', time: '12:34', open: false, onToggle: () => {}, onSendAgain: () => {}, sendAgainUsed: current.send_again_used === true, sendAgainLast: current.send_again_last,
  }));
  assert.match(drawn, /data-testid="notes-send-again"/);
});

test('R5-2 a failed take-back is retried once against a fresh read; success brings the button back, two failures resolve as write-failed', async () => {
  for (const failures of [1, 2] as const) {
    const n = note({ note_id: `wf${failures}` });
    let current: NoteRecord = n;
    let writes = 0;
    let unhandled = 0;
    const onUnhandled = () => { unhandled++; };
    process.once('unhandledRejection', onUnhandled);
    const ports = {
      writeIfUnchanged: async (next: NoteRecord, expected: NoteRecord) => {
        writes++;
        if (writes > 1 && writes - 1 <= failures) throw new Error('take-back write failed');
        if (expected !== current) return false;
        current = next;
        return true;
      },
      readNote: async () => current,
      reload: async () => {},
      sendAgain: async () => 'definite-no' as const,
    };
    const result = await sendNotDeliveredAgainOnce(n, ports);
    await new Promise((r) => setTimeout(r, 5));
    process.removeListener('unhandledRejection', onUnhandled);
    assert.equal(unhandled, 0, 'no unhandled rejection escapes the tap path');
    if (failures === 1) {
      assert.equal(result, 'not-sent');
      assert.equal(current.send_again_used, undefined, 'the button comes back when the retry succeeds');
      assert.equal(current.send_again_last, 'refused');
    } else {
      assert.equal(result, 'write-failed');
      assert.equal(current.send_again_used, true, 'the row was not silently half-written');
    }
  }
  const line = renderToStaticMarkup(createElement(MessageStatusView, {
    status: 'not-delivered', time: '12:34', open: false, onToggle: () => {}, onSendAgain: () => {}, sendAgainWriteFailed: true,
  })).replaceAll('&#x27;', "'");
  assert.ok(line.includes("Not delivered. Send again didn't go through, and the app couldn't offer it again for this message."));
  assert.doesNotMatch(line, /data-testid="notes-send-again"/);
});
