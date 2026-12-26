// src/lib/messaging/send-again.test.ts
// The rule and the round of send-again.ts, over a store in memory. Run: npx tsx --test src/lib/messaging/send-again.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import {
  askedIds, emptySendAgainRow, markTold, mayGoAgain, parseSendAgainRow, runSendAgain, SEND_AGAIN_MAX_IDS, SEND_AGAIN_PACE_MS, SEND_AGAIN_ROUND_MS, SEND_AGAIN_TRIES,
  type SendAgainPorts, type SendAgainRow,
} from './send-again';
import type { NoteRecord } from './types';

const PEER = 'ab'.repeat(32), OTHER = 'cd'.repeat(32), T0 = Date.parse('2026-12-26T12:00:00.000Z');
const note = (id: string, over: Partial<NoteRecord> = {}): NoteRecord => ({
  note_id: id, thread_id: 't', direction: 'outbound', from_fingerprint: OTHER, to_fingerprints: [PEER], sent_at: new Date(T0 - 60_000).toISOString(), body: `text ${id}`,
  participant_kind: 'human', retention: { expires_at: null }, wire_type: 'svrnty-note-v0', relay: 'taken', ...over,
} as NoteRecord);

type Answer = 'taken' | 'refused' | 'unclear' | 'stop';
function world(notes: NoteRecord[], answer: (id: string, n: number) => Answer | Promise<Answer> = () => 'taken') {
  const w = { now: T0, row: null as SendAgainRow | null, sent: [] as string[], pauses: [] as number[], failWrites: false };
  const by = new Map(notes.map((n) => [n.note_id, n]));
  const ports: SendAgainPorts = {
    now: () => w.now,
    pause: async (ms) => { w.pauses.push(ms); w.now += ms; },
    getNote: async (id) => by.get(id) ?? null,
    update: async (_p, decide) => {
      if (w.failWrites) throw new Error('store locked');
      const next = decide(w.row ? parseSendAgainRow(JSON.parse(JSON.stringify(w.row)), PEER)! : emptySendAgainRow(PEER));
      if (!next) return false;
      w.row = JSON.parse(JSON.stringify(next));
      return true;
    },
    send: async (n) => { w.sent.push(n.note_id); return answer(n.note_id, w.sent.length); },
  };
  return { w, ports, run: (ids: unknown) => runSendAgain(PEER, ids, ports) };
}
const later = (w: { now: number }) => { w.now += SEND_AGAIN_ROUND_MS; };

test('S1 only our own notes to exactly this person, taken or unclear at the relay, within its hold', () => {
  const ok = (over: Partial<NoteRecord>) => mayGoAgain(note('n', over), PEER, T0);
  assert.equal(ok({}), true);
  assert.equal(ok({ relay: undefined }), true, 'a note from before the mark existed');
  assert.equal(ok({ to_fingerprints: [PEER.toUpperCase()] }), true);
  assert.equal(ok({ direction: 'inbound' }), false);
  assert.equal(ok({ relay: 'not-sent' }), false);
  assert.equal(ok({ to_fingerprints: [OTHER] }), false);
  assert.equal(ok({ to_fingerprints: [PEER, OTHER] }), false, 'a note to several people is not a letter to this one');
  assert.equal(ok({ sent_at: new Date(T0 - RELAY_ENVELOPE_HOLD_MS).toISOString() }), true);
  assert.equal(ok({ sent_at: new Date(T0 - RELAY_ENVELOPE_HOLD_MS - 1).toISOString() }), false);
  assert.equal(ok({ sent_at: 'yesterday' }), false);
  assert.equal(mayGoAgain(null, PEER, T0), false);
});

test('S2 the list: distinct well-formed ids, 100 at most, and anything else is nothing', () => {
  assert.deepEqual(askedIds(['a', 'a', 7, null, 'b c', '', 'b']), ['a', 'b']);
  assert.deepEqual(askedIds('a'), []);
  assert.deepEqual(askedIds(undefined), []);
  assert.equal(askedIds(Array.from({ length: 300 }, (_, i) => `n${i}`)).length, SEND_AGAIN_MAX_IDS);
});

test('S3 a round sends the named letters in the order they were written, paced, and a taken one never goes again', async () => {
  const { w, run } = world([note('late', { sent_at: new Date(T0 - 1000).toISOString() }), note('early'), note('strange', { to_fingerprints: [OTHER] })]);
  assert.equal(await run(['late', 'early', 'strange', 'unknown']), 2);
  assert.deepEqual(w.sent, ['early', 'late']);
  assert.deepEqual(w.pauses, [SEND_AGAIN_PACE_MS]);
  later(w);
  assert.equal(await run(['late', 'early']), 0);
  assert.equal(w.sent.length, 2);
});

test('S4 one round an hour, whatever is asked; a request with nothing to send costs no round', async () => {
  const { w, run } = world([note('a'), note('b')]);
  assert.equal(await run(['unknown']), 0);
  assert.equal(w.row, null);
  assert.equal(await run(['a']), 1);
  w.now += SEND_AGAIN_ROUND_MS - 1;
  assert.equal(await run(['b']), 0);
  w.now += 1;
  assert.equal(await run(['b']), 1);
});

test('S5 a refusal ends the round; five tries in all, then never again', async () => {
  const { w, run } = world([note('a'), note('b', { sent_at: new Date(T0 - 1000).toISOString() })], () => 'refused');
  for (let i = 0; i < 2 * SEND_AGAIN_TRIES; i++) { await run(['a', 'b']); assert.equal(w.sent.length, i + 1); later(w); }
  assert.deepEqual(w.sent.slice(0, 4), ['a', 'b', 'a', 'b'], 'a refused one goes to the back');
  await run(['a', 'b']);
  assert.equal(w.sent.length, 2 * SEND_AGAIN_TRIES);
});

test('S5b the relay always refuses the oldest of five: the other four have come after the second request', async () => {
  const ids = ['0', '1', '2', '3', '4'];
  const { w, run } = world(ids.map((id) => note(id, { sent_at: new Date(T0 - 60_000 + Number(id) * 1000).toISOString() })), (id) => (id === '0' ? 'refused' : 'taken'));
  assert.equal(await run(ids), 0);
  later(w);
  assert.equal(await run(ids), 4);
  assert.deepEqual(w.sent, ['0', '1', '2', '3', '4', '0']);
});

test('S6 an unclear answer counts as a try, the round goes on, and the letter may go at a later request', async () => {
  const { w, run } = world([note('a'), note('b', { sent_at: new Date(T0 - 1000).toISOString() })], (_id, n) => (n === 1 ? 'unclear' : 'taken'));
  assert.equal(await run(['a', 'b']), 1);
  later(w);
  assert.equal(await run(['a', 'b']), 1);
  assert.deepEqual(w.sent, ['a', 'b', 'a']);
});

test('S7 the try is counted BEFORE the sending: an app that closes in between has used it, and a later request still brings the letter', async () => {
  let triesAtSend = -1;
  const x = world([note('a')], (_id, n) => { triesAtSend = x.w.row!.notes.a.tries; if (n === 1) throw new Error('closed'); return 'taken'; });
  assert.equal(await x.run(['a']), 0);
  assert.equal(triesAtSend, 1);
  assert.deepEqual([x.w.row!.notes.a.tries, x.w.row!.notes.a.done], [1, false]);
  later(x.w);
  assert.equal(await x.run(['a']), 1);
});

test('S8 a store that cannot be written sends nothing; "stop" (blocked, locked) ends the round', async () => {
  const a = world([note('a')]); a.w.failWrites = true;
  assert.equal(await a.run(['a']), 0);
  assert.deepEqual(a.w.sent, []);
  const b = world([note('a'), note('b')], () => 'stop');
  assert.equal(await b.run(['a', 'b']), 0);
  assert.equal(b.w.sent.length, 1);
});

test('S9 two tabs with the same request: one round', async () => {
  const { w, ports } = world([note('a'), note('b')]);
  const [x, y] = await Promise.all([runSendAgain(PEER, ['a', 'b'], ports), runSendAgain(PEER, ['a', 'b'], ports)]);
  assert.equal(x + y, 2);
  assert.deepEqual([...w.sent].sort(), ['a', 'b']);
});

test('S10 a stored row that is not exactly ours is refused, never read as "no tries yet"; ids named like built-ins are ordinary ids', async () => {
  const good: SendAgainRow = { fp: PEER, round_at: 1, notes: { a: { tries: 1, done: false, at: 1 } }, untold: 0 };
  assert.ok(parseSendAgainRow(good, PEER));
  for (const bad of [null, 'x', { ...good, fp: OTHER }, { ...good, round_at: -1 }, { ...good, untold: undefined }, { ...good, untold: -1 }, { ...good, notes: [] }, { ...good, notes: { a: { tries: '1', done: false, at: 1 } } }]) assert.equal(parseSendAgainRow(bad, PEER), null);
  const { run } = world([note('constructor')]);
  assert.equal(await run(['constructor']), 1);
});

test('S11 a clock set back does not lock a person out for longer than the hour', async () => {
  const { w, run } = world([note('a'), note('b')]);
  await run(['a']);
  w.now -= 2 * SEND_AGAIN_ROUND_MS;
  assert.equal(await run(['b']), 1);
});

test('S12 the line counts letters the relay TOOK, over rounds; a dismissal tells only what it showed', async () => {
  const at = (ms: number) => ({ sent_at: new Date(T0 - ms).toISOString() });
  const { w, run } = world([note('a', at(4000)), note('b', at(3000)), note('c', at(2000))], (id) => (id === 'b' ? 'unclear' : 'taken'));
  await run(['a', 'b']);
  assert.equal(w.row!.untold, 1, 'an unclear one is not counted');
  later(w);
  await run(['a', 'b', 'c']);
  assert.equal(w.row!.untold, 2);
  assert.equal(markTold(w.row!, 1)!.untold, 1, 'taken after the line was drawn: stays for the next line');
  assert.equal(markTold(w.row!, 2)!.untold, 0);
  assert.equal(markTold(w.row!, 5)!.untold, 0);
  assert.deepEqual(markTold(w.row!, 2)!.notes, w.row!.notes, 'the counts of the letters stand: a dismissal never lets one go again');
  assert.equal(markTold(w.row!, 0), null);
});
