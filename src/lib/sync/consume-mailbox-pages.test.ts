// src/lib/sync/consume-mailbox-pages.test.ts
// The mailbox is collected in pages: one pass fed page by page, and what is concluded from the WHOLE listing is concluded once, only after a
// walk that saw all of it. The relay here answers like ours (mailbox-store.ts pollMailboxPage): 48 letters a page, in the order of arrival, from
// the start when it does not hold the letter named by `after`.
// Run: npx tsx --test src/lib/sync/consume-mailbox-pages.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { POLL_PAGE_ROWS } from '@/lib/relay/mailbox-store';
import { __resetHeldEventsForTest, getHeldReport, reportHeld } from '@/lib/notes/held-events';
import { createAttributionBook } from './attribution-book';
import {
  consumeInboundContactUpdates, HELD_UNKNOWN_MAX, MAILBOX_PAGE_ROWS, placeParam,
  type ChunkTxn, type ConsumeDeps, type ConsumeV2, type ConsumeV2Verdict, type ListingScope, type NoteResponseSeam,
} from './consume-mailbox';
import { pollStatusOf } from './live-book-poll';
import { createRequestShare, createWalkMemory, REQUESTS_PER_MINUTE, WALK_BUDGET_MS, type WalkControl } from './mailbox-walk';

const NOW = '2026-12-26T12:00:00.000Z';
type Env = { envelope_id: string; blob: string; expires_at?: string };
type Ev = { t: 'poll'; after: string | null } | { t: 'ack'; ids: string[] } | { t: 'commit' } | { t: 'record'; id: string } | { t: 'open'; blob: string };
type Answer = { status: number; body: unknown } | null;

interface RelayOpts {
  old?: boolean; // knows no pages: always the whole mailbox
  onPoll?: (n: number, box: Env[], after: string) => Answer | void; // n counts from 1; an answer replaces the relay's own
  ackStatus?: (n: number) => number;
}
function relay(box: Env[], opts: RelayOpts = {}) {
  const events: Ev[] = [];
  let polls = 0;
  let acks = 0;
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = new URL(String(url));
    if (u.pathname.endsWith('/queue')) {
      const after = u.searchParams.get('after');
      events.push({ t: 'poll', after });
      const own = opts.onPoll?.(++polls, box, after ?? '');
      if (own) return json(own.body, own.status);
      if (opts.old || after === null) return json(box);
      const at = box.findIndex((e) => e.envelope_id === after);
      return json(box.slice(at + 1, at + 1 + POLL_PAGE_ROWS));
    }
    const ids = (JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids;
    const status = opts.ackStatus?.(++acks) ?? 200;
    if (status === 200) {
      events.push({ t: 'ack', ids });
      for (const id of ids) {
        const i = box.findIndex((e) => e.envelope_id === id);
        if (i !== -1) box.splice(i, 1);
      }
    }
    return json({}, status);
  }) as unknown as typeof fetch;
  return { events, fetchImpl, polls: () => events.flatMap((e) => (e.t === 'poll' ? [e.after] : [])), acked: () => events.flatMap((e) => (e.t === 'ack' ? e.ids : [])) };
}

/** Letters: `n…` opens as a note, `u…` is under an unknown pass (held after a restore), `f…` a gate fault, `w…` outside the date window (stays). */
const letters = (kind: string, from: number, to: number): Env[] => Array.from({ length: to - from + 1 }, (_, i) => ({ envelope_id: `${kind}${from + i}`, blob: `${kind}${from + i}` }));
const verdict = (blob: string): ConsumeV2Verdict =>
  blob[0] === 'n' ? { kind: 'accepted' } : blob[0] === 'f' ? { kind: 'fault', cause: 'gate' } : { kind: 'policy', reason: blob[0] === 'u' ? 'unknown-pass' : 'epoch-window' };
function v2(over: Partial<ConsumeV2> = {}): ConsumeV2 {
  return {
    mailboxId: 'mbx2_pages', signPoll: async () => ({}), signAck: async () => ({}), verdictOf: verdict, takeCounts: () => ({}),
    attribution: { note: () => {}, settle: () => [] }, holdUnknownPass: true, ...over,
  };
}
const FROM = 'ab'.repeat(20);
function setup(r: ReturnType<typeof relay>, over: Partial<ConsumeDeps> = {}) {
  const opened: string[] = [];
  const note: NoteResponseSeam = {
    verify: async (blob) => {
      opened.push(blob);
      r.events.push({ t: 'open', blob });
      return blob[0] === 'n' ? ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null;
    },
    accept: async (w) => ({ note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never,
  };
  const deps: ConsumeDeps = {
    owner: { fingerprint: 'F'.repeat(40), publicKeyArmored: '', privateKeyArmored: 'not a key', passphrase: 'x' },
    decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', now: () => NOW,
    fetchImpl: r.fetchImpl, v2: v2(), note, ...over,
  };
  return { deps, opened };
}
/** A transaction that remembers what it was told about the mailbox. */
function txn(events: Ev[]) {
  const commits: Array<ListingScope | undefined> = [];
  const prunes: ListingScope[] = [];
  const t: ChunkTxn = {
    enter: () => {}, isStored: () => false, stored: () => {}, acked: () => {}, abort: () => {},
    commit: (live) => { commits.push(live); events.push({ t: 'commit' }); return { refused: [] }; },
    prune: (live) => { prunes.push(live); },
  };
  return { t, commits, prunes };
}

test('the page size this client counts by is the relay\'s own', () => {
  assert.equal(MAILBOX_PAGE_ROWS, POLL_PAGE_ROWS);
});

test('an empty mailbox costs one request and is a complete walk', async () => {
  const r = relay([]);
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.deepEqual(r.polls(), ['']);
  assert.equal(s.incomplete, undefined);
  assert.equal(pollStatusOf(s), 'ok');
});

test('130 letters on three pages: each opened once, all acked, and nothing is asked for before the page before it is acked', async () => {
  const r = relay(letters('n', 1, 130));
  const { deps, opened } = setup(r);
  const s = await consumeInboundContactUpdates(deps);
  assert.equal(opened.length, 130);
  assert.equal(new Set(opened).size, 130);
  assert.deepEqual([s.polled, s.notes, s.acked, s.incomplete], [130, 130, 130, undefined]);
  let open = 0; // letters opened and not acked yet
  for (const e of r.events) {
    if (e.t === 'open') open++;
    if (e.t === 'ack') open -= e.ids.length;
    if (e.t === 'poll') assert.equal(open, 0, 'a page was asked for while letters were still unacked');
  }
  assert.ok(r.events.filter((e) => e.t === 'ack').every((e) => e.t === 'ack' && e.ids.length <= 20));
});

test('letters that stay fill the first page: the walk still reaches the ones behind them, and goes on from the last that stayed', async () => {
  const r = relay([...letters('u', 1, 48), ...letters('n', 1, 10)]);
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.equal(s.notes, 10);
  assert.deepEqual(r.polls(), ['', 'u48', 'u48']);
  assert.deepEqual([s.heldUnknownPass, s.incomplete], [48, undefined]);
});

test('a letter that arrives between two pages is taken in the same walk', async () => {
  const r = relay(letters('u', 1, 3), { onPoll: (n, box) => { if (n === 2) box.push(...letters('n', 1, 1)); } });
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.deepEqual([s.notes, s.incomplete], [1, undefined]);
});

test('the place is gone (a second tab acked it): what comes again is neither opened nor acked twice, and nothing behind it is missed', async () => {
  const r = relay([...letters('u', 1, 48), ...letters('n', 1, 5)], { onPoll: (n, box) => { if (n === 2) box.splice(47, 1); } });
  const { deps, opened } = setup(r);
  const s = await consumeInboundContactUpdates(deps);
  assert.equal(s.notes, 5);
  assert.equal(new Set(opened).size, opened.length);
  assert.equal(new Set(r.acked()).size, r.acked().length);
});

test('the place is gone and more than a page is held: the walk ends INCOMPLETE and nothing is forgotten', async () => {
  // each place goes before its answer: the relay starts over and gives u1..u47 and one new letter, until only known letters come, without the place
  const r = relay(letters('u', 1, 60), { onPoll: (n, box, after) => { if (n > 1) box.splice(box.findIndex((e) => e.envelope_id === after), 1); } });
  const c = txn(r.events);
  const s = await consumeInboundContactUpdates(setup(r, { chunk: c.t }).deps);
  assert.equal(s.incomplete, true);
  assert.equal(c.prunes.length, 0);
});

test('an old relay with a few letters (the answer to after=X contains X) is a complete walk', async () => {
  const r = relay([...letters('u', 1, 3), ...letters('n', 1, 2)], { old: true });
  const { deps, opened } = setup(r);
  const s = await consumeInboundContactUpdates(deps);
  assert.deepEqual([s.notes, s.heldUnknownPass, s.incomplete], [2, 3, undefined]);
  assert.equal(new Set(opened).size, opened.length);
  assert.equal(r.polls().length, 2);
});

test('an old relay with more than a page (one long answer) is a complete walk of one request', async () => {
  const r = relay([...letters('u', 1, 60), ...letters('n', 1, 2)], { old: true });
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.deepEqual([s.notes, s.heldUnknownPass, s.incomplete], [2, 60, undefined]);
  assert.equal(r.polls().length, 1);
});

test('a relay that repeats a page without the place in it ends the walk, INCOMPLETE', async () => {
  const same = letters('u', 1, 5);
  const r = relay([], { onPoll: (n) => ({ status: 200, body: n === 1 ? same : same.slice(0, 4) }) });
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.equal(r.polls().length, 2);
  assert.equal(s.incomplete, true);
});

for (const [name, answer] of [['refused (429)', { status: 429, body: {} }], ['not a list', { status: 200, body: {} }]] as const) {
  test(`a later page that is ${name}: what was done stands, the poll is not reported as refused, and never "Caught up."`, async () => {
    const r = relay(letters('n', 1, 60), { onPoll: (n) => (n === 2 ? answer : undefined) });
    const c = txn(r.events);
    const s = await consumeInboundContactUpdates(setup(r, { chunk: c.t }).deps);
    assert.deepEqual([s.notes, s.acked, s.polled, s.rejected, s.incomplete], [48, 48, 48, undefined, true]);
    assert.equal(pollStatusOf(s), 'checked-waiting');
    assert.equal(c.prunes.length, 0);
  });
}

test('a later page that never comes (the request throws) ends the walk and the closing steps still run', async () => {
  const r = relay(letters('u', 1, 60), { onPoll: (n) => { if (n === 2) throw new Error('network'); } });
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.deepEqual([s.heldUnknownPass, s.incomplete], [48, true]);
});

test('an ack that is refused ends the walk: no further page is asked for', async () => {
  const r = relay(letters('n', 1, 130), { ackStatus: () => 500 });
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.equal(r.polls().length, 1);
  assert.deepEqual([s.acked, s.incomplete], [0, true]);
});

test('a store write that fails, or a record that can\'t be written, ends the walk, too: nothing further is opened', async () => {
  const quiet = console.error;
  console.error = () => {};
  try {
    const r = relay(letters('n', 1, 130));
    const c = txn(r.events);
    const store = setup(r, { chunk: { ...c.t, commit: () => { throw new Error('disk full'); } } });
    const s = await consumeInboundContactUpdates(store.deps);
    assert.deepEqual([store.opened.length, r.polls().length, s.acked, s.incomplete], [48, 1, 0, true]);
    const r2 = relay(letters('n', 1, 130));
    const record = setup(r2, { deadLetter: { record: async (row) => row, clear: async () => {}, flush: async () => { throw new Error('disk full'); } } });
    const s2 = await consumeInboundContactUpdates(record.deps);
    assert.deepEqual([record.opened.length, r2.polls().length, s2.acked, s2.incomplete], [48, 1, 0, true]);
  } finally {
    console.error = quiet;
  }
});

test('a lock in mid-walk: no further page, nothing of the next one opened', async () => {
  const cycle = { ended: false };
  const r = relay(letters('n', 1, 130), { ackStatus: (n) => { if (n === 3) cycle.ended = true; return 200; } });
  const { deps, opened } = setup(r);
  const s = await consumeInboundContactUpdates({ ...deps, owner: { ...deps.owner, cycle: cycle as never } });
  assert.equal(opened.length, 48);
  assert.equal(r.polls().length, 1);
  assert.equal(s.incomplete, true);
});

test('out of time in mid-page: the rest of the page is left, and the place would be the last letter HANDLED', async () => {
  let asked = 0;
  const r = relay(letters('n', 1, 60));
  const s = await consumeInboundContactUpdates(setup(r, { outOfTime: () => ++asked > 10 }).deps);
  assert.deepEqual([s.notes, s.acked, s.deferred, s.incomplete], [10, 10, 38, true]);
  assert.equal(r.polls().length, 1);
});

test('the dedupe set: during the walk every commit says "not seen whole"; after a complete walk ONE prune names every letter the walk saw, over ALL pages, the acked ones, too', async () => {
  const r = relay([...letters('u', 1, 48), ...letters('n', 1, 30), ...letters('u', 49, 60)]);
  const c = txn(r.events);
  await consumeInboundContactUpdates(setup(r, { chunk: c.t }).deps);
  assert.ok(c.commits.length > 0);
  assert.ok(c.commits.every((l) => l?.keys === null));
  assert.equal(c.prunes.length, 1);
  assert.equal(c.prunes[0].keys?.size, 90, 'an ack that said yes is no proof: a relay may list the letter again');
});

test('the back-off schedule is forgotten only after a complete walk, and then for no letter of any page', async () => {
  const kept: number[] = [];
  const holdBackoff = { due: () => true, fpOf: () => undefined, attempted: () => {}, forget: () => {}, keepOnly: (ids: ReadonlySet<string>) => { kept.push(ids.size); } };
  await consumeInboundContactUpdates(setup(relay(letters('u', 1, 60)), { holdBackoff: holdBackoff as never }).deps);
  assert.deepEqual(kept, [60]);
  await consumeInboundContactUpdates(setup(relay(letters('u', 1, 60), { onPoll: (n) => (n === 2 ? { status: 429, body: {} } : undefined) }), { holdBackoff: holdBackoff as never }).deps);
  assert.deepEqual(kept, [60]);
});

test('blame is counted once per walk over all pages, and a letter an incomplete walk did not reach keeps its count', async () => {
  const book = createAttributionBook({ k: 3 });
  const box = [...letters('n', 1, 1), ...letters('w', 1, 47), ...letters('f', 1, 1)]; // the faulty letter is alone on page 2
  const walk = async (cut: boolean) => {
    const r = relay([...box], { onPoll: (n) => (cut && n === 2 ? { status: 429, body: {} } : undefined) });
    await consumeInboundContactUpdates(setup(r, { v2: v2({ attribution: book }) }).deps);
    return r.acked().includes('f1');
  };
  assert.equal(await walk(false), false); // 1
  assert.equal(await walk(false), false); // 2
  assert.equal(await walk(true), false); // not reached: neither counted nor forgotten
  assert.equal(await walk(false), true); // 3: dropped as undecodable
});

test('the bound on letters under an unknown pass counts over all pages, and lets go of the oldest only', async () => {
  const r = relay(letters('u', 1, HELD_UNKNOWN_MAX + 7));
  const s = await consumeInboundContactUpdates(setup(r).deps);
  assert.deepEqual(r.acked(), letters('u', 1, 7).map((e) => e.envelope_id));
  assert.equal(s.heldUnknownPass, HELD_UNKNOWN_MAX);
});

test('the held notice: a poll that did not see the whole mailbox says "at least"', async () => {
  const told: Array<{ n: number; atLeast?: true }> = [];
  const emitHeld: ConsumeDeps['emitHeld'] = (n, info) => { told.push({ n, atLeast: info?.atLeast }); };
  await consumeInboundContactUpdates(setup(relay(letters('n', 1, 2)), { emitHeld }).deps);
  await consumeInboundContactUpdates(setup(relay(letters('n', 1, 60), { onPoll: (n) => (n === 2 ? { status: 429, body: {} } : undefined) }), { emitHeld }).deps);
  assert.deepEqual(told, [{ n: 0, atLeast: undefined }, { n: 0, atLeast: true }]);
});

test('an "at least" report raises the notice, keeps the earlier date, and never lowers or clears it', () => {
  __resetHeldEventsForTest();
  const [early, late] = ['2026-12-27T00:00:00.000Z', '2026-12-29T00:00:00.000Z'];
  reportHeld(0, { atLeast: true });
  assert.equal(getHeldReport().count, 0);
  reportHeld(5, { expiresAt: early });
  reportHeld(0, { atLeast: true });
  assert.deepEqual(getHeldReport(), { count: 5, expiresAt: early });
  reportHeld(2, { expiresAt: late, atLeast: true });
  assert.deepEqual(getHeldReport(), { count: 5, expiresAt: early, atLeast: true });
  reportHeld(9, { expiresAt: late, atLeast: true });
  assert.deepEqual(getHeldReport(), { count: 9, expiresAt: early, atLeast: true });
  reportHeld(9, { atLeast: true }); // one of them carries no date: no date is true for all
  assert.equal(getHeldReport().expiresAt, undefined);
  reportHeld(1, { expiresAt: late });
  assert.deepEqual(getHeldReport(), { count: 1, expiresAt: late });
  reportHeld(0);
  assert.equal(getHeldReport().count, 0);
});

test('an id from the relay goes into the next request encoded, and an unusable one is never the place', async () => {
  assert.equal(placeParam('a&after=b c'), 'a%26after%3Db%20c');
  for (const bad of [undefined, null, 7, '', 'x'.repeat(201), '\ud800']) assert.equal(placeParam(bad), null);
  const odd = 'w&mailbox_id=other';
  const r = relay([{ envelope_id: odd, blob: 'w1' }, { envelope_id: 'x'.repeat(201), blob: 'w2' }]);
  await consumeInboundContactUpdates(setup(r).deps);
  assert.equal(r.polls()[1], odd);
});

// ---- a mailbox that doesn't fit in one round: the budget, the request share, the two places ----

/** One poller over many rounds, on a clock that only moves when a letter is opened (`perLetter`) or a request is answered (`perPoll`). */
function poller(box: Env[], o: { perLetter?: number; perPoll?: number; share?: boolean; key?: () => string | null; relay?: RelayOpts; verdictOf?: ConsumeV2['verdictOf']; attribution?: ConsumeV2['attribution'] } = {}) {
  const t = { ms: 0, stamp: 0 };
  const clock = () => t.ms;
  const r = relay(box, { ...o.relay, onPoll: (n, b, after) => { t.ms += o.perPoll ?? 0; return o.relay?.onPoll?.(n, b, after); } });
  const memory = createWalkMemory(() => t.stamp);
  const share = o.share ? createRequestShare(REQUESTS_PER_MINUTE, clock) : undefined;
  const round = async (over: Partial<ConsumeDeps> = {}, walk: Partial<WalkControl> = {}) => {
    const { deps, opened } = setup(r, {
      v2: v2({ verdictOf: (b) => { t.ms += o.perLetter ?? 0; return (o.verdictOf ?? verdict)(b); }, passKey: async () => (o.key ? o.key() : 'k'), ...(o.attribution ? { attribution: o.attribution } : {}) }),
      walk: { clock, memory, share, ...walk }, ...over,
    });
    const from = r.events.length;
    const s = await consumeInboundContactUpdates(deps);
    const mine = r.events.slice(from);
    return { s, opened, polls: mine.flatMap((e) => (e.t === 'poll' ? [e.after] : [])), requests: mine.filter((e) => e.t === 'poll' || e.t === 'ack').length };
  };
  return { t, r, round, memory, places: () => memory.open('mbx2_pages').places };
}
const SEC = 1000;

test('a round ends when its 20 s are up, in mid-page, and the next one goes on behind the last letter HANDLED', async () => {
  const p = poller(letters('w', 1, 200), { perLetter: SEC });
  const one = await p.round();
  assert.equal(one.s.incomplete, true);
  assert.equal(p.places()?.tail, 'w20');
  const two = await p.round();
  assert.deepEqual(two.polls, ['w20', '']); // new letters first, for half of the time; then the lap from the start
  assert.equal(p.places()?.tail, 'w30');
  assert.equal(p.places()?.lap, 'w10');
});

test('5,000 letters that stay: a new letter arrives in the very next round', async () => {
  const box = letters('w', 1, 5000);
  const p = poller(box, { perLetter: 5 });
  for (let i = 0; i < 6 && p.places()?.tail !== 'w5000'; i++) await p.round();
  assert.equal(p.places()?.tail, 'w5000');
  box.push(...letters('n', 1, 1));
  assert.equal((await p.round()).s.notes, 1);
});

test('somebody deposits all the time: the letters in front are still tried again', async () => {
  let fresh = 0;
  const p = poller(letters('w', 1, 100), { perLetter: 200, relay: { onPoll: (_n, box) => { box.push(...letters('w', 10_001 + fresh * 60, 10_060 + fresh * 60)); fresh++; } } });
  const seen = new Set<string>();
  await p.round();
  for (let i = 0; i < 12; i++) {
    const lapBefore = p.places()?.lapNo ?? 0;
    const lap = p.places()?.lap ?? '';
    await p.round();
    if (p.places()?.lap !== lap || (p.places()?.lapNo ?? 0) !== lapBefore) seen.add(String(i));
  }
  assert.equal(seen.size, 12, 'the lap moved in every round');
});

test('a slow relay: at least one letter a round, and a round that never got to its lap is followed by one that begins with it', async () => {
  const p = poller(letters('w', 1, 60), { perLetter: SEC, perPoll: 21 * SEC });
  await p.round();
  assert.equal(p.places()?.tail, 'w1');
  await p.round();
  assert.deepEqual([p.places()?.tail, p.places()?.lapFirst], ['w2', true]);
  const three = await p.round();
  assert.equal(three.polls[0], '');
  assert.deepEqual([p.places()?.lap, p.places()?.lapFirst], ['w1', false]);
});

test('the 30 s cut of a cycle (no summary comes back) keeps the place of the last page that was settled', async () => {
  const cycle = { ended: false };
  const p = poller(letters('w', 1, 200), { relay: { onPoll: (n) => { if (n === 3) { cycle.ended = true; throw new Error('aborted'); } } } });
  await p.round({ owner: { fingerprint: 'F'.repeat(40), publicKeyArmored: '', privateKeyArmored: 'not a key', passphrase: 'x', cycle: cycle as never } });
  assert.equal(p.places()?.tail, 'w96');
});

test('a lock: the places are gone, and a round that began before it writes nothing after', async () => {
  const p = poller(letters('w', 1, 200), { perLetter: SEC });
  await p.round();
  assert.ok(p.places());
  p.t.stamp++;
  assert.equal(p.places(), null);
  const { polls } = await p.round();
  assert.equal(polls[0], '');
  const late = p.memory.open('mbx2_pages');
  const kept = late.places;
  p.t.stamp++;
  late.save(kept);
  assert.equal(p.places(), null);
});

test('the places belong to one mailbox', async () => {
  const p = poller(letters('w', 1, 200), { perLetter: SEC });
  await p.round();
  assert.equal(p.memory.open('mbx2_other').places, null);
});

test('90 requests a minute, polls and acks together, over many rounds; it goes on by itself in the next minute', async () => {
  const p = poller(letters('n', 1, 3000), { share: true });
  let total = 0;
  let refused = 0;
  for (let i = 0; i < 8; i++) {
    const { requests, s } = await p.round();
    total += requests;
    if (s.rejected === 429) refused++;
    p.t.ms += 1500;
  }
  assert.ok(total <= REQUESTS_PER_MINUTE, `${total} requests`);
  assert.ok(total > REQUESTS_PER_MINUTE - 8, `${total} requests: the share is used`);
  assert.ok(refused > 0);
  p.t.ms += 60 * SEC;
  assert.ok((await p.round()).s.notes > 900);
});

test('no room for the first request: nothing is asked, and the round reads like a busy relay', async () => {
  const p = poller(letters('n', 1, 3), { share: true });
  const share = createRequestShare(3, () => 0);
  const { s, requests } = await p.round({}, { share });
  assert.deepEqual([requests, s.rejected], [0, 429]);
  assert.equal(pollStatusOf(s), 'busy');
});

test('the bound on letters under an unknown pass counts over ROUNDS: the oldest go, nobody is counted twice', async () => {
  const p = poller(letters('u', 1, HELD_UNKNOWN_MAX + 40), { perLetter: 80 }); // 250 letters a round
  for (let i = 0; i < 12; i++) await p.round();
  assert.deepEqual([...p.r.acked()].sort(), letters('u', 1, 40).map((e) => e.envelope_id).sort());
});

test('letters carried as unknown, then a backup with their passes is loaded: nothing is let go, all of them arrive', async () => {
  let known = false;
  const box = letters('u', 1, 700);
  const p = poller(box, { perLetter: 50, key: () => (known ? 'after' : 'before'), verdictOf: (b) => (known ? { kind: 'accepted' } : verdict(b)) });
  await p.round();
  assert.equal(p.places()?.carried.size, 400);
  known = true;
  const note: NoteResponseSeam = {
    verify: async (blob) => ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' }) as never,
    accept: async (w) => ({ note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never,
  };
  let notes = 0;
  for (let i = 0; i < 4; i++) notes += (await p.round({ note })).s.notes;
  assert.equal(notes, 700);
});

test('the backup is loaded in the MIDDLE of a round that is over the bound: that round lets nothing go', async () => {
  let asked = 0;
  const p = poller(letters('u', 1, HELD_UNKNOWN_MAX + 7), { key: () => (++asked === 1 ? 'before' : 'after') });
  await p.round();
  assert.deepEqual(p.r.acked(), []);
  assert.equal(p.places(), null);
});

test('the passes can\'t be read: nothing is let go and nothing is kept', async () => {
  const p = poller(letters('u', 1, HELD_UNKNOWN_MAX + 7), { key: () => null });
  await p.round();
  assert.deepEqual(p.r.acked(), []);
  assert.equal(p.places(), null);
});

test('a carried letter that is gone (acked in another tab, expired) stops counting after one whole lap', async () => {
  const box = letters('u', 1, 300);
  const p = poller(box, { perLetter: 80 });
  await p.round();
  await p.round();
  assert.equal(p.places()?.carried.size, 300);
  box.splice(0, 100);
  for (let i = 0; i < 4; i++) await p.round();
  const left = p.places()?.carried.size ?? 200;
  assert.equal(left, 200);
});

test('a round with places is never COMPLETE; when the whole mailbox fits in it, the next one begins at the start and is', async () => {
  const box = letters('w', 1, 100);
  const p = poller(box, { perLetter: 300 });
  const c = txn(p.r.events);
  await p.round({ chunk: c.t });
  assert.ok(p.places());
  box.splice(5); // most of it expired
  const two = await p.round({ chunk: c.t });
  assert.equal(two.s.incomplete, true);
  assert.equal(c.prunes.length, 0);
  let last = two;
  for (let i = 0; i < 2 && p.places(); i++) last = await p.round({ chunk: c.t });
  last = await p.round({ chunk: c.t });
  assert.equal(last.polls[0], '');
  assert.equal(last.s.incomplete, undefined);
  assert.equal(c.prunes.length, 1);
});

test('the tail itself is opened in a lap: the place moves to the letter before it, not to the start', async () => {
  let open = '';
  const p = poller(letters('w', 1, 40), { perLetter: SEC, verdictOf: (b) => (b === open ? { kind: 'accepted' } : { kind: 'policy', reason: 'epoch-window' }) });
  const note: NoteResponseSeam = {
    verify: async (blob) => (blob === open ? ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null),
    accept: async (w) => ({ note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never,
  };
  for (let i = 0; i < 3; i++) await p.round(); // tail w40, the lap under way
  assert.equal(p.places()?.tail, 'w40');
  open = 'w40';
  for (let i = 0; i < 4 && !p.r.acked().includes('w40'); i++) await p.round({ note });
  assert.deepEqual(p.r.acked(), ['w40']);
  assert.ok(p.places() === null || p.places()?.tail === 'w39');
});

test('an old relay met with a place: the round is INCOMPLETE and the place is dropped', async () => {
  const box = letters('w', 1, 200);
  const opts: RelayOpts = {};
  const p = poller(box, { perLetter: SEC, relay: opts });
  await p.round();
  assert.ok(p.places());
  const old = relay(box, { old: true });
  const { s } = await p.round({ fetchImpl: old.fetchImpl });
  assert.equal(s.incomplete, true);
  assert.equal(p.places(), null);
});

test('a later page that hangs is given up when the budget is over', async () => {
  const r = relay(letters('n', 1, 60));
  let n = 0;
  const fetchImpl = ((url: string, init?: RequestInit) => {
    if (String(url).includes('/queue') && ++n === 2) return new Promise((_, no) => init?.signal?.addEventListener('abort', () => no(new Error('aborted'))));
    return (r.fetchImpl as unknown as (u: string, i?: RequestInit) => Promise<Response>)(url, init);
  }) as unknown as typeof fetch;
  let ms = 0;
  const s = await consumeInboundContactUpdates(setup(r, { fetchImpl, walk: { clock: () => ms, startedAt: 0, share: { free: () => 90, use: () => { ms = WALK_BUDGET_MS - 50; } } } }).deps);
  assert.deepEqual([s.notes, s.incomplete], [48, true]);
});

test('the share: a rolling minute, and a use is always counted', () => {
  let ms = 0;
  const s = createRequestShare(3, () => ms);
  s.use(); ms = 30_000; s.use(); s.use(); s.use();
  assert.equal(s.free(), 0);
  ms = 60_000;
  assert.equal(s.free(), 0);
  ms = 90_000;
  assert.equal(s.free(), 3);
});
