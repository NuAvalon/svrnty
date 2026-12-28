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
import { createHoldBackoff } from './hold-backoff';
import {
  consumeInboundContactUpdates, HELD_UNKNOWN_MAX, MAILBOX_PAGE_ROWS, MISDATED_MAX, placeParam,
  type ChunkTxn, type ConsumeDeps, type ConsumeV2, type ConsumeV2Verdict, type ListingScope, type NoteResponseSeam,
} from './consume-mailbox';
import { pollStatusOf } from './live-book-poll';
import { createRequestShare, createWalkMemory, FULL_ROUND_EVERY_MS, OFFER_AGAIN_MS, REQUESTS_PER_MINUTE, WALK_BUDGET_MS, WALK_MAX_BYTES, type WalkControl } from './mailbox-walk';

/** The letter has failed so often that its wait is the full hour; the last try `at`. */
const failedOften = (hb: ReturnType<typeof createHoldBackoff>, id: string, fp: string, at: number) => { for (let i = 0; i < 13; i++) hb.attempted(id, fp, at); };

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

test('a letter without a usable id on a later page is left out: not opened, not acked, and the letters beside it arrive', async () => {
  const box = [...letters('w', 1, 48), ...letters('n', 1, 2)];
  const broken = [{ envelope_id: 5, blob: 'n901' }, { blob: 'n902' }, null];
  const r = relay(box, { onPoll: (n, now) => (n === 2 ? { status: 200, body: [...broken, ...now.slice(48)] } : undefined) });
  const { deps, opened } = setup(r);
  await consumeInboundContactUpdates(deps);
  assert.equal(r.polls().length >= 2, true, 'control: the second page was asked for');
  assert.deepEqual([opened.filter((b) => b[0] === 'n'), r.acked()], [['n1', 'n2'], ['n1', 'n2']]);
});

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

test('a round that is cut inside its very first request is followed by one that begins with the lap', async () => {
  let cut = false;
  const p = poller(letters('w', 1, 200), { perLetter: SEC, relay: { onPoll: () => { if (cut) throw new Error('aborted'); } } });
  await p.round();
  await p.round(); // both places are set
  assert.deepEqual([p.places()?.tail, p.places()?.lap, p.places()?.lapFirst], ['w30', 'w10', false]);
  cut = true;
  await assert.rejects(p.round());
  cut = false;
  const next = await p.round();
  assert.deepEqual(next.polls, ['w10', 'w30']);
});

test('EVERY first answer is slow, four rounds: the tail and the lap have both moved, and a new letter has arrived', async () => {
  const box = letters('w', 1, 60);
  const p = poller(box, { perLetter: SEC, perPoll: 21 * SEC });
  await p.round();
  box.splice(1, 0, ...letters('n', 1, 1)); // right behind the tail
  let notes = 0;
  for (let i = 0; i < 4; i++) notes += (await p.round()).s.notes;
  assert.equal(notes, 1);
  assert.ok(p.places()?.tail !== 'w1' && p.places()?.lap !== '', JSON.stringify(p.places()));
});

test('slow answers and cuts: a lap that is cut in its first request does not keep new letters waiting', async () => {
  let cut = false;
  const p = poller(letters('w', 1, 200), { perLetter: SEC, relay: { onPoll: () => { if (cut) throw new Error('aborted'); } } });
  await p.round();
  await p.round();
  const firsts: Array<string | null> = [];
  cut = true;
  for (let i = 0; i < 4; i++) {
    const from = p.r.events.length;
    await assert.rejects(p.round());
    const e = p.r.events[from];
    firsts.push(e.t === 'poll' ? e.after : null);
  }
  assert.deepEqual(firsts, ['w30', 'w10', 'w30', 'w10']);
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
  p.t.stamp++;
  await p.round();
  const now = p.places();
  assert.ok(now);
  late.save(null);
  late.save({ ...now, tail: 'w1' });
  assert.equal(p.places(), now, 'the places of the new unlock stand');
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
  const next = await p.round({ note });
  assert.equal(next.polls[0], '', 'it begins at the start: nothing said before is true any more');
  assert.ok((p.places()?.carried.size ?? 0) === 0);
  let notes = next.s.notes;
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
  const box = [...letters('u', 1, 300), ...letters('w', 1, 600)];
  const p = poller(box, { perLetter: 80 });
  await p.round();
  await p.round();
  assert.equal(p.places()?.carried.size, 300);
  box.splice(0, 100);
  const lap = p.places()!.lapNo;
  for (let i = 0; i < 20 && p.places()!.lapNo < lap + 2; i++) await p.round();
  assert.equal(p.places()?.carried.size, 200);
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

test('the lap is whole, but the last request for new letters is refused: the round doesn\'t count as "all of it", and the places stay', async () => {
  let refuse = '';
  const box = letters('w', 1, 100);
  const p = poller(box, { perLetter: 300, relay: { onPoll: (_n, _box, after) => (refuse !== '' && after === refuse ? { status: 429, body: {} } : undefined) } });
  await p.round();
  const tail = p.places()!.tail;
  const at = box.findIndex((e) => e.envelope_id === tail);
  box.splice(at + 1);
  box.splice(0, at - 4); // five letters are left, the tail is the last of them
  refuse = tail;
  let lap = await p.round();
  if (lap.polls[0] !== '') lap = await p.round(); // strictly in turn: one of two rounds begins with the lap
  assert.deepEqual([lap.polls, lap.opened.length], [['', tail], 5], 'control: a whole lap, then the refused request');
  assert.equal(lap.s.incomplete, true);
  assert.equal(p.places()?.tail, tail);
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
  assert.equal(p.places()?.tail, 'w39');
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
  assert.deepEqual(old.polls(), ['w20'], 'seen at the first answer: the same long listing is not asked for a second time');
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

test('a round takes in 16 MiB and stops; new letters get half of that, and the rest comes in the next rounds', async () => {
  const big = (from: number, to: number) => letters('w', from, to).map((e) => ({ ...e, blob: e.blob.padEnd(512 * 1024, ' ') }));
  // pages of 1 MiB, as the relay cuts them: two of these letters
  const paged: RelayOpts = { onPoll: (_n, box, after) => { const at = box.findIndex((e) => e.envelope_id === after); return { status: 200, body: box.slice(at + 1, at + 3) }; } };
  const p = poller(big(1, 80), { relay: paged });
  const one = await p.round();
  assert.equal(one.s.polled, WALK_MAX_BYTES / (512 * 1024));
  assert.deepEqual([p.places()?.tail, one.s.incomplete], ['w32', true]);
  const two = await p.round();
  assert.equal(two.s.polled, 32);
  assert.deepEqual([p.places()?.tail, p.places()?.lap], ['w48', 'w16']);
});

test('a letter held for hours, seen in an earlier round: a note from its sender makes it due again; another sender\'s letter keeps its hour', async () => {
  const hb = createHoldBackoff();
  const T = Date.parse(NOW);
  const other = 'cd'.repeat(20);
  failedOften(hb, 'w3', FROM, T - 60_000);
  failedOften(hb, 'w4', other, T - 60_000);
  const box = letters('w', 1, 100);
  const asked: string[] = [];
  const p = poller(box, { perLetter: 300, verdictOf: (b) => { asked.push(b); return verdict(b); } });
  await p.round({ holdBackoff: hb });
  await p.round({ holdBackoff: hb }); // the lap has passed both; neither was due
  assert.ok(!asked.includes('w3') && !asked.includes('w4'), 'control: both wait for their hour');
  box.splice(box.findIndex((e) => e.envelope_id === p.places()?.tail) + 1, 0, ...letters('n', 1, 1));
  assert.equal((await p.round({ holdBackoff: hb })).s.notes, 1);
  assert.ok(!asked.includes('w3'), 'not in this round: its lap is further on');
  for (let i = 0; i < 4; i++) await p.round({ holdBackoff: hb });
  assert.ok(asked.includes('w3'), 'the next lap tries it');
  assert.ok(!asked.includes('w4'), 'nobody healed this one');
});

/** Opens every letter it is given as a note. */
const opensAll: NoteResponseSeam = {
  verify: async (blob) => ({ type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' }) as never,
  accept: async (w) => ({ note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never,
};

test('a carried letter that opens in a later round leaves the carried ones at once, not only after a whole lap', async () => {
  let opens = false;
  const p = poller(letters('u', 1, 200), { perLetter: SEC, verdictOf: (b) => (opens ? { kind: 'accepted' } : verdict(b)) });
  await p.round();
  await p.round(); // the tail is at u30, the lap at u10
  assert.equal(p.places()?.carried.size, 30);
  opens = true;
  const { s } = await p.round({ note: opensAll }); // u31 to u40 behind the tail, u11 to u20 in the lap
  assert.equal(s.notes, 20);
  assert.deepEqual([p.places()?.carried.size, s.heldUnknownPass], [20, 20]);
  assert.ok(!p.places()?.carried.has('u11') && p.places()?.carried.has('u21'));
});

for (const [name, perLetter, tried] of [['time is left: the held letter is tried again in the same round', SEC, true], ['the budget is over: it waits for a later round', WALK_BUDGET_MS, false]] as const) {
  test(`a note heals its sender's session, and ${name}`, async () => {
    const hb = createHoldBackoff();
    const T = Date.parse(NOW);
    failedOften(hb, 'w1', FROM, T - 60_000);
    const asked: string[] = [];
    const p = poller([...letters('w', 1, 1), ...letters('n', 1, 1)], { perLetter, verdictOf: (b) => { asked.push(b); return verdict(b); } });
    assert.equal((await p.round({ holdBackoff: hb })).s.notes, 1);
    assert.deepEqual(asked, tried ? ['n1', 'w1'] : ['n1']);
  });
}

test('the tail is gone and a lap comes to the end of the mailbox: the last letter is the tail, and nothing is collected from the start', async () => {
  const p = poller(letters('w', 1, 40));
  p.memory.open('mbx2_pages').save({ tail: 'gone', lap: 'w30', lapNo: 1, lapFirst: true, carried: new Map(), misdated: new Map(), passKey: 'k' });
  const { polls, s } = await p.round();
  assert.deepEqual(polls, ['w30', 'w40', 'w40']);
  assert.equal(s.polled, 10);
  assert.equal(p.places()?.tail, 'w40');
});

test('new letters take at most half of the requests of a round: the lap has its turn although new ones never end', async () => {
  const p = poller([...letters('w', 1, 100), ...letters('n', 1, 3000)], { share: true });
  p.memory.open('mbx2_pages').save({ tail: 'w100', lap: '', lapNo: 1, lapFirst: false, carried: new Map(), misdated: new Map(), passKey: 'k' });
  const { polls, requests } = await p.round();
  const lapAt = polls.indexOf('');
  assert.ok(lapAt > 0, 'the lap was begun');
  assert.ok(lapAt * 4 <= REQUESTS_PER_MINUTE / 2, `${lapAt} pages of new letters before it`);
  assert.ok(requests <= REQUESTS_PER_MINUTE);
});

/** A held letter (`w1`, hours old, not due) and a note from its sender in one round; `w1` fails every time it is tried. Returns how often `w1` was tried after each round. */
async function heldBesideItsHeal(o: { perLetter: number; perPoll?: number }, behind: Env[], whole = false): Promise<number[]> {
  const hb = createHoldBackoff();
  const T = Date.parse(NOW);
  failedOften(hb, 'w1', FROM, T - 60_000);
  let tries = 0;
  const p = poller([...letters('w', 1, 1), ...letters('n', 1, 1), ...behind], { ...o, verdictOf: (b) => (b === 'w1' ? { kind: 'accepted' } : verdict(b)) });
  const note: NoteResponseSeam = {
    verify: opensAll.verify,
    accept: async (w) => {
      if (w.note_id !== 'w1') return { note_id: w.note_id, thread_id: 't', from_fingerprint: FROM } as never;
      tries++;
      return { dropped: 'ratchet-desync', fp: FROM } as never;
    },
  };
  const after: number[] = [];
  for (let i = 0; i < 4; i++) {
    const { s } = await p.round({ holdBackoff: hb, note });
    if (i === 0) assert.deepEqual([s.notes, s.incomplete !== true], [1, whole], 'control: the note was stored in the first round, and whether that round was complete');
    after.push(tries);
  }
  return after;
}

test('a round whose time is up before it could try the held letters again: a later round tries them once, not at their next hour', async () => {
  assert.deepEqual(await heldBesideItsHeal({ perLetter: WALK_BUDGET_MS }, []), [0, 1, 1, 1], 'opening the note took the rest of the time');
  assert.deepEqual(await heldBesideItsHeal({ perLetter: 1, perPoll: 10.5 * SEC }, [], true), [0, 1, 1, 1], 'the round is COMPLETE, but its last answer came after the time');
  const more = await heldBesideItsHeal({ perLetter: WALK_BUDGET_MS }, letters('w', 2, 60));
  assert.deepEqual([more[0], more[3]], [0, 1], 'more letters than one round takes');
});

test('a held letter that was tried again in the round of the note, and failed, waits for its hour', async () => {
  assert.deepEqual(await heldBesideItsHeal({ perLetter: 1 }, [], true), [1, 1, 1, 1]);
  assert.deepEqual(await heldBesideItsHeal({ perLetter: 1 }, letters('w', 2, 60), true), [1, 1, 1, 1]);
});

test('a letter that failed again before another held one opened, and then the time was up: it is tried in the next round', async () => {
  const hb = createHoldBackoff();
  const T = Date.parse(NOW);
  for (const id of ['w1', 'w2']) failedOften(hb, id, FROM, T - 60_000);
  const tried: string[] = [];
  const p = poller([...letters('w', 1, 2), ...letters('n', 1, 1)], { verdictOf: () => ({ kind: 'accepted' }) });
  const note: NoteResponseSeam = {
    verify: opensAll.verify,
    accept: async (w) => {
      tried.push(w.note_id);
      if (w.note_id === 'w2') p.t.ms += WALK_BUDGET_MS; // it opens, and that takes the rest of the round
      return (w.note_id === 'w1' ? { dropped: 'ratchet-desync', fp: FROM } : { note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never;
    },
  };
  await p.round({ holdBackoff: hb, note });
  assert.deepEqual(tried, ['n1', 'w1', 'w2'], 'control: w1 was tried before w2 opened');
  await p.round({ holdBackoff: hb, note });
  assert.deepEqual(tried.slice(3), ['w1']);
});

// ---- short rounds: what stays on the relay costs neither a request nor its bytes on every poll ----

/** One poller on one clock (`t.ms`, also the wall clock), a round whenever the test says. `sent` = the letters each round got from the relay. */
function quiet(box: Env[], o: { verdictOf?: ConsumeV2['verdictOf']; over?: () => Partial<ConsumeDeps>; v2?: () => Partial<ConsumeV2>; key?: () => string; relay?: RelayOpts } = {}) {
  const t = { ms: 0, stamp: 0 };
  const memory = createWalkMemory(() => t.stamp);
  const hb = createHoldBackoff();
  const told: Array<{ n: number; atLeast?: true }> = [];
  const r = relay(box, o.relay);
  const round = async (after = 1_500, walk: Partial<WalkControl> = {}) => {
    t.ms += after;
    const { deps, opened } = setup(r, {
      v2: v2({ verdictOf: o.verdictOf ?? verdict, passKey: async () => o.key?.() ?? 'k', ...o.v2?.() }), holdBackoff: hb,
      now: () => new Date(Date.parse(NOW) + t.ms).toISOString(), emitHeld: (n, info) => { told.push({ n, ...(info?.atLeast ? { atLeast: true } : {}) }); },
      walk: { clock: () => t.ms, memory, ...walk }, ...o.over?.(),
    });
    const from = r.events.length;
    const s = await consumeInboundContactUpdates(deps);
    const polls = r.events.slice(from).flatMap((e) => (e.t === 'poll' ? [e.after] : []));
    return { s, opened, polls, full: polls[0] === '' };
  };
  /** Rounds every 1.5 s for `ms`; how many of them were full. */
  const fullIn = async (ms: number) => {
    let n = 0;
    for (const end = t.ms + ms; t.ms < end;) if ((await round()).full) n++;
    return n;
  };
  return { t, r, hb, told, round, fullIn, memory };
}
/** The note seam that fails for some letters like a chat that lost its place. */
/** `opens` = what the gate accepted: like the real opener, it gives nothing for any other letter. */
const desync = (bad: Set<string>, tried: string[] = [], opens: (blob: string) => boolean = () => true): NoteResponseSeam => ({
  verify: async (blob) => (!opens(blob) ? null : { type: NOTE_WIRE_TYPE, note_id: blob, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' }) as never,
  accept: async (w) => { tried.push(w.note_id); return (bad.has(w.note_id) ? { dropped: 'ratchet-desync', fp: FROM } : { note_id: w.note_id, thread_id: 't', from_fingerprint: FROM }) as never; },
});
const accepted: ConsumeV2['verdictOf'] = () => ({ kind: 'accepted' });

test('S1 letters under an unknown pass are sent once in ten rounds, and each later round is one request', async () => {
  const q = quiet(letters('u', 1, 3));
  const first = await q.round();
  assert.deepEqual([first.polls, first.s.heldUnknownPass, first.s.incomplete], [['', 'u3'], 3, undefined]);
  for (let i = 0; i < 9; i++) {
    const n = await q.round();
    assert.deepEqual([n.polls, n.s.polled, n.s.heldUnknownPass], [['u3'], 0, 3]);
    assert.equal(n.s.incomplete, true, 'a short round is never a look at the whole mailbox');
    assert.equal(pollStatusOf(n.s), 'checked-waiting', 'never "Caught up." while letters stay');
  }
});

test('S2 a hundred that stay and one new: only the new one is sent, it is opened and acked, and the next round goes on behind the same letter', async () => {
  const box = letters('u', 1, 100);
  const q = quiet(box);
  await q.round();
  box.push(...letters('n', 1, 1));
  const n = await q.round();
  assert.deepEqual([n.s.polled, n.s.notes, n.s.acked, n.polls[0]], [1, 1, 1, 'u100']);
  assert.deepEqual((await q.round()).polls, ['u100']);
});

test('S3 a new letter that stays, too: the place moves on to it, and it is counted with the others', async () => {
  const box = letters('u', 1, 2);
  const q = quiet(box);
  await q.round();
  box.push(...letters('u', 3, 3));
  assert.equal((await q.round()).s.heldUnknownPass, 3);
  assert.deepEqual((await q.round()).polls, ['u3']);
});

test('S4 the remembered letter is gone (expired, or acked in another window): the same round goes on as a full one, and nothing is missed', async () => {
  const box = letters('u', 1, 3);
  const q = quiet(box);
  await q.round();
  box.splice(2, 1);
  box.push(...letters('n', 1, 2));
  const n = await q.round();
  assert.deepEqual([n.s.notes, n.s.heldUnknownPass, n.s.incomplete], [2, 2, undefined]);
  assert.deepEqual((await q.round()).polls, ['u2']);
});

test('S5 a new pass: the letter it opens comes in the next round', async () => {
  let key = 'k';
  const opens = (b: string) => key === 'k2' && b === 'u1';
  const q = quiet(letters('u', 1, 2), { key: () => key, verdictOf: (b) => (opens(b) ? { kind: 'accepted' } : verdict(b)), over: () => ({ note: desync(new Set(), [], opens) }) });
  await q.round();
  key = 'k2';
  const n = await q.round();
  assert.deepEqual([n.full, n.s.notes, n.s.heldUnknownPass], [true, 1, 1]);
});

test('S6 a held chat letter is asked for when its own wait is over, and in the next round after its sender\'s chat works again', async () => {
  const tried: string[] = [];
  const box = [...letters('d', 1, 1)];
  const q = quiet(box, { verdictOf: accepted, over: () => ({ note: desync(new Set(['d1']), tried) }) });
  for (let i = 0; i < 40; i++) await q.round(); // a minute
  assert.ok(tried.length >= 4 && tried.length <= 7, `the doubling wait decides: ${tried.length} tries`);
  assert.ok(q.r.polls().filter((a) => a === '').length === tried.length, 'and no full round without a try');
  const before = tried.length;
  box.push({ envelope_id: 'n9', blob: 'n9' });
  await q.round();
  await q.round(1);
  assert.equal(tried.filter((x) => x === 'd1').length, before + 1);
});

test('S7 the notice keeps its exact number over short rounds, without "at least", and a new held letter is added', async () => {
  const box = letters('d', 1, 3);
  const q = quiet(box, { verdictOf: accepted, over: () => ({ note: desync(new Set(['d1', 'd2', 'd3', 'd4'])) }) });
  for (const id of ['d1', 'd2', 'd3']) failedOften(q.hb, id, FROM, Date.parse(NOW));
  for (let i = 0; i < 10; i++) await q.round();
  assert.deepEqual(q.told, Array(10).fill({ n: 3 }));
  assert.equal(q.r.polls().filter((a) => a === '').length, 1, 'control: nine of them were short');
  box.push(...letters('d', 4, 4));
  assert.equal((await q.round()).s.held, 4);
  assert.deepEqual(q.told.at(-1), { n: 4 });
});

test('S8 a letter with a local fault: again within 5 s, then rarer; over an hour a handful of full rounds, not one per poll', async () => {
  const q = quiet(letters('w', 1, 3)); // outside the date window
  await q.round();
  const times: number[] = [];
  while (q.t.ms < 60 * 60_000) if ((await q.round()).full) times.push(q.t.ms);
  assert.ok(times[0] <= 1_500 + OFFER_AGAIN_MS + 1_500, `first again after ${times[0]} ms`);
  assert.ok(times.length >= 8 && times.length <= 12, `${times.length} full rounds in an hour`);
  assert.ok(times.every((x, i) => i === 0 || x - times[i - 1] <= FULL_ROUND_EVERY_MS + 1_500), 'never longer than the 15 minutes');
});

test('S9 the store works again: a letter that stored makes the waiting one due within 5 s, however rare its rounds had become', async () => {
  let broken = true;
  const box = letters('f', 1, 1);
  const opens = (b: string) => b[0] === 'n' || !broken;
  const q = quiet(box, { verdictOf: (b) => (opens(b) ? { kind: 'accepted' } : verdict(b)), over: () => ({ note: desync(new Set(), [], opens) }) });
  await q.fullIn(10 * 60_000);
  broken = false;
  box.push(...letters('n', 1, 1));
  await q.round();
  let n = 0;
  for (const until = q.t.ms + OFFER_AGAIN_MS; q.t.ms < until;) n += (await q.round()).s.notes;
  assert.equal(n, 1);
  assert.equal(box.length, 0);
});

test('S10 a letter with a wrong date every 5 s: the full rounds stay few (a new one restarts the short pause once a minute at most)', async () => {
  const box = letters('w', 1, 1);
  const q = quiet(box);
  await q.round();
  let full = 0;
  for (let i = 2; q.t.ms < 10 * 60_000; i++) {
    box.push(...letters('w', i, i));
    full += await q.fullIn(5_000);
  }
  assert.ok(full <= 45, `${full} full rounds in ten minutes; one every 5 s would be 120`);
});

test('S11 the epoch changes: a letter outside the window is looked at in the next round', async () => {
  let epoch = 7;
  const q = quiet(letters('w', 1, 1), { v2: () => ({ epoch: () => epoch }), verdictOf: (b) => (epoch === 8 ? { kind: 'accepted' } : verdict(b)), over: () => ({ note: desync(new Set(), [], () => epoch === 8) }) });
  await q.fullIn(10 * 60_000);
  assert.equal((await q.round()).full, false);
  epoch = 8;
  assert.equal((await q.round()).s.notes, 1);
});

test('S12 every 15 minutes a full round, by the clock that never goes back', async () => {
  const q = quiet(letters('u', 1, 2), { over: () => ({ now: () => NOW }) }); // the wall clock stands still
  await q.round();
  assert.equal(await q.fullIn(FULL_ROUND_EVERY_MS - 3_000), 0);
  assert.equal(await q.fullIn(6_000), 1);
});

test('S13 a lock forgets the place, and a round the person asked for looks at everything and leaves none', async () => {
  const q = quiet(letters('u', 1, 2));
  await q.round();
  assert.equal((await q.round()).full, false);
  assert.equal((await q.round(1, { whole: true })).full, true);
  assert.equal((await q.round()).full, true, 'nothing was left for a short one');
  assert.equal((await q.round()).full, false);
  q.t.stamp++;
  assert.equal((await q.round()).full, true);
});

test('S14 a relay that knows no places never gets a short round', async () => {
  const q = quiet(letters('u', 1, 3), { relay: { old: true } });
  for (let i = 0; i < 4; i++) assert.equal((await q.round()).full, true);
});

test('S15 the hybrid key arrives, or the owner resets a chat: the letter that waited for it is looked at in the next round', async () => {
  let missing = true;
  const hybrid = JSON.stringify({ v: 1, alg: 'X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM', mailbox_fp: 'ab'.repeat(32), epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' });
  const q = quiet([{ envelope_id: 'h1', blob: hybrid }], { verdictOf: accepted, over: () => ({ note: undefined, hybridSecretMissing: async () => missing }) });
  assert.deepEqual((await q.round()).s.gateFaults, { 'secret-missing': 1 });
  assert.equal(await q.fullIn(10 * 60_000), 0, 'nothing but the key can open it');
  missing = false;
  assert.equal((await q.round()).full, true);

  let released = new Map<string, string>();
  const sink = { record: async (row: { envelope_id: string }) => ({ ...row, first_seen: NOW }), clear: async () => {}, releasedByReset: async () => released };
  const box = letters('d', 1, 1);
  const p = quiet(box, { verdictOf: accepted, over: () => ({ note: desync(new Set(['d1'])), deadLetter: sink as never }) });
  failedOften(p.hb, 'd1', FROM, Date.parse(NOW));
  await p.round();
  assert.equal((await p.round()).full, false);
  released = new Map([['d1', FROM]]);
  assert.equal((await p.round()).full, true);
  assert.equal(box.length, 0, 'released: recorded and acked');
});

test('S16 the place goes away in the middle of a short round: nothing is missed or opened twice, and the count is right again in the next round', async () => {
  let asked = 0;
  const box = letters('u', 1, 3);
  const q = quiet(box, { relay: { onPoll: (_n, b, after) => { if (after === 'u3' && ++asked === 3) { b.splice(2, 1); b.push(...letters('n', 2, 2)); } } } });
  await q.round(); // asks behind u3 once
  box.push(...letters('n', 1, 1));
  const n = await q.round(); // twice: n1, and then the place is gone
  assert.deepEqual([n.polls, n.s.notes, n.opened.filter((b) => b[0] === 'n')], [['u3', 'u3', 'u2'], 2, ['n1', 'n2']]);
  const next = await q.round();
  assert.deepEqual([next.s.notes, next.s.heldUnknownPass, box.length], [0, 2, 2]);
});

test('S17 the relay\'s own date for a held letter passes: the next round looks again, so the notice does not count a message that is gone', async () => {
  const at = new Date(Date.parse(NOW) + 60_000).toISOString();
  const box: Env[] = [{ envelope_id: 'd1', blob: 'd1', expires_at: at }, ...letters('d', 2, 2)];
  const q = quiet(box, { verdictOf: accepted, over: () => ({ note: desync(new Set(['d1', 'd2'])) }) });
  for (const id of ['d1', 'd2']) failedOften(q.hb, id, FROM, Date.parse(NOW));
  await q.round();
  assert.equal(await q.fullIn(55_000), 0);
  box.shift();
  await q.fullIn(6_000);
  assert.deepEqual(q.told.at(-1), { n: 1 });
});

test('S18 a lively chat beside letters that stay: a stored message asks for one look at the others a minute at most', async () => {
  const box = letters('w', 1, 3);
  const q = quiet(box);
  let full = 0;
  let notes = 0;
  for (let i = 0; q.t.ms < 10 * 60_000; i++) {
    if (i % 3 === 0) box.push(...letters('n', i, i));
    const n = await q.round();
    if (n.full) full++;
    notes += n.s.notes;
  }
  assert.ok(notes > 100, 'control: the chat went on');
  assert.ok(full <= 20, `${full} full rounds in ten minutes`);
});

test('S19 something stored within that minute: the look at the others is put off, not lost', async () => {
  let broken = true;
  const box = letters('f', 1, 1);
  const opens = (b: string) => b[0] === 'n' || !broken;
  const q = quiet(box, { verdictOf: (b) => (opens(b) ? { kind: 'accepted' } : verdict(b)), over: () => ({ note: desync(new Set(), [], opens) }) });
  await q.fullIn(30 * 60_000); // the pause has grown to its full length
  while (!(await q.round()).full); // and has just begun
  box.push(...letters('n', 1, 1));
  await q.round();
  assert.equal((await q.round()).full, true, 'control: the first one is granted at once');
  broken = false;
  box.push(...letters('n', 2, 2));
  assert.equal((await q.round()).s.notes, 1);
  const from = q.t.ms;
  assert.equal((await q.round()).full, false, 'not again so soon');
  while (box.length > 0 && q.t.ms < from + 10 * 60_000) await q.round();
  assert.ok(q.t.ms - from <= 62_000, `opened after ${q.t.ms - from} ms`);
});

test('S20 a full round that stores something the letter before it waited for: that letter gets another look, not the whole pause', async () => {
  let epoch = 7;
  let there = false;
  const box = letters('f', 1, 1);
  const opens = (b: string) => b[0] === 'n' || there;
  const seam = desync(new Set(), [], opens);
  const note: NoteResponseSeam = { ...seam, accept: async (w) => { if (w.note_id[0] === 'n') there = true; return seam.accept(w); } };
  const q = quiet(box, { v2: () => ({ epoch: () => epoch }), verdictOf: (b) => (opens(b) ? { kind: 'accepted' } : verdict(b)), over: () => ({ note }) });
  await q.fullIn(30 * 60_000);
  while (!(await q.round()).full);
  epoch = 8; // the next round is a full one
  box.push(...letters('n', 1, 1));
  const n = await q.round();
  assert.deepEqual([n.full, n.s.notes, box.length], [true, 1, 1], 'control: f1 was tried first');
  await q.round();
  assert.equal(box.length, 0);
});

test('S21 the phone\'s clock is far ahead, so the date of a held letter looks past: no full round for it on every poll', async () => {
  const box: Env[] = [{ envelope_id: 'd1', blob: 'd1', expires_at: new Date(Date.parse(NOW) - 86_400_000).toISOString() }];
  const q = quiet(box, { verdictOf: accepted, over: () => ({ note: { ...desync(new Set()), accept: async () => ({ dropped: 'ratchet-local', fp: FROM }) as never } }) });
  assert.equal((await q.round()).s.held, 1);
  const n = await q.fullIn(10 * 60_000);
  assert.ok(n >= 3 && n <= 10, `${n} full rounds in ten minutes`);
});

test('S22 another round over the same mailbox: what was left is forgotten, also by a round that was under way, and the places of a big mailbox stay', () => {
  let looked = 0;
  const m = createWalkMemory(() => 0, () => looked);
  const rest = { tail: 'a' } as never;
  const places = { tail: 'b' } as never;
  m.open('x').saveRest(rest);
  assert.equal(m.open('x').rest, rest);
  const underWay = m.open('x');
  looked++;
  assert.equal(m.open('x').rest, null);
  underWay.saveRest(rest);
  assert.equal(m.open('x').rest, null);
  m.open('x').save(places);
  looked++;
  assert.equal(m.open('x').places, places);
});

test('S23 one good message after a long quiet time: one look at the letters that stay, and their pause stays long', async () => {
  const box = letters('w', 1, 3);
  const q = quiet(box);
  await q.fullIn(30 * 60_000);
  while (!(await q.round()).full);
  box.push(...letters('n', 1, 1));
  assert.equal((await q.round()).s.notes, 1);
  assert.equal(await q.fullIn(10 * 60_000), 1);
});

// ---- letters dated outside the window: at most MISDATED_MAX of one pass stay ----

/** `a…` and `b…` = two linked people whose letters are dated outside the window; everything else as in `verdict`. */
const dated = (blob: string): ConsumeV2Verdict => (blob[0] === 'a' || blob[0] === 'b' ? { kind: 'policy', reason: 'epoch-window', passId: blob[0].repeat(32) } : verdict(blob));
const ids = (l: readonly Env[]) => l.map((e) => e.envelope_id);
const N = MISDATED_MAX;

test('misdated: the first ones of a pass stay, the later ones are acked with no record, and a letter behind them arrives', async (t) => {
  const said: string[] = [];
  for (const k of ['log', 'info', 'warn', 'error'] as const) t.mock.method(console, k, (...x: unknown[]) => { said.push(x.map(String).join(' ')); });
  const r = relay([...letters('a', 1, N + 3), ...letters('n', 1, 1)]);
  const { deps } = setup(r, { v2: v2({ verdictOf: dated }) });
  const s = await consumeInboundContactUpdates(deps);
  assert.deepEqual(r.acked(), [...ids(letters('a', N + 1, N + 3)), 'n1']);
  assert.equal(s.notes, 1);
  assert.equal(s.gateRefused?.['window-full'], 3);
  assert.equal(s.deadLettered, 0);
  assert.equal(`${JSON.stringify(s)} ${said.join(' ')}`.includes('a'.repeat(32)), false, 'neither the summary nor a log line names the pass');
});

test('misdated: each pass has its own room, over all pages', async () => {
  const r = relay([...letters('a', 1, 60), ...letters('b', 1, 60)]); // one after the other: one room for both would leave b nothing
  await consumeInboundContactUpdates(setup(r, { v2: v2({ verdictOf: dated }) }).deps);
  assert.deepEqual(r.acked().sort(), [...ids(letters('a', N + 1, 60)), ...ids(letters('b', N + 1, 60))].sort());
});

test('misdated: rounds with and without a memory keep the SAME letters, and none that was kept goes later', async () => {
  const box = letters('a', 1, N + 5);
  const p = poller(box, { verdictOf: dated });
  await p.round();
  assert.deepEqual(ids(box), ids(letters('a', 1, N)));
  box.push(...letters('a', 100, 103));
  await p.round({}, { memory: undefined, whole: true }); // "check now"
  assert.deepEqual(ids(box), ids(letters('a', 1, N)));
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.deepEqual(ids(box), ids(letters('a', 1, N)));
});

test('misdated: a SHORT round gives a pass no new room', async () => {
  const box = letters('a', 1, N);
  const p = poller(box, { verdictOf: dated });
  await p.round();
  box.push(...letters('a', 100, 102), ...letters('b', 1, 1));
  const s = await p.round();
  assert.deepEqual(s.polls[0], `a${N}`, 'control: it was a short round');
  assert.deepEqual(ids(box), [...ids(letters('a', 1, N)), 'b1']);
});

test('misdated: a mailbox that takes many rounds: the count holds over laps, and a place that is free again is given again', async () => {
  const box = [...letters('a', 1, 10), ...letters('w', 1, 600), ...letters('a', 11, N + 6)];
  const p = poller(box, { perLetter: 80, verdictOf: dated }); // 250 letters a round
  for (let i = 0; i < 12; i++) await p.round();
  const ofA = () => ids(box).filter((id) => id[0] === 'a');
  assert.ok(p.places(), 'control: it does not fit in one round');
  assert.deepEqual(ofA(), ids(letters('a', 1, N)));
  box.splice(0, 4); // expired at the relay
  const lap = p.places()!.lapNo;
  for (let i = 0; i < 20 && p.places()!.lapNo < lap + 2; i++) await p.round();
  box.push(...letters('a', 100, 105));
  for (let i = 0; i < 6; i++) await p.round();
  assert.deepEqual(ofA(), [...ids(letters('a', 5, N)), ...ids(letters('a', 100, 103))]);
});

test('misdated: a kept letter that fits later arrives, and its room is free', async () => {
  let mode: 'early' | 'fault' | 'fits' = 'early';
  const box = letters('a', 1, N);
  const p = poller(box, { verdictOf: (b) => (b === 'a1' && mode !== 'early' ? (mode === 'fits' ? { kind: 'accepted' } : { kind: 'fault', cause: 'book' }) : dated(b)) });
  await p.round();
  mode = 'fault';
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.equal(box.length, N);
  mode = 'fits';
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.deepEqual(ids(box), ids(letters('a', 2, N)), 'it was cleared by the gate and left the relay');
  box.push(...letters('a', 50, 51));
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.deepEqual(ids(box), [...ids(letters('a', 2, N)), 'a50']);
});

test('misdated, over many rounds: a fault of this device costs a kept letter nothing, and the room of one that opened is free at once', async () => {
  let mode: 'early' | 'fault' | 'fits' = 'early';
  let faults = 0;
  const box = [...letters('a', 1, N), ...letters('w', 1, 600)];
  const p = poller(box, { perLetter: 80, verdictOf: (b) => {
    if (b !== 'a1' || mode === 'early') return dated(b);
    return mode === 'fits' ? { kind: 'accepted' } : (faults++, { kind: 'fault', cause: 'book' });
  } });
  const rounds = async (until: () => boolean) => { for (let i = 0; i < 20 && !until(); i++) await p.round(); assert.ok(until(), 'control: it came to that'); };
  const has = (id: string) => ids(box).includes(id);
  for (let i = 0; i < 4; i++) await p.round();
  assert.ok(p.places(), 'control: it does not fit in one round');
  mode = 'fault';
  await rounds(() => faults > 0);
  box.push(...letters('a', 100, 100));
  await rounds(() => !has('a100')); // no room: a1 still has its own
  mode = 'early';
  for (let i = 0; i < 8; i++) await p.round();
  assert.ok(has('a1'), 'the kept letter is still there');
  mode = 'fits';
  await rounds(() => !has('a1'));
  box.push(...letters('a', 101, 102));
  await rounds(() => !has('a102'));
  assert.ok(has('a101'), 'it took the room of the one that opened');
});

test('misdated: this device could not judge a kept letter for a round: neither it nor the one that came in meanwhile is let go', async () => {
  let fault = false;
  const box = letters('a', 1, N);
  const p = poller(box, { verdictOf: (b) => (b === 'a1' && fault ? { kind: 'fault', cause: 'book' } : dated(b)) });
  const full = () => { p.t.ms += FULL_ROUND_EVERY_MS + 1; return p.round(); };
  await full();
  fault = true;
  box.push(...letters('a', 100, 101));
  await full();
  assert.deepEqual(ids(box), [...ids(letters('a', 1, N)), 'a100'], 'control: a1 was not counted, so one more stays');
  fault = false;
  for (let i = 0; i < 3; i++) await full();
  assert.deepEqual(ids(box), [...ids(letters('a', 1, N)), 'a100']);
  box.push(...letters('a', 102, 102));
  await full();
  assert.deepEqual(ids(box), [...ids(letters('a', 1, N)), 'a100'], 'and there is no more room than that');
});

test('misdated: a fault that hits the WHOLE mailbox does not switch the bound off: at most as many again stay', async () => {
  let fault = true;
  const box = letters('a', 1, 90);
  const p = poller(box, { verdictOf: (b) => (fault ? { kind: 'fault', cause: 'book' } : dated(b)) });
  await p.round();
  assert.equal(box.length, 90, 'control: a fault lets nothing go');
  fault = false;
  for (let i = 0; i < 3; i++) { p.t.ms += FULL_ROUND_EVERY_MS + 1; await p.round(); }
  assert.deepEqual(ids(box), ids(letters('a', 1, 2 * N)));
});

test('misdated, over many rounds: a kept letter that fits later but is HELD keeps its room, it is still at the relay', async () => {
  let fits = false;
  let held = 0;
  const box = [...letters('a', 1, N), ...letters('w', 1, 600)];
  const p = poller(box, { perLetter: 80, verdictOf: (b) => (b === 'a1' && fits ? { kind: 'accepted' } : dated(b)) });
  const note = {
    verify: async (b: string) => (b === 'a1' && fits ? ({ type: NOTE_WIRE_TYPE, note_id: b, thread_id: 't', from_fingerprint: FROM, sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null),
    accept: async () => { held++; return { dropped: 'ratchet-local', fp: FROM } as never; },
  } as NoteResponseSeam;
  for (let i = 0; i < 4; i++) await p.round({ note });
  fits = true;
  for (let i = 0; i < 20 && held === 0; i++) await p.round({ note });
  assert.ok(held > 0 && p.places(), 'control: it was opened and held, in a mailbox of many rounds');
  box.push(...letters('a', 100, 100));
  for (let i = 0; i < 12; i++) await p.round({ note });
  assert.deepEqual(ids(box).filter((id) => id[0] === 'a'), ids(letters('a', 1, N)));
});

test('pass-full waits like a letter outside the date window: both kinds share the one room of their pass, and another pass has its own', async () => {
  const kinds = (blob: string): ConsumeV2Verdict => (blob[0] === 'a' && Number(blob.slice(1)) % 2 === 0 ? { kind: 'policy', reason: 'pass-full', passId: 'a'.repeat(32) } : blob[0] === 'b' ? { kind: 'policy', reason: 'pass-full', passId: 'b'.repeat(32) } : dated(blob));
  const r = relay([...letters('a', 1, N + 4), ...letters('b', 1, N + 2), ...letters('n', 1, 1)]);
  const s = await consumeInboundContactUpdates(setup(r, { v2: v2({ verdictOf: kinds }) }).deps);
  assert.deepEqual(r.acked().sort(), [...ids(letters('a', N + 1, N + 4)), ...ids(letters('b', N + 1, N + 2)), 'n1'].sort());
  assert.deepEqual([s.notes, s.gateRefused?.['window-full']], [1, 6]);
});

test('pass-full: a letter that waited arrives once its pass has room again', async () => {
  let room = false;
  const box = letters('a', 1, 3);
  const p = poller(box, { verdictOf: (b) => (room ? { kind: 'accepted' } : { kind: 'policy', reason: 'pass-full', passId: b[0].repeat(32) }) });
  await p.round();
  assert.equal(box.length, 3);
  room = true;
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.equal(box.length, 0);
});

// ---- a letter for another tab of this device ----

/** `c…` = a letter only one tab at a time may apply. `lock.here`: this tab may. */
function twoTabs(box: Env[], o: { asks?: () => boolean; note?: () => NoteResponseSeam; dated?: boolean } = {}) {
  const lock = { here: false };
  const noted: string[] = [];
  const book = createAttributionBook();
  const attribution: ConsumeV2['attribution'] = { note: (id, cause) => { noted.push(id); book.note(id, cause); }, settle: (x) => book.settle(x) };
  const opens = (b: string) => (b[0] === 'c' ? lock.here : b[0] === 'n');
  const q = quiet(box, {
    verdictOf: (b) => (b[0] === 'c' ? (lock.here ? { kind: 'accepted' } : { kind: 'left' }) : (o.dated ? dated : verdict)(b)),
    v2: () => ({ attribution, takesLeft: o.asks ?? (() => lock.here) }), over: () => ({ note: o.note?.() ?? desync(new Set(), [], opens) }),
  });
  return { ...q, lock, noted };
}

test('left: a hundred rounds without the lock move nothing, and the letter arrives in the first round with it', async () => {
  const box = letters('c', 1, 1);
  const q = twoTabs(box);
  const touched: string[] = [];
  for (const k of ['forget', 'attempted'] as const) { const was = q.hb[k] as (...a: unknown[]) => void; q.hb[k] = ((...a: unknown[]) => { touched.push(k); was(...a); }) as never; }
  for (let i = 0; i < 100; i++) {
    const { s } = await q.round();
    assert.deepEqual([s.acked, s.notes, s.held, s.heldUnknownPass ?? 0, s.deadLettered, s.gateRefused, s.gateFaults], [0, 0, 0, 0, 0, {}, {}]);
    assert.equal(pollStatusOf(s), 'checked-waiting', 'never "Caught up." while it is there');
  }
  assert.deepEqual([q.noted, touched, q.r.acked()], [[], [], []]);
  assert.ok(q.told.every((x) => x.n === 0), 'no notice about it');
  q.lock.here = true;
  const got = await q.round();
  assert.deepEqual([got.full, got.s.notes, q.r.acked()], [true, 1, ['c1']]);
  assert.equal((await q.round()).s.notes, 0, 'once');
});

test('left: a letter for another tab costs no full round before the 15 minutes are up; one that comes meanwhile is looked at, once', async () => {
  const box = letters('c', 1, 2);
  const q = twoTabs(box);
  assert.equal((await q.round()).full, true);
  assert.equal(await q.fullIn(10 * 60_000), 0);
  box.push(...letters('c', 3, 3));
  assert.deepEqual([(await q.round()).s.polled, (await q.round()).polls], [1, ['c3']]);
  assert.equal(await q.fullIn(FULL_ROUND_EVERY_MS), 1, 'control: that one still comes');
});

test('left: a question that throws is "no"; the next round is no full one', async () => {
  const q = twoTabs(letters('c', 1, 1), { asks: () => { throw new Error('no lock manager'); } });
  await q.round();
  assert.deepEqual((await q.round()).polls, ['c1']);
});

test('left: with the lock, but nothing left behind, the other letters bring no full round', async () => {
  const q = twoTabs(letters('u', 1, 2), { asks: () => true });
  await q.round();
  assert.equal(await q.fullIn(10 * 60_000), 0);
});

test('left: a chat message behind such a letter arrives in the tab without the lock, and the letter stays', async () => {
  const box = [...letters('c', 1, 1), ...letters('n', 1, 1), ...letters('c', 2, 2)];
  const q = twoTabs(box);
  const { s } = await q.round();
  assert.deepEqual([s.notes, q.r.acked(), ids(box)], [1, ['n1'], ['c1', 'c2']]);
});

test('left: a held letter keeps its own schedule while another tab has the lock', async () => {
  const q = twoTabs(letters('c', 1, 1), { note: () => desync(new Set(['c1']), [], () => q.lock.here) });
  failedOften(q.hb, 'c1', FROM, Date.parse(NOW) - 2 * 3600_000);
  await q.round();
  assert.equal(q.hb.fpOf('c1'), FROM, 'left, and not forgotten');
  q.lock.here = true;
  await q.round();
  assert.equal(q.hb.due('c1', Date.parse(NOW) + q.t.ms + 30 * 60_000), false, 'its next failure is one more, not the first');
});

test('left: a letter that was left has no spare room under the bound of its pass', async () => {
  const box = [...letters('a', 1, N), ...letters('c', 1, 1)];
  let late = false;
  const p = poller(box, { verdictOf: (b) => (b[0] === 'c' ? (late ? { kind: 'policy', reason: 'epoch-window', passId: 'a'.repeat(32) } : { kind: 'left' }) : dated(b)) });
  await p.round();
  assert.equal(box.length, N + 1, 'control: the pass has all it may have, and the letter was left');
  late = true;
  p.t.ms += FULL_ROUND_EVERY_MS + 1;
  await p.round();
  assert.deepEqual(ids(box), ids(letters('a', 1, N)));
});
