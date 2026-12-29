// src/lib/identity/inbox-queue-store.test.ts
// The queue of fetched letters (../sync/inbox-queue.ts) and the page method of the replay store, over the REAL client-store: real settings rows, real AES-GCM, the real transaction. fake-indexeddb.
//   npx tsx --test src/lib/identity/inbox-queue-store.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { commitExtra, gateClaimDeps, getGateClaimStore, getInboxQueue, initSessionKey, issueGatePass, lockSession, passBookForPage, personSetsLeaveRows } from '@/lib/identity/client-store';
import { CLAIM_LEASE_MS, createGateClaimStore, type GateClaimStore } from '@/lib/sync/gate-claim-store';
import { filledState, InboxQueueUnreadable, parseQueueState, queueRowKey, queueStateKey, QUEUE_PAGE_SIZES, type ArrivingLetter, type AppendResult, type InboxQueue, type QueueLimits, type QueueState } from '@/lib/sync/inbox-queue';

const PASS = 'inbox-queue-store-test-passphrase';
const NOW = 100;
const WIDE: QueueLimits = { letters: 100_000, bytes: 1e9, shareLetters: 100_000, shareBytes: 1e9 };
const ANN = 'a1'.repeat(32);
const BOB = 'b2'.repeat(32);
let owners = 0;
const owner = (): string => (++owners).toString(16).padStart(2, '0').repeat(32);
const rnd = (n: number): Uint8Array => crypto.getRandomValues(new Uint8Array(n));
const text = (s: string): Uint8Array => new TextEncoder().encode(s);
const said = (b: Uint8Array): string => new TextDecoder().decode(b);
const bytesOf = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, 'hex'));

type Row = { key: string; value: unknown };
async function idb<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  try {
    return await new Promise<T>((ok, no) => { const tx = db.transaction('settings', mode); const q = run(tx.objectStore('settings')); tx.oncomplete = () => ok(q.result); tx.onabort = () => no(tx.error); });
  } finally { db.close(); }
}
const allRows = (): Promise<Row[]> => idb('readonly', (s) => s.getAll() as IDBRequest<Row[]>);
const under = async (prefix: string): Promise<Row[]> => (await allRows()).filter((r) => r.key.startsWith(prefix));
const marksOf = (o: string) => under(`gc:${o}:`);
const pagesOf = (o: string) => under(`inq:${o}:`);

/** One owner with Ann and Bob in the pass book. */
let unlocked: Promise<unknown> | null = null; // once: every unlock derives the key again. A test that locks unlocks again itself.
async function start(): Promise<{ o: string; q: InboxQueue; s: GateClaimStore; pass: Record<string, string> }> {
  await (unlocked ??= initSessionKey(PASS));
  const o = owner();
  const pass = { [ANN]: (await issueGatePass(o, ANN)).passId, [BOB]: (await issueGatePass(o, BOB)).passId };
  return { o, q: getInboxQueue(o), s: getGateClaimStore(o), pass };
}
type W = Awaited<ReturnType<typeof start>>;
const letter = (w: W, body: string, over: Partial<ArrivingLetter> = {}): ArrivingLetter => {
  const who = over.who ?? ANN;
  return { env: crypto.randomUUID(), who, passId: w.pass[who], at: 1_700_000_000_000, body: text(body), nonce: rnd(16), keepUntilEpoch: NOW + 10, ...over };
};
const add = async (w: W, letters: ArrivingLetter[], over: { q?: InboxQueue; limits?: Partial<QueueLimits>; book?: unknown; nowEpoch?: number } = {}): Promise<AppendResult> =>
  (over.q ?? w.q).append({ letters, nowEpoch: over.nowEpoch ?? NOW, book: 'book' in over ? over.book! : (await passBookForPage(w.o)).row, limits: { ...WIDE, ...over.limits } });
const answersOf = (r: AppendResult): string[] => { assert.equal(r.end, 'done', JSON.stringify(r)); return (r as { answers: string[] }).answers; };
const claimArgs = (l: ArrivingLetter, env = l.env) => ({ passId: bytesOf(l.passId), nonce: l.nonce, env, nowEpoch: NOW, keepUntilEpoch: l.keepUntilEpoch });
const block = (o: string, who: string) => commitExtra((snap) => personSetsLeaveRows(o, who, undefined, snap));

/** A mark store over the same database (= another tab), with something that happens after the page was looked at and before its commit. */
const withBetween = (s: GateClaimStore, between: () => Promise<unknown>, times = 1): Pick<GateClaimStore, 'takePage'> => {
  let left = times;
  return { takePage: (a) => s.takePage({ ...a, write: (free, mark, salt) => a.write(free, async (kept) => { const m = await mark(kept); if (left-- > 0) await between(); return m; }, salt) }) };
};
/** Every put of a row `hit` matches fails as `error`, while `run` runs. */
async function failingPut<T>(hit: (key: string) => boolean, error: Error, run: () => Promise<T>): Promise<{ out: T | Error; hits: number }> {
  const real = IDBObjectStore.prototype.put;
  let hits = 0;
  IDBObjectStore.prototype.put = function put(this: IDBObjectStore, value: unknown, key?: IDBValidKey) {
    if (hit((value as Row).key)) { hits++; throw error; }
    return key === undefined ? real.call(this, value) : real.call(this, value, key);
  };
  try {
    return { out: await run().catch((e: Error) => e), hits };
  } finally { IDBObjectStore.prototype.put = real; }
}

test('Q1 a page is saved whole: the letters come back byte for byte, each has a mark that says "seen", and the same page again is all repeats and writes nothing', async () => {
  const w = await start();
  const page = [letter(w, 'one'), letter(w, 'two', { who: BOB }), letter(w, 'z\u00fc \u{1F989} "quoted" \\')];
  const r = await add(w, page);
  assert.deepEqual(r, { end: 'done', answers: ['saved', 'saved', 'saved'], number: 1 });
  const back = (await w.q.page(1))!;
  assert.deepEqual(back.map((l) => [l.env, l.who, l.passId, l.at, said(l.body)]), page.map((l) => [l.env, l.who, l.passId, l.at, said(l.body)]));
  for (const l of page) assert.equal(await w.s.claim(claimArgs(l, 'another-envelope')), 'duplicate', 'the old road sees it as taken');
  const before = JSON.stringify(await allRows());
  assert.deepEqual(await add(w, page), { end: 'done', answers: ['repeat', 'repeat', 'repeat'], number: null });
  assert.equal(JSON.stringify(await allRows()), before);
  assert.deepEqual((await w.q.state()).by.map(([who, n]) => [who, n]), [[ANN, 2], [BOB, 1]]);
});

test('Q2 (T6) a mark without its letter can\'t happen: when the page row, the state row or any mark fails to write, NOTHING is written, and the next try saves everything', async () => {
  for (const which of ['page', 'state', 'last mark']) {
    const w = await start();
    await add(w, [letter(w, 'first')]); // the salt and the state are there
    const before = JSON.stringify(await allRows());
    let marks = 0;
    const hit = (key: string): boolean => (which === 'page' ? key.startsWith('inq:') : which === 'state' ? key.startsWith('inq_state:') : key.startsWith('gc:') && ++marks === 3);
    const page = [letter(w, 'a'), letter(w, 'b'), letter(w, 'c')];
    const { out, hits } = await failingPut(hit, new Error('planted write fault'), () => add(w, page));
    assert.ok(hits > 0, `${which}: the fault was reached`);
    assert.match(String(out), /planted write fault/, which);
    assert.equal(JSON.stringify(await allRows()), before, `${which}: nothing at all was written`);
    assert.deepEqual(answersOf(await add(w, page)), ['saved', 'saved', 'saved'], `${which}: and nothing looks like a repeat`);
  }
});

test('Q3 (B1) a full disk is "full", not a fault: nothing is written, no letter may be deleted, and the letters are saved once there is room', async () => {
  const w = await start();
  await add(w, [letter(w, 'first')]);
  const before = JSON.stringify(await allRows());
  const page = [letter(w, 'a'), letter(w, 'b')];
  const { out, hits } = await failingPut((k) => k.startsWith('inq:'), new DOMException('no room', 'QuotaExceededError') as unknown as Error, () => add(w, page));
  assert.ok(hits > 0);
  assert.deepEqual(out, { end: 'full', why: 'disk' });
  assert.equal(JSON.stringify(await allRows()), before);
  assert.deepEqual(answersOf(await add(w, page)), ['saved', 'saved']);
});

test('Q4 (T6b) a mark that is already there gets the answer claim() gives, for every state it can be in, in one page', async () => {
  const w = await start();
  let ms = 5_000_000;
  const tab = createGateClaimStore({ ...gateClaimDeps(w.o), now: () => ms });
  const [done, sameEnv, otherEnv, expired, fresh, running] = ['done', 'same', 'other', 'expired', 'fresh', 'running'].map((b) => letter(w, b));
  await tab.claim(claimArgs(done)); await tab.settle(claimArgs(done));
  await tab.claim(claimArgs(sameEnv));
  await tab.claim(claimArgs(otherEnv, 'the-envelope-that-took-it'));
  await tab.claim({ ...claimArgs(expired), nowEpoch: NOW - 5, keepUntilEpoch: NOW }); await tab.settle(claimArgs(expired)); // until = now: past
  ms += CLAIM_LEASE_MS + 1;
  await tab.claim(claimArgs(running, 'another-tab-is-applying-this'));
  const page = [done, sameEnv, otherEnv, expired, fresh, running];
  const r = await add(w, page, { q: getInboxQueue(w.o, tab) });
  assert.deepEqual(answersOf(r), ['repeat', 'saved', 'repeat', 'saved', 'saved', 'busy']);
  assert.deepEqual((await w.q.page(1))!.map((l) => said(l.body)), ['same', 'expired', 'fresh']);
  ms += CLAIM_LEASE_MS + 1;
  for (const l of [sameEnv, expired, fresh]) assert.equal(await tab.claim(claimArgs(l)), 'duplicate', 'saved = done, whatever was there, for its own envelope too');
  assert.equal(await tab.claim(claimArgs(running, 'another-tab-is-applying-this')), 'won', 'the running one was left alone');
});

test('Q5 a letter that comes twice in one page is saved once', async () => {
  const w = await start();
  const l = letter(w, 'once');
  assert.deepEqual(answersOf(await add(w, [l, { ...l, env: 'the-same-letter-in-another-envelope' }])), ['saved', 'repeat']);
  assert.equal((await w.q.page(1))!.length, 1);
});

test('Q6 a mark that doesn\'t open holds back its own letter and not the page; tidy frees it', async () => {
  const w = await start();
  const [bad, good] = [letter(w, 'bad'), letter(w, 'good')];
  await w.s.claim(claimArgs(bad));
  const [mark] = await marksOf(w.o);
  await idb('readwrite', (s) => s.put({ key: mark.key, value: '{"iv":"AAAA","ciphertext":"AAAA"}' }));
  assert.deepEqual(answersOf(await add(w, [bad, good])), ['busy', 'saved']);
  await w.s.tidy({ nowEpoch: NOW, passIds: async () => Object.values(w.pass), pause: async () => {} });
  assert.deepEqual(answersOf(await add(w, [bad])), ['saved']);
});

test('Q7 a Block that lands between the check and the commit wins, in this tab and in another: the page is not written, no mark either, and it must be checked again', async () => {
  for (const where of ['this tab', 'another tab']) {
    const w = await start();
    await add(w, [letter(w, 'before')]);
    const store = where === 'this tab' ? w.s : createGateClaimStore(gateClaimDeps(w.o));
    let blocked: boolean | null = null;
    const q = getInboxQueue(w.o, withBetween(store, async () => { blocked = await block(w.o, ANN); }));
    const marks = (await marksOf(w.o)).length;
    assert.deepEqual(await add(w, [letter(w, 'from the blocked person'), letter(w, 'from Bob', { who: BOB })], { q }), { end: 'judge-again' }, where);
    assert.equal(blocked, true, `${where}: the Block itself went through`);
    assert.equal((await marksOf(w.o)).length, marks);
    assert.equal((await pagesOf(w.o)).length, 1);
    const { passes } = await passBookForPage(w.o);
    assert.deepEqual(passes.map((p) => p.peer), [BOB], 'and the new check no longer knows the person');
  }
});

test('Q8 a Block BEFORE the commit began, with the page still holding the old pass book row, is caught too', async () => {
  const w = await start();
  const { row } = await passBookForPage(w.o);
  await block(w.o, ANN);
  assert.deepEqual(await add(w, [letter(w, 'x')], { book: row }), { end: 'judge-again' });
  assert.equal((await pagesOf(w.o)).length + (await marksOf(w.o)).length, 0);
});

test('Q9 (T16) two tabs with the same page at the same time: every letter is saved exactly once', async () => {
  const w = await start();
  const other = getInboxQueue(w.o, createGateClaimStore(gateClaimDeps(w.o)));
  const page = Array.from({ length: 12 }, (_, i) => letter(w, `n${i}`));
  const [a, b] = (await Promise.all([add(w, page), add(w, page, { q: other })])).map(answersOf);
  for (let i = 0; i < page.length; i++) assert.deepEqual([a[i], b[i]].sort(), ['repeat', 'saved'], `letter ${i}`);
  const { rows } = await w.q.state();
  const saved = (await Promise.all(rows.map((r) => w.q.page(r.number)))).flatMap((p) => p!.map((l) => said(l.body)));
  assert.deepEqual(saved.sort(), page.map((l) => said(l.body)).sort());
});

test('Q10 another tab was faster for ONE letter: that one is a repeat, the others are saved in the same go', async () => {
  const w = await start();
  const page = [letter(w, 'a'), letter(w, 'b'), letter(w, 'c')];
  const tab = createGateClaimStore(gateClaimDeps(w.o));
  const q = getInboxQueue(w.o, withBetween(w.s, async () => { await tab.claim(claimArgs(page[1])); await tab.settle(claimArgs(page[1])); }));
  assert.deepEqual(answersOf(await add(w, page, { q })), ['saved', 'repeat', 'saved']);
  assert.deepEqual((await w.q.page(1))!.map((l) => said(l.body)), ['a', 'c']);
});

test('Q11 two different pages at the same time each get their own number, and the totals hold both', async () => {
  const w = await start();
  const other = getInboxQueue(w.o, createGateClaimStore(gateClaimDeps(w.o)));
  const [a, b] = await Promise.all([add(w, [letter(w, 'a'), letter(w, 'a2')]), add(w, [letter(w, 'b', { who: BOB })], { q: other })]);
  assert.deepEqual([(a as { number: number }).number, (b as { number: number }).number].sort(), [1, 2]);
  const st = await w.q.state();
  assert.equal(st.next, 3);
  assert.deepEqual(st.by.map(([who, n]) => [who, n]).sort(), [[ANN, 2], [BOB, 1]]);
});

test('Q12 a salt that was replaced under the page is a fault: nothing is written, and the next try saves', async () => {
  const w = await start();
  await add(w, [letter(w, 'first')]);
  const [salt] = await under(`gc_salt:${w.o}`);
  const q = getInboxQueue(w.o, withBetween(w.s, () => idb('readwrite', (s) => s.put({ ...salt, value: `${salt.value as string} ` }))));
  const l = letter(w, 'x');
  await assert.rejects(add(w, [l], { q }), /the replay salt changed/);
  assert.equal((await pagesOf(w.o)).length, 1);
  assert.deepEqual(answersOf(await add(w, [l])), ['saved']);
});

test('Q13 (B2, T13) the session ends between the sealing and the commit, and even when it is open again by then: nothing is written', async () => {
  for (const again of [false, true]) {
    const w = await start();
    await add(w, [letter(w, 'first')]);
    const before = JSON.stringify(await allRows());
    const book = (await passBookForPage(w.o)).row;
    const q = getInboxQueue(w.o, withBetween(w.s, async () => { lockSession(); if (again) await initSessionKey(PASS); }));
    await assert.rejects(add(w, [letter(w, 'x')], { q, book }), /locked/i, `unlocked again: ${again}`);
    assert.equal(JSON.stringify(await allRows()), before);
    if (!again) await assert.rejects(w.q.state(), /locked/i, 'and a locked queue can\'t be read');
    await initSessionKey(PASS);
    assert.equal(said((await w.q.page(1))![0].body), 'first', 'what was saved is there after the unlock');
  }
});

test('Q26 a page whose rows were sealed in two sessions is not written, though the newer session is open', async () => {
  const w = await start();
  await add(w, [letter(w, 'first')]);
  const before = JSON.stringify(await allRows());
  const book = (await passBookForPage(w.o)).row;
  // the page and the state are sealed at once; the marks only after a lock and a new unlock
  const q = getInboxQueue(w.o, { takePage: (a) => w.s.takePage({ ...a, write: (free, mark, salt) => a.write(free, async (kept) => { await new Promise((r) => setTimeout(r, 50)); lockSession(); await initSessionKey(PASS); return mark(kept); }, salt) }) });
  await assert.rejects(add(w, [letter(w, 'x')], { q, book }), /not sealed in one session/);
  assert.equal(JSON.stringify(await allRows()), before);
});

test('Q27 only a letter that is free can be marked: a write that asks for the mark of a repeat, or for one twice, is refused', async () => {
  const w = await start();
  const [seen, free] = [letter(w, 'seen'), letter(w, 'free')];
  await add(w, [seen]);
  const ask = (kept: number[]) => w.s.takePage({ letters: [seen, free].map((l) => ({ passId: bytesOf(l.passId), nonce: l.nonce, env: l.env, keepUntilEpoch: l.keepUntilEpoch })), nowEpoch: NOW, write: async (f, mark) => { assert.deepEqual(f, [1]); await mark(kept); return { end: 'stop' }; } });
  await assert.rejects(ask([0]), /only mark letters that are free/);
  await assert.rejects(ask([1, 1]), /only mark letters that are free/);
  assert.equal(await ask([1]), null, 'control');
});

test('Q14 the ceiling, in letters and in bytes: a page over it is not written at all and leaves no mark; at the ceiling it still goes in', async () => {
  const w = await start();
  await add(w, [letter(w, 'a'), letter(w, 'b')]);
  const page = [letter(w, 'c'), letter(w, 'd')];
  const small = QUEUE_PAGE_SIZES[0];
  const before = JSON.stringify(await allRows());
  assert.deepEqual(await add(w, page, { limits: { letters: 3 } }), { end: 'full', why: 'ceiling' });
  assert.deepEqual(await add(w, page, { limits: { bytes: 2 * small - 1 } }), { end: 'full', why: 'ceiling' });
  assert.equal(JSON.stringify(await allRows()), before);
  assert.deepEqual(answersOf(await add(w, page, { limits: { letters: 4, bytes: 2 * small } })), ['saved', 'saved']);
});

test('Q15 the share of one sender, in letters and in bytes: the rest of theirs stays at the mailbox WITHOUT a mark, the others\' letters go in, and theirs go in once there is room', async () => {
  const w = await start();
  await add(w, [letter(w, 'a1')]);
  const [a2, a3, b1] = [letter(w, 'a2'), letter(w, 'a3'), letter(w, 'b1', { who: BOB })];
  assert.deepEqual(answersOf(await add(w, [a2, a3, b1], { limits: { shareLetters: 2 } })), ['saved', 'share', 'saved'], 'what already waits counts');
  assert.equal((await marksOf(w.o)).length, 3, 'no mark for the letter that stayed');
  assert.deepEqual(await add(w, [a3], { limits: { shareLetters: 2 } }), { end: 'done', answers: ['share'], number: null });
  const big = letter(w, 'x'.repeat(5000));
  assert.deepEqual(answersOf(await add(w, [big, a3], { limits: { shareBytes: 2000 } })), ['share', 'saved'], 'by bytes: the big one stays, a small one still fits');
  assert.deepEqual(answersOf(await add(w, [big])), ['saved']);
});

test('Q16 a page larger than a row: what doesn\'t fit stays, without a mark', async () => {
  const w = await start();
  const third = 'y'.repeat(450 * 1024);
  const page = [letter(w, third), letter(w, third), letter(w, third), letter(w, 'small')];
  assert.deepEqual(answersOf(await add(w, page)), ['saved', 'saved', 'no-room', 'saved']);
  assert.equal((await marksOf(w.o)).length, 3);
  assert.deepEqual(answersOf(await add(w, [page[2]])), ['saved']);
});

test('Q17 a full page as the relay hands it out, 48 letters and 768 KiB of bodies, fits into one row', async () => {
  const w = await start();
  const page = Array.from({ length: 48 }, () => letter(w, 'q'.repeat(16 * 1024)));
  assert.deepEqual([...new Set(answersOf(await add(w, page)))], ['saved']);
  assert.ok((await w.q.state()).rows[0].bytes <= QUEUE_PAGE_SIZES[QUEUE_PAGE_SIZES.length - 1]);
});

test('Q18 the mark store\'s own limits hold for a page: a pass with its share gets "pass-full" while others go in, a full store gets "store-full", and expired marks make room first', async () => {
  const w = await start();
  const tab = createGateClaimStore({ ...gateClaimDeps(w.o), cap: 20 }); // pressure from 10 rows, share 2
  const q = getInboxQueue(w.o, tab);
  await tab.tidy({ nowEpoch: NOW, passIds: async () => Object.values(w.pass), pause: async () => {} });
  assert.deepEqual(answersOf(await add(w, Array.from({ length: 11 }, () => letter(w, 'a')), { q })), [...Array(10).fill('saved'), 'pass-full'], 'counted inside the page too');
  assert.deepEqual(answersOf(await add(w, [letter(w, 'one more')], { q })), ['pass-full'], 'and the page counts for the next one');
  assert.deepEqual(answersOf(await add(w, Array.from({ length: 3 }, () => letter(w, 'b', { who: BOB })), { q })), ['saved', 'saved', 'pass-full']);
  const w2 = await start();
  const full = createGateClaimStore({ ...gateClaimDeps(w2.o), cap: 3 }); // never tidied: nobody is held to a share
  const q2 = getInboxQueue(w2.o, full);
  const four = Array.from({ length: 4 }, (_, i) => letter(w2, `n${i}`));
  assert.deepEqual(answersOf(await add(w2, four, { q: q2 })), ['saved', 'saved', 'saved', 'store-full']);
  const later = { ...four[3], keepUntilEpoch: NOW + 30 };
  assert.deepEqual(answersOf(await add(w2, [later], { q: q2, nowEpoch: NOW + 10 })), ['saved'], 'the three have expired and make room');
});

test('Q19 what a locked disk shows: the owner and a number, in a few sizes; no sender, no text, no kind', async () => {
  const w = await start();
  await add(w, [letter(w, 'a secret line', { env: 'envelope-id-to-look-for' })]);
  await add(w, [letter(w, 'a much longer secret line '.repeat(40))]);
  const rows = [...(await pagesOf(w.o)), ...(await under(queueStateKey(w.o)))];
  assert.deepEqual(rows.map((r) => r.key), [queueRowKey(w.o, 1), queueRowKey(w.o, 2), queueStateKey(w.o)]);
  assert.equal((rows[0].value as string).length, (rows[1].value as string).length, 'a short and a longer page have the same length');
  const dump = JSON.stringify(rows);
  for (const needle of [ANN, w.pass[ANN], 'envelope-id-to-look-for', 'secret', 'page']) assert.ok(!dump.includes(needle), needle);
  assert.ok(dump.includes(w.o), 'control: the search finds what is there');
});

test('Q20 (B4) a row put in another place doesn\'t open: another number, another owner, the state as a page', async () => {
  const w = await start();
  const w2 = await start();
  await add(w, [letter(w, 'x')]);
  await add(w2, [letter(w2, 'y')]);
  const [page] = await pagesOf(w.o);
  const [state] = await under(queueStateKey(w.o));
  for (const [key, value] of [[queueRowKey(w.o, 7), page.value], [queueRowKey(w2.o, 7), page.value], [queueRowKey(w.o, 8), state.value]] as const) await idb('readwrite', (s) => s.put({ key, value }));
  await assert.rejects(w.q.page(7), InboxQueueUnreadable);
  await assert.rejects(w2.q.page(7), InboxQueueUnreadable);
  await assert.rejects(w.q.page(8), InboxQueueUnreadable);
  assert.equal(said((await w.q.page(1))![0].body), 'x', 'control');
  assert.equal(await w.q.page(99), null, 'no row is not an unreadable one');
});

test('Q21 a state that is damaged, or gone while rows are there, stops the queue: nothing is written, nothing is deleted, no number is used again', async () => {
  for (const how of ['damaged', 'gone']) {
    const w = await start();
    await add(w, [letter(w, 'x')]);
    if (how === 'gone') await idb('readwrite', (s) => s.delete(queueStateKey(w.o)) as unknown as IDBRequest<undefined>);
    else await idb('readwrite', (s) => s.put({ key: queueStateKey(w.o), value: '{"iv":"AAAA","ciphertext":"AAAA"}' }));
    const before = JSON.stringify(await allRows());
    await assert.rejects(add(w, [letter(w, 'y')]), InboxQueueUnreadable, how);
    await assert.rejects(w.q.state(), InboxQueueUnreadable, how);
    assert.equal(JSON.stringify(await allRows()), before, how);
  }
});

test('Q22 a page nobody may save, an empty one, and arguments that are not whole', async () => {
  const w = await start();
  assert.deepEqual(await add(w, []), { end: 'done', answers: [], number: null });
  const l = letter(w, 'x');
  await assert.rejects(add(w, [l], { limits: { letters: 0 } }), /four limits/);
  await assert.rejects(add(w, [l], { book: undefined }), /pass book row/);
  await assert.rejects(add(w, [{ ...l, who: 'Ann' }]), /its sender/);
  await assert.rejects(add(w, [{ ...l, passId: 'zz' }]), /id of its pass/);
  await assert.rejects(add(w, [{ ...l, nonce: rnd(15) }]), /nonce must be exactly/);
  await assert.rejects(add(w, [{ ...l, keepUntilEpoch: NOW }]), /keep-until/);
  assert.equal((await marksOf(w.o)).length + (await pagesOf(w.o)).length, 0);
});

test('Q28 a locked disk doesn\'t show how many people wrote: the state row has one length with 1 sender waiting and with 41', async () => {
  const w = await start();
  const who = (i: number): string => (0x1000 + i).toString(16).repeat(16);
  for (let i = 0; i < 40; i++) w.pass[who(i)] = (await issueGatePass(w.o, who(i))).passId;
  const length = async (): Promise<number> => ((await under(queueStateKey(w.o)))[0].value as string).length;
  await add(w, [letter(w, 'a')]);
  const one = await length();
  await add(w, Array.from({ length: 40 }, (_, i) => letter(w, 'b', { who: who(i) })));
  assert.equal((await w.q.state()).by.length, 41);
  assert.equal(await length(), one);
});

test('Q29 the state row is filled up to a few sizes, above the last one to whole multiples of it', () => {
  const size = (n: number): number => { const by = Array.from({ length: n }, (_, i): [string, number, number] => [i.toString(16).padStart(64, '0'), 1, 1000]); return JSON.stringify(filledState({ next: 2, rows: [{ number: 1, kind: 'page', letters: n, bytes: 16384 }], by })).length; };
  assert.deepEqual([1, 180, 300, 2000, 9000, 15_000].map(size), [16, 16, 64, 256, 1024, 2048].map((k) => k * 1024));
});

test('Q30 no limit can stop the mailbox for good: an EMPTY queue takes one page over the ceiling, by letters and by bytes, and the next page waits', async () => {
  for (const limits of [{ letters: 3 }, { bytes: 1 }]) {
    const w = await start();
    const five = () => Array.from({ length: 5 }, () => letter(w, 'a'));
    assert.deepEqual(answersOf(await add(w, five(), { limits })), Array(5).fill('saved'));
    assert.deepEqual(await add(w, five(), { limits }), { end: 'full', why: 'ceiling' });
  }
});

test('Q31 a sender with NOTHING waiting gets ONE letter in though it is over their share; the second stays', async () => {
  const w = await start();
  assert.deepEqual(answersOf(await add(w, [letter(w, 'x'.repeat(5000)), letter(w, 'x'.repeat(5000)), letter(w, 'y'.repeat(5000), { who: BOB })], { limits: { shareBytes: 2000 } })), ['saved', 'share', 'saved']);
});

test('Q32 a disk that turns out full at the END (the transaction aborts, no write failed) is "full" too, and nothing is written', async () => {
  const w = await start();
  await add(w, [letter(w, 'first')]);
  const before = JSON.stringify(await allRows());
  const book = (await passBookForPage(w.o)).row;
  const real = IDBDatabase.prototype.transaction;
  let hits = 0;
  IDBDatabase.prototype.transaction = function transaction(this: IDBDatabase, ...a: Parameters<typeof real>) {
    const tx = real.apply(this, a);
    if (a[1] !== 'readwrite' || a[2]?.durability !== 'strict') return tx;
    const storeOf = tx.objectStore.bind(tx);
    let puts = 0;
    tx.objectStore = (name: string) => {
      const s = storeOf(name);
      const put = s.put.bind(s);
      s.put = (v: unknown) => {
        const q = put(v);
        if (++puts === 1) q.addEventListener('success', () => { hits++; Object.defineProperty(tx, 'error', { value: new DOMException('no room', 'QuotaExceededError') }); tx.abort(); }); // the other writes are still open: they report AbortError first
        return q;
      };
      return s;
    };
    return tx;
  };
  let r: unknown;
  try { r = await add(w, [letter(w, 'a'), letter(w, 'b')], { book }).catch((e: Error) => e); } finally { IDBDatabase.prototype.transaction = real; }
  assert.ok(hits > 0, 'the abort was reached');
  assert.deepEqual(r, { end: 'full', why: 'disk' });
  assert.equal(JSON.stringify(await allRows()), before);
});

test('Q23 the reader of the state refuses anything that doesn\'t add up', () => {
  const good: QueueState = { next: 4, rows: [{ number: 1, kind: 'page', letters: 2, bytes: 16384 }, { number: 3, kind: 'page', letters: 1, bytes: 16384 }], by: [[ANN, 2, 300], [BOB, 1, 100]] };
  assert.deepEqual(parseQueueState(JSON.parse(JSON.stringify(good))), good);
  const bad = (f: (x: QueueState) => void): void => { const x = JSON.parse(JSON.stringify(good)) as QueueState; f(x); assert.equal(parseQueueState(x), null, JSON.stringify(x)); };
  bad((x) => { x.next = 3; });
  bad((x) => { x.rows.reverse(); });
  bad((x) => { x.rows[1].number = 1; });
  bad((x) => { x.rows[0].letters = 3; });
  bad((x) => { x.by[1][0] = ANN; });
  bad((x) => { x.by[1][0] = '__proto__'; });
  bad((x) => { x.by[1][1] = 0; });
  bad((x) => { (x.rows[0] as { kind: string }).kind = 'other'; });
  bad((x) => { (x as unknown as Record<string, unknown>).more = 1; });
});

test('Q24 the page asks for its data to be on disk before the mailbox may be told to delete anything', async () => {
  const w = await start();
  const real = IDBDatabase.prototype.transaction;
  const seen: Array<string | undefined> = [];
  IDBDatabase.prototype.transaction = function transaction(this: IDBDatabase, ...a: Parameters<typeof real>) { if (a[1] === 'readwrite') seen.push(a[2]?.durability); return real.apply(this, a); };
  try {
    await add(w, [letter(w, 'x')]);
  } finally { IDBDatabase.prototype.transaction = real; }
  assert.equal(seen.at(-1), 'strict');
});
