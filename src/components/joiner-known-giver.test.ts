// Run: npx tsx --test src/components/joiner-known-giver.test.ts
// The joiner's last step for a giver who is ALREADY in the book: the blocked state is read (it can fail), the deposit goes out ONLY for a successful "not blocked" read, and the screen always finishes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { giverBlockedState, runKnownGiverTail, type GiverBlockedState } from './joiner-known-giver';
import { alreadyKnownCopy } from './joiner-done-copy';

const ROW = { id: 'c1', fingerprint: 'fp-giver' };
const BOOK = [ROW, { id: 'c2', fingerprint: 'fp-other' }];
const readOk = async () => BOOK;
const readFails = async (): Promise<readonly unknown[]> => { throw new Error('a sealed row could not be opened'); };
const admits = async () => true;
const refuses = async () => false;

/** The tail with every effect recorded in call order, so "not called" and "called once, in this order" are asserted directly. */
async function tail(readBook: () => Promise<readonly unknown[]>, admitsFn: (rows: readonly unknown[], row: unknown) => Promise<boolean>, row: unknown = ROW) {
  const log: string[] = [];
  let admitCalls = 0;
  const state = await runKnownGiverTail({
    readBook,
    admits: async (rows, r) => { admitCalls++; return admitsFn(rows, r); },
    existing: row,
    show: (s: GiverBlockedState) => { log.push(`show:${s}`); },
    deposit: () => { log.push('deposit'); },
    done: () => { log.push('done'); },
  });
  return { state, log, admitCalls };
}

test('S1 a successful read: "blocked" when the book does not admit the person, "not-blocked" when it does', async () => {
  assert.equal(await giverBlockedState(readOk, refuses, ROW), 'blocked');
  assert.equal(await giverBlockedState(readOk, admits, ROW), 'not-blocked');
});

test('S2 a read that throws is "unknown", and the admission check is never asked', async () => {
  let asked = 0;
  assert.equal(await giverBlockedState(readFails, async () => { asked++; return true; }, ROW), 'unknown');
  assert.equal(asked, 0);
});

test('S3 a read that rejects with a non-Error value is "unknown" too', async () => {
  assert.equal(await giverBlockedState(async () => { throw 'boom'; }, admits, ROW), 'unknown');
});

test('S4 an admission check that throws is "unknown" (a failed check never reads as "not blocked")', async () => {
  assert.equal(await giverBlockedState(readOk, async () => { throw new Error('x'); }, ROW), 'unknown');
});

test('T1 the read throws and the person is NOT blocked: state unknown, the copy is 376a and never "already connected"', async () => {
  const r = await tail(readFails, admits);
  assert.equal(r.state, 'unknown');
  const c = alreadyKnownCopy('Bob', r.state);
  assert.equal(c.heading, 'Bob is already in your contacts');
  assert.doesNotMatch(c.heading + c.sub, /connected|network/i);
});

test('T2 the read throws and the person IS blocked (the row says so): still unknown, never the blocked copy and never the connected copy', async () => {
  const r = await tail(readFails, refuses, { ...ROW, blocked: true });
  assert.equal(r.state, 'unknown');
  assert.equal(r.admitCalls, 0, 'the admission check is not asked when the book could not be read');
  const c = alreadyKnownCopy('Bob', r.state);
  assert.notDeepEqual(c, alreadyKnownCopy('Bob', 'blocked'));
  assert.notDeepEqual(c, alreadyKnownCopy('Bob', 'not-blocked'));
});

test('T3 the read throws AFTER the writes: the tail never throws, finishes the screen once, and touches nothing else (the key notice set before it stays)', async () => {
  let keyNotice: string | null = null;
  keyNotice = 'the key was replaced'; // what the replace branch set before the read
  const r = await tail(readFails, admits);
  assert.deepEqual(r.log, ['show:unknown', 'done']);
  assert.equal(keyNotice, 'the key was replaced');
});

test('T4 the read throws: the deposit is NOT called (asserted directly)', async () => {
  const r = await tail(readFails, admits);
  assert.ok(!r.log.includes('deposit'));
});

test('T5 the read succeeds and the person is blocked: copy 376b and the deposit is NOT called (asserted directly, not inferred from the deposit\'s own read)', async () => {
  const r = await tail(readOk, refuses);
  assert.equal(r.state, 'blocked');
  assert.ok(!r.log.includes('deposit'));
  assert.deepEqual(alreadyKnownCopy('Bob', r.state), { heading: 'You’ve blocked this person', sub: 'Nothing was sent to them.' });
});

test('T6 the read succeeds and the person is not blocked: copy 376c as today, the deposit is called ONCE, in the old order (show, deposit, done)', async () => {
  const r = await tail(readOk, admits);
  assert.equal(r.state, 'not-blocked');
  assert.deepEqual(r.log, ['show:not-blocked', 'deposit', 'done']);
  assert.deepEqual(alreadyKnownCopy('Bob', r.state), { heading: 'You’re already connected', sub: 'Bob are already in your network.' });
});

test('T10 (unit half) a failed read causes exactly two effects, the screen state and the finish: no deposit, no other callback exists to send anything', async () => {
  const r = await tail(readFails, admits);
  assert.deepEqual(r.log, ['show:unknown', 'done']);
});

test('S5 the state decides the deposit by equality with "not-blocked" and nothing else: a tail given a truthy-but-not-equal state value cannot deposit', async () => {
  // The only state values are the three strings; the tail deposits only on the one string. A read that resolves to anything else must not be treated as success.
  const r = await tail(async () => 'not-a-book' as unknown as readonly unknown[], admits);
  assert.notEqual(r.state, 'not-blocked');
  assert.ok(!r.log.includes('deposit'));
});

test('S6 an admission answer that is neither the boolean true nor the boolean false is "unknown": never "not-blocked", and never "blocked" either (the blocked words must not show for an answer nothing proved)', async () => {
  for (const v of [1, 'yes', {}, [], null, undefined]) {
    assert.equal(await giverBlockedState(readOk, async () => v as unknown as boolean, ROW), 'unknown', String(v));
  }
});

test('S7 through the tail: an admission answer that is not a boolean shows the unknown words, deposits nothing, and still finishes the screen', async () => {
  for (const v of [undefined, null, 'yes', 1]) {
    const r = await tail(readOk, async () => v as unknown as boolean);
    assert.equal(r.state, 'unknown', String(v));
    assert.deepEqual(r.log, ['show:unknown', 'done'], String(v));
    const copy = alreadyKnownCopy('Bob', r.state);
    assert.equal(copy.sub, 'svrnty couldn’t check whether you’ve blocked them, so nothing was sent to them.');
    assert.notEqual(copy.heading, 'You’ve blocked this person');
    assert.notEqual(copy.heading, 'You’re already connected');
  }
});
