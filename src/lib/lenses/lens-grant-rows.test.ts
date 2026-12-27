// src/lib/lenses/lens-grant-rows.test.ts
// One recipient's CONFIRMED lens change as rows in a commit that writes other rows too (the joiner's Accept: contact + set + lens in ONE
// transaction; plan v9 M1j-b). The real client-store against fake-indexeddb (a test double: real-browser behaviour
// is not covered here).
// Run: npx tsx --test src/lib/lenses/lens-grant-rows.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { OwnerCardBag } from '../../components/identity/owner-card';
import { initSessionKey, lockSession, commitExtra, readLensGrantBook, writeLensGrantBook, updateOwnerDataRow } from '@/lib/identity/client-store';
import { parseOwnerCard } from '../../components/identity/owner-card';
import { loadLensGrants, lensForRecipient, lensSentKeys, recordLensKeys, saveLensGrants, serializeLensGrantBook, setRecipientLens, type LensGrantBook } from './lens-grants';
import { LensConfirmStale, planLensReassign } from './lens-plan';
import { DefaultLensChanged, lensGrantMoreRows } from './lens-grant-rows';

const PASS = 'lens-grant-rows-test-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}dd`.repeat(16);
const FP = 'b'.repeat(64);
const bag: OwnerCardBag = {
  methods: [
    { id: 'm-email', kind: 'email', value: 'me@work.example' },
    { id: 'm-signal', kind: 'signal', value: '@me' },
    { id: 'm-insta', kind: 'instagram', value: '@me.off' },
  ],
  lenses: [
    { id: 'lens-everyone', name: 'Everyone', methodIds: ['m-email'] },
    { id: 'lens-close', name: 'Close', methodIds: ['m-email', 'm-signal', 'm-insta'] },
  ],
  defaultLensId: 'lens-everyone',
};
const EMPTY: LensGrantBook = { v: 1, grants: {}, inSeq: {} };
const storeCard = (o: string, card: OwnerCardBag): Promise<boolean> => updateOwnerDataRow(o, 'owner-card', parseOwnerCard, () => true)(() => ({ write: card, result: true }));

test('LR1 a new person, no book yet: the confirmed lens and exactly the confirmed methods land, and the store reads them back', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-close');
  assert.equal(plan.added.length, 3, 'fixture: every method of the lens widens for someone never sent anything');
  assert.equal(await commitExtra(lensGrantMoreRows(o, bag, plan)), true);
  const book = await loadLensGrants(o);
  assert.equal(book.unreadable, undefined);
  assert.equal(lensForRecipient(book, FP), 'lens-close');
  assert.deepEqual([...lensSentKeys(book, FP)].sort(), ['m-email', 'm-insta', 'm-signal']);
});

test('LR2 the book changed after the warnings were shown, so a DIFFERENT set would widen: LensConfirmStale, and the stored book is exactly as it was', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const shown = planLensReassign(bag, EMPTY, FP, 'lens-everyone'); // the owner confirmed: m-email widens
  // meanwhile (another tab) this person is moved to Close and given all three
  await saveLensGrants(o, recordLensKeys(setRecipientLens(EMPTY, FP, 'lens-close'), FP, ['m-email', 'm-signal', 'm-insta']));
  const before = await readLensGrantBook(o);
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, shown)), (e: unknown) => e instanceof LensConfirmStale);
  assert.equal(await readLensGrantBook(o), before, 'nothing was written');
});

test('LR3 a lens write lands between the read and the commit: the row pin refuses the commit (false), and the other write survives untouched', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-close');
  const other = serializeLensGrantBook(setRecipientLens(EMPTY, 'c'.repeat(64), 'lens-everyone'));
  const ok = await commitExtra(async () => {
    const rows = await lensGrantMoreRows(o, bag, plan)();
    await writeLensGrantBook(o, other); // lands after our read, before our commit
    return rows;
  });
  assert.equal(ok, false, 'the commit is refused (the caller retries and plans again)');
  assert.equal(await readLensGrantBook(o), other, 'the other write is not lost');
});

test('LR4 an UNREADABLE book (present, not a v1 book) is never written over (R2a): the build throws and the bytes stay', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  await writeLensGrantBook(o, '[]'); // parses, but is not a book
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-close');
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, plan)), /unreadable/);
  assert.equal(await readLensGrantBook(o), '[]');
});

test('LR5 locked: the build throws, nothing is written', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-close');
  lockSession();
  await assert.rejects(() => lensGrantMoreRows(o, bag, plan)(), /locked/i);
  await initSessionKey(PASS);
  assert.equal(await readLensGrantBook(o), null);
});

test('LR6 someone already given everything, moved to a NARROWER lens: the lens changes, nothing new is recorded as sent (R6: they keep what they have)', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const given = recordLensKeys(setRecipientLens(EMPTY, FP, 'lens-close'), FP, ['m-email', 'm-signal', 'm-insta']);
  await saveLensGrants(o, given);
  const plan = planLensReassign(bag, given, FP, 'lens-everyone');
  assert.equal(plan.added.length, 0);
  assert.equal(await commitExtra(lensGrantMoreRows(o, bag, plan)), true);
  const book = await loadLensGrants(o);
  assert.equal(lensForRecipient(book, FP), 'lens-everyone');
  assert.deepEqual([...lensSentKeys(book, FP)].sort(), ['m-email', 'm-insta', 'm-signal']);
});

test('LR7 "Apply defaults": the stored default is the one shown: the default lens lands, with exactly the confirmed methods', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await storeCard(o, bag), true);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-everyone');
  assert.equal(await commitExtra(lensGrantMoreRows(o, bag, plan, 'lens-everyone')), true);
  const book = await loadLensGrants(o);
  assert.equal(lensForRecipient(book, FP), 'lens-everyone');
  assert.deepEqual([...lensSentKeys(book, FP)], ['m-email']);
});

test('LR8 the default was changed in another tab after it was shown: DefaultLensChanged, nothing written', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, { ...bag, defaultLensId: 'lens-close' });
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-everyone'); // shown: Everyone
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, plan, 'lens-everyone')), (e: unknown) => e instanceof DefaultLensChanged);
  assert.equal(await readLensGrantBook(o), null, 'no grant');
});

test('LR9 no card stored: the empty card\'s default counts (what the screen showed), and a plan for another lens on the defaults road is refused', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, 'lens-close'), 'lens-everyone')), (e: unknown) => e instanceof DefaultLensChanged);
  assert.equal(await commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, 'lens-everyone'), 'lens-everyone')), true);
});

test('LR10 the card changes between the read and the commit: the pin refuses the commit (false), no grant', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-everyone');
  const ok = await commitExtra(async () => {
    const rows = await lensGrantMoreRows(o, bag, plan, 'lens-everyone')();
    await storeCard(o, { ...bag, defaultLensId: 'lens-close' });
    return rows;
  });
  assert.equal(ok, false);
  assert.equal(await readLensGrantBook(o), null);
});

test('LR11 a lens row that will NOT OPEN (sealed under another passphrase: a tag failure) is never written over: the build throws, and under the right key the book is exactly as it was', async () => {
  await initSessionKey(PASS);
  const o = owner();
  const original = serializeLensGrantBook(setRecipientLens(EMPTY, 'c'.repeat(64), 'lens-everyone'));
  await writeLensGrantBook(o, original);
  await initSessionKey(PASS + '-other'); // same salt, different key: the row's tag fails
  await storeCard(o, bag); // the card opens under this key, so the lens row is what stops it
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, 'lens-close'))), /unreadable/);
  await initSessionKey(PASS);
  assert.equal(await readLensGrantBook(o), original, 'untouched');
});

test('LR12 a stored card that will NOT OPEN gives no lens on any road: picked by hand or by default, no grant is written and the card row stays', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  await initSessionKey(PASS + '-other'); // the card's tag fails here
  for (const [to, shown] of [['lens-everyone', undefined], ['lens-close', undefined], ['lens-everyone', 'lens-everyone']] as const) {
    await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, to), shown)), (e: unknown) => e instanceof DefaultLensChanged, `${to}, default shown: ${shown}`);
  }
  assert.equal(await readLensGrantBook(o), null, 'no grant');
  await initSessionKey(PASS);
  assert.equal(await commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, 'lens-close'))), true, 'and under the right key the same card gives it');
});

test('LR13 a lens picked by hand that the stored card does not have is refused; with no card stored only "Everyone" can be given', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, { ...bag, lenses: [bag.lenses[0]] }); // another tab removed Close
  await assert.rejects(() => commitExtra(lensGrantMoreRows(o, bag, planLensReassign(bag, EMPTY, FP, 'lens-close'))), (e: unknown) => e instanceof DefaultLensChanged);
  assert.equal(await readLensGrantBook(o), null);
  const none = owner();
  await assert.rejects(() => commitExtra(lensGrantMoreRows(none, bag, planLensReassign(bag, EMPTY, FP, 'lens-close'))), (e: unknown) => e instanceof DefaultLensChanged);
  assert.equal(await commitExtra(lensGrantMoreRows(none, bag, planLensReassign(bag, EMPTY, FP, 'lens-everyone'))), true);
});

test('LR14 the card changes between the read and the commit on the hand-picked road too: the commit is refused (false), no grant', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await storeCard(o, bag);
  const plan = planLensReassign(bag, EMPTY, FP, 'lens-close');
  const ok = await commitExtra(async () => {
    const rows = await lensGrantMoreRows(o, bag, plan)();
    await storeCard(o, { ...bag, lenses: [bag.lenses[0]] });
    return rows;
  });
  assert.equal(ok, false);
  assert.equal(await readLensGrantBook(o), null);
});
