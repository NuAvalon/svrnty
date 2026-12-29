// Store work per received update: what one accepted update costs the carrier's store, counted (no time involved), and the two
// places a re-read is left out (the proved mark once set; the hand-over's last pass when this removal emptied the row). The cases
// those shortcuts must never take: the first update of a row still sets proved; a row that ends while the handler runs, or whose
// update another tab took out first, goes round the loop as before and is never deleted by the short way.
// Run: npx tsx --test src/lib/carrier/carrier-read-once.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, K2, R, cur, world, send } from './update-carrier-test-kit';

type Counted = { getRow: number; putRow: number; rowsOf: number; rows: number };

/** Counts B's store calls while `run` is going: the carrier holds this very object, so wrapping its methods counts its calls. */
async function counted(w: ReturnType<typeof world>, run: () => Promise<unknown>): Promise<{ getRow: number; putRow: number; listing: number }> {
  const store = w.stores.get(B)! as unknown as Record<string, (...a: unknown[]) => unknown>;
  const n: Counted = { getRow: 0, putRow: 0, rowsOf: 0, rows: 0 };
  const saved = new Map<string, (...a: unknown[]) => unknown>();
  for (const k of Object.keys(n) as (keyof Counted)[]) {
    if (typeof store[k] !== 'function') continue;
    const f = store[k];
    saved.set(k, f);
    store[k] = (...a: unknown[]) => {
      n[k] += 1;
      return f.apply(store, a);
    };
  }
  try {
    await run();
  } finally {
    for (const [k, f] of saved) store[k] = f;
  }
  // A store without rowsOf is listed with rows(): either way it is one listing of the contact's rows.
  return { getRow: n.getRow, putRow: n.putRow, listing: n.rowsOf + n.rows };
}

/** A sends one update and B fetches it: the update goes through B's receive and its hand-over. */
async function oneUpdate(w: ReturnType<typeof world>, a: ReturnType<ReturnType<typeof world>['phone']>, text: string) {
  await send(a, B, text);
  await w.fetch(B, A);
}

test('RO1 an update on a row already proved costs 3 row reads, 2 row writes and 1 listing', { timeout: 20_000 }, async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  w.phone(B, () => 0);
  await oneUpdate(w, a, 'first'); // the row's first update sets proved
  const n = await counted(w, () => oneUpdate(w, a, 'second'));
  assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), ['first', 'second']);
  assert.deepEqual(n, { getRow: 3, putRow: 2, listing: 1 }, `store calls for one update: ${JSON.stringify(n)}`);
});

test('RO2 the first update of a row still sets proved (its re-read and write are not left out)', { timeout: 20_000 }, async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  w.phone(B, () => 0);
  assert.notEqual((await w.stores.get(B)!.getRow(R(A)))?.proved, true, 'the seeded row is not proved yet');
  const n = await counted(w, () => oneUpdate(w, a, 'first'));
  assert.equal((await w.stores.get(B)!.getRow(R(A)))?.proved, true, 'the row is proved after its first update');
  assert.ok(w.proved.some((p) => p.me === B && p.peer === A), 'onSetProved was called for it');
  assert.deepEqual(n, { getRow: 4, putRow: 3, listing: 1 }, `store calls for the first update: ${JSON.stringify(n)}`);
});

test('RO3 the contact ends while the handler runs and its key is gone: the hand-over leaves the ended row in place', { timeout: 20_000 }, async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await oneUpdate(w, a, 'first');
  b.onDeliver('line', async () => {
    await b.endPeer(A); // a Block or Remove, outside the carrier's lock as a handler is
    w.keySets.set(`${B}>${A}`, { current: cur(K2), others: [] }); // this phone no longer holds the row's key
  });
  await oneUpdate(w, a, 'second');
  const row = await w.stores.get(B)!.getRow(R(A));
  assert.ok(row, 'the ended row is still there (the hand-over went round the loop and stopped at ended)');
  assert.equal(row!.ended, true);
});

test('RO4 another tab takes the update out while the handler runs: delivered once, the row stays, nothing handed over again', { timeout: 20_000 }, async () => {
  const w = world();
  const a = w.phone(A, () => 0);
  const b = w.phone(B, () => 0);
  await oneUpdate(w, a, 'first');
  const got: string[] = [];
  b.onDeliver('line', async (m) => {
    got.push(new TextDecoder().decode(m.body));
    const store = w.stores.get(B)!;
    const st = await store.getRow(R(A));
    if (st?.inbox) {
      st.inbox = st.inbox.filter((x) => BigInt(x.seq) !== m.seq); // the other tab's removal
      if (st.inbox.length === 0) delete st.inbox;
      await store.putRow(R(A), st);
    }
  });
  await oneUpdate(w, a, 'second');
  await b.tick(0);
  assert.deepEqual(got, ['second'], 'handed over once, not again after the other tab took it');
  const row = await w.stores.get(B)!.getRow(R(A));
  assert.ok(row && !row.ended, 'the row is still there');
  assert.equal(row!.inbox?.length ?? 0, 0);
});
