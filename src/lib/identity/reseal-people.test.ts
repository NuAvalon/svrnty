import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { HOLD_NAMES_INPUT } from './identity-hold-store';
import { resealPeopleRows, type NamedRow, type PeopleEntry, type PeopleNames, type PeopleReseal } from './reseal-people';

const A = 'aa'.repeat(32), B = 'bb'.repeat(32), C = 'cc'.repeat(32);
const DID = 'did:key:someone';
const names = (secret: string): PeopleNames => {
  const make = (use: string) => async (p: string) => createHmac('sha256', `${secret}/${use}`).update(p).digest('hex');
  return { know: make('know'), pair: make('pair'), hold: make('hold') };
};
const OLD = names('old'), NEW = names('new');
type Cell = { by: string; for: string; v: unknown };
const sealWith = (by: string) => async (entry: PeopleEntry, key: string, v: unknown): Promise<Cell> => ({ by, for: `${entry}|${key}`, v });
const openWith = (by: string) => async (entry: PeopleEntry, key: string, raw: unknown) => {
  if (raw === 'newer') return { is: 'newer' as const };
  const c = raw as Cell;
  return c?.by === by && c.for === `${entry}|${key}` ? { is: 'opens' as const, value: c.v } : { is: 'shut' as const };
};
async function row(entry: PeopleEntry, name: string, v: unknown): Promise<NamedRow> {
  const prefix = `${entry}:owner:`;
  return { entry, prefix, name, value: await sealWith('old')(entry, prefix + name, v) };
}
const run = (rows: NamedRow[], people: string[]) => resealPeopleRows(rows, people, { old: OLD, fresh: NEW, open: openWith('old'), seal: sealWith('new') });
async function done(rows: NamedRow[], people: string[]) {
  const r = await run(rows, people);
  assert.ok(r.ok, JSON.stringify(r));
  const after = new Map(rows.map((x) => [x.prefix + x.name, x.value]));
  for (const k of r.deletes) after.delete(k);
  for (const w of r.writes) after.set(w.key, w.value);
  return { r: r as Extract<PeopleReseal, { ok: true }>, after, get: async (e: PeopleEntry, name: string) => { const k = `${e}:owner:${name}`; const o = await openWith('new')(e, k, after.get(k)); return o.is === 'opens' ? o.value : o.is; } };
}

test('P1 every Know row, pair row and stop is found under the person\'s new name, and nothing is left under an old one', async () => {
  const know: PeopleEntry[] = ['know-session', 'know-run', 'know-table', 'know-held', 'know-viewer'];
  const rows = [
    ...(await Promise.all(know.map(async (e) => row(e, await OLD.know(A), { e })))),
    await row('beacon-pair-rows', await OLD.pair(A), { pairId: await OLD.pair(A), owed: 2 }),
    await row('beacon-latch-rows', `local:${await OLD.pair(B)}`, { kind: 'removed' }),
    await row('beacon-latch-rows', `remote:${await OLD.pair(B)}`, { kind: 'frozen' }),
  ];
  const { r, after, get } = await done(rows, [A, B, B, C]);
  for (const e of know) assert.deepEqual(await get(e, await NEW.know(A)), { e });
  assert.deepEqual(await get('beacon-pair-rows', await NEW.pair(A)), { pairId: await NEW.pair(A), owed: 2 }, 'and it names its own new id inside');
  assert.deepEqual(await get('beacon-latch-rows', `local:${await NEW.pair(B)}`), { kind: 'removed' });
  assert.deepEqual(await get('beacon-latch-rows', `remote:${await NEW.pair(B)}`), { kind: 'frozen' });
  assert.equal(after.size, rows.length);
  assert.ok(rows.every((x) => !after.has(x.prefix + x.name)));
  assert.deepEqual([r.kept, r.leftOut], [{}, {}]);
});

test('P2 a stop or a pair row that matches nobody refuses; a Know row that matches nobody is left out and counted', async () => {
  const stop = await row('beacon-latch-rows', `local:${await OLD.pair(C)}`, { kind: 'removed' });
  assert.deepEqual(await run([stop], [A, B]), { ok: false, refusedBy: 'beacon-latch-rows', why: 'nobody' });
  assert.deepEqual(await run([await row('beacon-pair-rows', await OLD.pair(C), { pairId: await OLD.pair(C) })], [A]), { ok: false, refusedBy: 'beacon-pair-rows', why: 'nobody' });
  const { r, after } = await done([await row('know-viewer', await OLD.know(C), 1), await row('know-viewer', await OLD.know(A), 2)], [A]);
  assert.deepEqual(r.leftOut, { 'know-viewer': 1 });
  assert.equal(after.size, 1);
});

test('P3 a stop that doesn\'t open refuses, also in a newer form; a Know row in either state is left out', async () => {
  const name = `local:${await OLD.pair(A)}`;
  for (const value of ['garbage', 'newer']) {
    assert.deepEqual(await run([{ entry: 'beacon-latch-rows', prefix: 'p:', name, value }], [A]), { ok: false, refusedBy: 'beacon-latch-rows', why: 'shut' });
    assert.deepEqual((await done([{ entry: 'know-run', prefix: 'p:', name: await OLD.know(A), value }], [A])).r.leftOut, { 'know-run': 1 });
  }
});

test('P4 a pair row that speaks of another pair than the one it lies under refuses', async () => {
  assert.deepEqual(await run([await row('beacon-pair-rows', await OLD.pair(A), { pairId: await OLD.pair(B) })], [A, B]), { ok: false, refusedBy: 'beacon-pair-rows', why: 'shut' });
});

test('P5 confirmed requests move to the new ids; one of nobody is left out; a damaged record stays byte for byte, a newer one refuses', async () => {
  const { r, get } = await done([await row('beacon-confirmed', '', { [await OLD.pair(A)]: 'yes', [await OLD.pair(C)]: 'lost' })], [A]);
  assert.deepEqual(await get('beacon-confirmed', ''), { [await NEW.pair(A)]: 'yes' });
  assert.deepEqual(r.leftOut, { 'beacon-confirmed': 1 });
  const bad: NamedRow = { entry: 'beacon-confirmed', prefix: 'c', name: '', value: 'garbage' };
  const kept = await done([bad], [A]);
  assert.deepEqual([kept.r.kept, kept.r.writes, kept.after.get('c')], [{ 'beacon-confirmed': 1 }, [], 'garbage']);
  assert.deepEqual(await run([{ ...bad, value: 'newer' }], [A]), { ok: false, refusedBy: 'beacon-confirmed', why: 'shut' });
});

test('P6 held key changes: the rows and the index that lists them move together, in whatever order they come', async () => {
  const id = await OLD.hold(DID);
  const index = await row('identity-hold-index', '', { v: 1, names: await OLD.hold(HOLD_NAMES_INPUT), rows: { [id]: { copies: 2 } } });
  const held = await row('identity-hold-rows', id, { did: DID, n: 1 });
  const { get } = await done([index, held], []);
  assert.deepEqual(await get('identity-hold-rows', await NEW.hold(DID)), { did: DID, n: 1 });
  assert.deepEqual(await get('identity-hold-index', ''), { v: 1, names: await NEW.hold(HOLD_NAMES_INPUT), rows: { [await NEW.hold(DID)]: { copies: 2 } } });
  assert.deepEqual(await run([index], []), { ok: false, refusedBy: 'identity-hold-index', why: 'shut' }, 'the index names a row that is gone');
  assert.deepEqual(await run([await row('identity-hold-rows', id, { did: 'did:key:other' })], []), { ok: false, refusedBy: 'identity-hold-rows', why: 'shut' });
});

test('P7 a read that fails stops the change', async () => {
  await assert.rejects(resealPeopleRows([await row('know-run', 'x', 1)], [], { old: OLD, fresh: NEW, seal: sealWith('new'), open: async () => { throw new Error('storage'); } }), /storage/);
});
