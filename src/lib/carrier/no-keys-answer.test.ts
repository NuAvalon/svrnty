// src/lib/carrier/no-keys-answer.test.ts: "no key sets" (null) means the pair is over, so it must never stand for "can't tell now". A reader that can't tell throws.
// Run: npx tsx --test src/lib/carrier/no-keys-answer.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, R, cellsFrom, send, world } from './update-carrier-test-kit';

for (const [name, throws] of [['null', false], ['a throw', true]] as const) {
  test(`NK the key reader answers ${name} once, while a change waits for its ack: ${throws ? 'the row and the change stay' : 'the row goes, and the change with it'}`, async () => {
    const w = world();
    let now = 0;
    const a = w.phone(A, () => now);
    w.phone(B, () => now);
    w.setMailbox(false);
    await send(a, B, 'a hide that must arrive');
    if (throws) w.keysLocked.add(A); else w.keySets.set(`${A}>${B}`, null);
    now += 61_000;
    await a.tick(now).catch(() => undefined);
    const row = await w.stores.get(A)!.getRow(R(B));
    assert.equal(row?.out.length ?? 'gone', throws ? 1 : 'gone');
    // the keys can be read again
    if (throws) w.keysLocked.delete(A); else w.keySets.delete(`${A}>${B}`);
    w.setMailbox(true);
    now += 24 * 3_600_000 + 1;
    const before = cellsFrom(w, A, B).length;
    await a.tick(now);
    await w.fetch(B, A, now);
    assert.deepEqual(w.delivered.get(B)!.map((m) => m.body), throws ? ['a hide that must arrive'] : [], `${cellsFrom(w, A, B).length - before} cells went`);
  });

  test(`NK2 a letter that comes in while the key reader answers ${name}: ${throws ? 'receive throws, so it stays at the relay' : 'refused, and the caller counts it as handled'}`, async () => {
    const w = world();
    const a = w.phone(A, () => 0);
    const b = w.phone(B, () => 0);
    await send(a, B, 'x');
    const [cell] = cellsFrom(w, A, B);
    if (throws) w.keysLocked.add(B); else w.keySets.set(`${B}>${A}`, null);
    if (throws) await assert.rejects(b.receive(A, cell, 0));
    else assert.equal(await b.receive(A, cell, 0), 'refused');
  });
}
