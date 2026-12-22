// src/lib/contacts/visibility-default.test.ts
// Run: npx tsx --test src/lib/contacts/visibility-default.test.ts
// The GLOBAL visibility default (a sealed per-owner record, mirror of the delivery-receipt default) and the start rule that turns it into a contact's first know_choice.
// Pure decision + record parsing; the storage itself is in client-store.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { describeVisibilityDefault, parseVisibilityDefault, startKnowChoice, type VisibilityDefaultRead } from './visibility-default';

const ok = (value: 'on' | 'off' | 'unknown'): VisibilityDefaultRead => ({ state: 'ok', rec: { v: 1, value } });
const absent: VisibilityDefaultRead = { state: 'absent' };
const unreadable: VisibilityDefaultRead = { state: 'unreadable' };

test('V1 a new contact starts SHOWN only when the default reads exactly "on"; off starts PRIVATE; absent, unknown (nothing chosen yet) and UNREADABLE (a fault is no answer) start PENDING', () => {
  assert.equal(startKnowChoice(ok('on')), 'shown');
  assert.equal(startKnowChoice(ok('off')), 'private');
  for (const g of [ok('unknown'), absent, unreadable]) assert.equal(startKnowChoice(g), 'pending', JSON.stringify(g));
});

test('V1b anything that is not a read of the default (junk, null, undefined) starts PRIVATE, never pending and never shown', () => {
  for (const g of [{ state: 'junk' } as never, null as never, undefined as never, { state: 'ok', rec: { v: 1, value: 'ON' } } as never]) assert.equal(startKnowChoice(g), 'private', JSON.stringify(g));
});

test('V2 parseVisibilityDefault accepts only the exact record shape; anything else is unreadable', () => {
  for (const value of ['on', 'off', 'unknown'] as const) assert.deepEqual(parseVisibilityDefault({ v: 1, value }), { state: 'ok', rec: { v: 1, value } });
  for (const bad of [null, undefined, 'on', 1, true, {}, [], { v: 2, value: 'on' }, { v: 1, value: 'yes' }, { v: 1, value: 'ON' }, { v: 1 }, { v: '1', value: 'on' }]) {
    assert.deepEqual(parseVisibilityDefault(bad), { state: 'unreadable' }, JSON.stringify(bad));
  }
});

test('V3 an unknown extra field is not carried into the record (the stored shape stays {v, value})', () => {
  assert.deepEqual(parseVisibilityDefault({ v: 1, value: 'on', know_choice: 'shown', x: 1 }), { state: 'ok', rec: { v: 1, value: 'on' } });
});

test('V4 startKnowChoice never returns anything but the three field values', () => {
  const allowed = new Set(['shown', 'private', 'pending']);
  for (const g of [ok('on'), ok('off'), ok('unknown'), absent, unreadable, { state: 'junk' } as never, null as never, undefined as never]) assert.ok(allowed.has(startKnowChoice(g)), JSON.stringify(g));
});

test('V5 describeVisibilityDefault: on and off are shown as chosen; absent and unknown are NOT SET (never "off"); unreadable is its own state', () => {
  assert.equal(describeVisibilityDefault(ok('on')), 'on');
  assert.equal(describeVisibilityDefault(ok('off')), 'off');
  assert.equal(describeVisibilityDefault(absent), 'not-set');
  assert.equal(describeVisibilityDefault(ok('unknown')), 'not-set');
  assert.equal(describeVisibilityDefault(unreadable), 'unreadable');
  for (const junk of [null as never, undefined as never, { state: 'junk' } as never]) assert.equal(describeVisibilityDefault(junk), 'unreadable', String(junk));
});
