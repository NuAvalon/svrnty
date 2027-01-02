import { test } from 'node:test';
import assert from 'node:assert/strict';
import { STORED_THINGS } from './sealed-stores';
import { RESEAL_RULES, resealAnswer } from './reseal-rules';

const sealed = STORED_THINGS.filter((t) => t.lost !== undefined);
const names = (pick: (t: (typeof sealed)[number]) => boolean) => sealed.filter(pick).map((t) => t.name).sort();
const answered = (shut: string) => Object.entries(RESEAL_RULES).filter(([, r]) => r.shut === shut).map(([n]) => n).sort();

test('R1 every sealed entry of the table has one answer, and nothing else has', () => {
  const made = STORED_THINGS.filter((t) => t.special === 'made-again' && t.name !== 'contact-manifest').map((t) => t.name);
  assert.ok(sealed.length > 60, 'the table was read');
  assert.deepEqual(Object.keys(RESEAL_RULES).sort(), [...sealed.map((t) => t.name), ...made].sort());
});

test('R2 a key that is shut always refuses', () => {
  for (const n of names((t) => t.lost === 'remade')) assert.equal(RESEAL_RULES[n as keyof typeof RESEAL_RULES].shut, 'refuse', n);
});

test('R3 a decision of the owner that is shut refuses; three are written or said in their tightest state', () => {
  const soft = names((t) => t.lost === 'strict').filter((n) => RESEAL_RULES[n as keyof typeof RESEAL_RULES].shut !== 'refuse');
  assert.deepEqual(soft, ['carrier-parting', 'carrier-resets', 'know-owed']);
  assert.deepEqual([...answered('full'), ...answered('owed'), ...answered('due-now')], ['carrier-resets', 'know-owed', 'carrier-due']);
});

test('R4 of the entries that may start empty only the protection against repeated letters refuses', () => {
  assert.deepEqual(names((t) => t.lost === 'empty').filter((n) => RESEAL_RULES[n as keyof typeof RESEAL_RULES].shut === 'refuse'), ['gate-claim-rows', 'gate-claim-salt']);
});

test('R5 nothing whose loss the person must be told of is a cache', () => {
  for (const t of sealed) if (t.say !== undefined) assert.notEqual(RESEAL_RULES[t.name as keyof typeof RESEAL_RULES].cache, true, t.name);
});

test('R6 a newer form refuses for everything but a cache, and a row that opens is always carried', () => {
  for (const [n, rule] of Object.entries(RESEAL_RULES)) {
    const name = n as keyof typeof RESEAL_RULES;
    assert.equal(resealAnswer(name, 'opens'), 'carry', n);
    assert.equal(resealAnswer(name, 'shut'), rule.shut, n);
    assert.equal(resealAnswer(name, 'newer'), rule.cache === true ? 'leave-out' : 'refuse', n);
  }
});
