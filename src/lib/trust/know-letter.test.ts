import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { frameBody, maxPayload, unframeBody } from '../carrier/body-frame';
import { KNOW_LETTER_FIELD_BYTES, KNOW_LETTER_MAX, packKnowLetter, readKnowLetter } from './know-letter';

const field = Uint8Array.from({ length: 100 }, (_, i) => 255 - i);
const large = new Uint8Array(865).fill(17);

test('11 all kinds round trip through the letter carrier without inner padding', () => {
  assert.equal(KNOW_LETTER_FIELD_BYTES, 100);
  assert.equal(KNOW_LETTER_MAX, maxPayload('letter'));
  for (const kind of [1, 2, 3] as const) {
    const small = kind === 1 ? large : undefined;
    const bytes = packKnowLetter({ kind, field, small });
    assert.equal(bytes.length, kind === 1 ? 968 : 103);
    assert.equal(bytes[0], kind);
    assert.deepEqual(bytes.slice(101, 103), kind === 1 ? Uint8Array.of(3, 97) : Uint8Array.of(0, 0));
    const body = frameBody(bytes, 'letter');
    assert.equal(body.length, 1024);
    const back = unframeBody(body);
    assert.deepEqual(back, bytes);
    const part = kind === 1 ? { kind: 'small', bytes: large } : { kind: kind === 2 ? 'ask' : 'field-only' };
    assert.deepEqual(readKnowLetter(back), { state: 'read', field, part });
  }
});

test('16 a digest letter: the field and 32 bytes of digest, in the same cell as any letter', () => {
  const d = Uint8Array.from({ length: 32 }, (_, i) => i * 3);
  const bytes = packKnowLetter({ kind: 4, field, digest: d });
  assert.equal(bytes.length, 135);
  assert.deepEqual([bytes[0], bytes[101], bytes[102]], [4, 0, 32]);
  assert.equal(frameBody(bytes, 'letter').length, 1024);
  assert.deepEqual(readKnowLetter(unframeBody(frameBody(bytes, 'letter'))), { state: 'read', field, part: { kind: 'digest', digest: d } });
  for (const bad of [undefined, new Uint8Array(31), new Uint8Array(33)]) assert.throws(() => packKnowLetter({ kind: 4, field, digest: bad }));
  assert.throws(() => packKnowLetter({ kind: 4, field, digest: d, small: large }));
  for (const kind of [1, 2, 3] as const) assert.throws(() => packKnowLetter({ kind, field, small: kind === 1 ? large : undefined, digest: d }));
});

test('packer rejects bad fields, absent or oversized parts and unexpected parts', () => {
  for (const length of [99, 101]) assert.throws(() => packKnowLetter({ kind: 2, field: new Uint8Array(length) }));
  for (const small of [undefined, new Uint8Array(), new Uint8Array(866)]) {
    assert.throws(() => packKnowLetter({ kind: 1, field, small }));
  }
  for (const kind of [2, 3] as const) {
    for (const small of [new Uint8Array(), large]) assert.throws(() => packKnowLetter({ kind, field, small }));
  }
});

function frame(kind: number, length: number, actual = length) {
  return Uint8Array.of(kind, ...field, length >> 8, length & 255, ...new Uint8Array(actual));
}

const cases: [string, Uint8Array][] = [
  ['unknown kind', frame(5, 0)],
  ['a digest letter without a digest', frame(4, 0)],
  ['a digest one byte short', frame(4, 31)],
  ['a digest one byte long', frame(4, 33)],
  ['a digest length under another kind', frame(3, 32)],
  ['length 866', frame(1, 866)],
  ['length 5 with ask', frame(2, 5)],
  ['extra byte', frame(1, 5, 6)],
  ['missing byte', frame(1, 5, 4)],
  ['field only without length', frame(2, 0).slice(0, 101)],
  ['partial length', frame(2, 0).slice(0, 102)],
  ['empty small', frame(1, 0)],
  ['length 5 with field-only', frame(3, 5)],
  ['maximum envelope', frame(1, 919)],
];
for (const [reason, bytes] of cases) {
  test('12 keeps field for ' + reason, () => {
    assert.deepEqual(readKnowLetter(bytes), { state: 'read', field, part: { kind: 'unusable' } });
  });
}

test('13 refuses incomplete fields, oversized envelopes and non-byte inputs', () => {
  for (const value of [new Uint8Array(100), new Uint8Array(1023), new Uint8Array(), null, undefined, [], 'x', new Uint16Array(103)]) {
    assert.deepEqual(readKnowLetter(value), { state: 'refused' });
  }
});

test('14 field and part are independent copies even for Buffer views', () => {
  for (const input of [new Uint8Array(990), Buffer.alloc(990)]) {
    const view = input.subarray(9, 977);
    view.set(packKnowLetter({ kind: 1, field, small: large }));
    const result = readKnowLetter(view);
    input.fill(0);
    assert.deepEqual(result, { state: 'read', field, part: { kind: 'small', bytes: large } });
  }
});

test('15 pure modules have no randomness, clock, fetch, store or carrier imports', () => {
  for (const name of ['know-small.ts', 'know-letter.ts']) {
    const source = readFileSync(join(__dirname, name), 'utf8');
    assert.doesNotMatch(source, /\b(?:Math\s*\.\s*random|getRandomValues|Date|fetch)\b/);
    assert.doesNotMatch(source, /(?:from|import|require)\s*\(?\s*['"][^'"]*(?:store|carrier)/i);
  }
});
