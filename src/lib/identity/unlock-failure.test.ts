// src/lib/identity/unlock-failure.test.ts: an unlock screen says "wrong passphrase" only when the passphrase actually failed.
// The classifier is pure (the key-record reader is injected). Run: npx tsx --test src/lib/identity/unlock-failure.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as uf from './unlock-failure';
import * as copy from './key-epoch-copy';

/** The two new sentences, byte for byte (ASCII apostrophes). */
const FAULT_LINE = "svrnty couldn't unlock. That doesn't mean your passphrase is wrong. Try again.";
const EXPORT_FAULT_LINE = "svrnty couldn't check your passphrase. That doesn't mean it's wrong. Your session was locked, so unlock again to continue.";
const WRONG_LINES = ['Incorrect passphrase', 'Unlock failed — check passphrase.', 'That passphrase didn’t unlock your identity. Please try again.', 'Incorrect unlock passphrase. Your session was locked for safety — unlock again to continue.'];

const typedWrong = () => Object.assign(new Error('Decryption failed — wrong passphrase'), { code: 'key-record-wrong-passphrase' });
const epoch = () => Object.assign(new Error('the epoch row is not usable'), { code: 'key-epoch-unreadable' });
const never = (): Promise<uf.KeyRecordFormLabel> => { throw new Error('the form must not be read here'); };
const form = (f: uf.KeyRecordFormLabel) => async (): Promise<uf.KeyRecordFormLabel> => f;

test('A1 the typed key_epoch refusal is its own class and the form is never read', async () => {
  assert.equal(await uf.classifyUnlockFailure(epoch(), never), 'epoch-unreadable');
});

test('A2 the typed wrong-passphrase error is the wrong-passphrase class; the typed error already proves the record was encrypted, so the form is not read', async () => {
  assert.equal(await uf.classifyUnlockFailure(typedWrong(), never), 'wrong-passphrase');
});

test('A3 CONTROL (the "classify by message text" mutant): an UNTYPED error with the SAME message is a fault, not a wrong passphrase', async () => {
  const same = new Error('Decryption failed — wrong passphrase');
  assert.equal(await uf.classifyUnlockFailure(same, form('encrypted')), 'fault');
});

test('A4 CONTROL: a typed error with a DIFFERENT message is still the wrong-passphrase class (the code decides, never the text)', async () => {
  const other = Object.assign(new Error('something else entirely'), { code: 'key-record-wrong-passphrase' });
  assert.equal(await uf.classifyUnlockFailure(other, never), 'wrong-passphrase');
});

/** One test per form, so a mutant that mishandles only one of them cannot hide in a loop. Each pins the CLASS and the SENTENCE: today's line, never the fault sentence. */
async function pinsTodaysBehaviour(f: uf.KeyRecordFormLabel): Promise<void> {
  const cls = await uf.classifyUnlockFailure(new Error('boom'), form(f));
  assert.equal(cls, 'no-sealed-record', f);
  assert.notEqual(cls, 'fault', f);
  for (const wrong of WRONG_LINES) {
    assert.equal(uf.unlockFailureLineFor(cls, wrong), wrong, f);
    assert.notEqual(uf.unlockFailureLineFor(cls, wrong), FAULT_LINE, f);
  }
}

test('A5a a LEGACY plaintext key row + an untyped throw keeps TODAY\'s sentence and is NOT the fault sentence (no passphrase was ever checked on that device, so "that doesn\'t mean your passphrase is wrong" would describe a check that never ran)', async () => {
  await pinsTodaysBehaviour('legacy');
});

test('A5b a MALFORMED key row + an untyped throw keeps TODAY\'s sentence and is NOT a fault (a damaged record is not a storage fault)', async () => {
  await pinsTodaysBehaviour('malformed');
});

test('A5c a MISSING key row + an untyped throw keeps TODAY\'s sentence', async () => {
  await pinsTodaysBehaviour('missing');
});

test('A6 an untyped throw on a device whose key row is sealed is a fault', async () => {
  assert.equal(await uf.classifyUnlockFailure(new Error('boom'), form('encrypted')), 'fault');
  assert.equal(await uf.classifyUnlockFailure('a string thrown', form('encrypted')), 'fault');
  assert.equal(await uf.classifyUnlockFailure(undefined, form('encrypted')), 'fault');
});

test('A7 a form read that THROWS is a fault (we cannot verify; a retry can help)', async () => {
  const bad = async (): Promise<uf.KeyRecordFormLabel> => { throw new Error('storage fault'); };
  assert.equal(await uf.classifyUnlockFailure(new Error('boom'), bad), 'fault');
});

test('A8 NEG (the named bound): a fault whose form read races a delete of the key row ("missing") shows TODAY\'s wrong line, and only the typed error reaches the wrong-passphrase class', async () => {
  const cls = await uf.classifyUnlockFailure(new Error('boom'), form('missing'));
  assert.equal(cls, 'no-sealed-record');
  for (const wrong of WRONG_LINES) assert.equal(uf.unlockFailureLineFor(cls, wrong), wrong, 'the screen\'s existing sentence, unchanged');
  assert.notEqual(cls, 'wrong-passphrase', 'a fault never becomes the wrong-passphrase CLASS');
});

test('A9 the seam: the typed wrong-passphrase signals are a small list, pinned by name (an addition is a visible diff)', () => {
  assert.ok(Array.isArray(uf.TYPED_WRONG_PASSPHRASE_SIGNALS));
  assert.deepEqual(uf.TYPED_WRONG_PASSPHRASE_SIGNALS.map((s) => s.name), ['key-record-wrong-passphrase', 'legacy-device-does-not-open']);
  for (const s of uf.TYPED_WRONG_PASSPHRASE_SIGNALS) assert.equal(typeof s.matches, 'function');
  assert.equal(uf.TYPED_WRONG_PASSPHRASE_SIGNALS[0].matches(typedWrong()), true);
  assert.equal(uf.TYPED_WRONG_PASSPHRASE_SIGNALS[0].matches(new Error('Decryption failed — wrong passphrase')), false, 'the text is not a signal');
  assert.equal(uf.TYPED_WRONG_PASSPHRASE_SIGNALS[0].matches({ code: 'key-record-wrong-passphrase' }), true, 'recognised by code, like the epoch refusal');
  for (const v of [null, undefined, 'key-record-wrong-passphrase', 0, {}]) assert.equal(uf.TYPED_WRONG_PASSPHRASE_SIGNALS[0].matches(v), false);
  // The mixed-device refusal (a plaintext key beside sealed records): ONLY its 'does-not-open' reason is a wrong passphrase; a race or a locked session is not, and the text is never read.
  const legacy = uf.TYPED_WRONG_PASSPHRASE_SIGNALS[1];
  assert.equal(legacy.matches({ code: 'legacy-device-refused', reason: 'does-not-open' }), true);
  for (const reason of ['not-mixed', 'not-legacy-only', 'changed', 'read-back', 'passphrase-too-short', undefined]) assert.equal(legacy.matches({ code: 'legacy-device-refused', reason }), false, String(reason));
  for (const v of [null, undefined, 'legacy-device-refused', 0, {}, new Error('refused (does-not-open); nothing was written and the session is locked')]) assert.equal(legacy.matches(v), false);
});

test('A10 the line mapping: epoch -> the existing neutral line, fault -> 374b, and the other two classes pass the screen\'s own sentence through untouched', () => {
  for (const wrong of WRONG_LINES) {
    assert.equal(uf.unlockFailureLineFor('epoch-unreadable', wrong), copy.KEY_EPOCH_UNREADABLE_COPY);
    assert.equal(uf.unlockFailureLineFor('fault', wrong), FAULT_LINE);
    assert.equal(uf.unlockFailureLineFor('wrong-passphrase', wrong), wrong);
    assert.equal(uf.unlockFailureLineFor('no-sealed-record', wrong), wrong);
  }
  assert.ok(!FAULT_LINE.includes('Incorrect'), 'a fault never reads as an incorrect passphrase');
});

test('A11 copy bytes: the two frozen sentences are in key-epoch-copy.ts exactly (byte equality, not length)', () => {
  assert.equal((copy as Record<string, unknown>).UNLOCK_FAULT_COPY, FAULT_LINE);
  assert.equal((copy as Record<string, unknown>).EXPORT_UNLOCK_FAULT_COPY, EXPORT_FAULT_LINE);
  assert.notEqual(FAULT_LINE, EXPORT_FAULT_LINE);
});

test('A12 the shard-keep seam: unlockFailureLine is UNCHANGED (epoch -> neutral line, anything else -> the fallback it is given, default "Incorrect passphrase")', () => {
  assert.equal(copy.unlockFailureLine(epoch()), copy.KEY_EPOCH_UNREADABLE_COPY);
  assert.equal(copy.unlockFailureLine(new Error('boom'), 'The piece couldn’t be saved. Try again.'), 'The piece couldn’t be saved. Try again.');
  assert.equal(copy.unlockFailureLine(typedWrong(), 'keepPiece'), 'keepPiece', 'the old function never sees the typed error as anything special');
  assert.equal(copy.unlockFailureLine(new Error('boom')), 'Incorrect passphrase');
});

test('A13 the typed-error recogniser lives in key-epoch-copy.ts (no store import), by code', () => {
  const f = (copy as Record<string, unknown>).isKeyRecordWrongPassphrase as ((e: unknown) => boolean) | undefined;
  assert.equal(typeof f, 'function');
  assert.equal(f!(typedWrong()), true);
  assert.equal(f!(new Error('Decryption failed — wrong passphrase')), false);
  assert.equal(f!(null), false);
});
