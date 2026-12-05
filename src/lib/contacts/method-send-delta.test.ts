// src/lib/contacts/method-send-delta.test.ts
// Run: npx tsx --test src/lib/contacts/method-send-delta.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildMethodDelta, cleanMethodValue, methodValueProblem, MethodValueRejected } from './method-send-delta';
import { PHONE_VALUE_MAX_LEN, HANDLE_VALUE_MAX_LEN } from '../trust/contact-update';

test('handle-kind → handles MERGE carrying only the changed sub-key', () => {
  assert.deepEqual(buildMethodDelta('signal', '@alice.99'), { handles: { signal: '@alice.99' } });
  assert.deepEqual(buildMethodDelta('telegram', '@a'), { handles: { telegram: '@a' } });
});

test("clearing a handle sends '' (delete sentinel, NOT null; trimmed)", () => {
  assert.deepEqual(buildMethodDelta('signal', ''), { handles: { signal: '' } });
  assert.deepEqual(buildMethodDelta('signal', '   '), { handles: { signal: '' } });
});

test('email / phone → REPLACE list (single primary)', () => {
  assert.deepEqual(buildMethodDelta('email', 'a@b.com'), { emails: ['a@b.com'] });
  assert.deepEqual(buildMethodDelta('phone', '+15551234567'), { phones: ['+15551234567'] });
});

test('site / website → urls REPLACE', () => {
  assert.deepEqual(buildMethodDelta('site', 'https://x.example'), { urls: ['https://x.example'] });
  assert.deepEqual(buildMethodDelta('website', 'https://y.example'), { urls: ['https://y.example'] });
});

test('clearing a list field → empty list', () => {
  assert.deepEqual(buildMethodDelta('email', ''), { emails: [] });
  assert.deepEqual(buildMethodDelta('site', ''), { urls: [] });
});

test('unknown kind fails loud (never a silent empty/mis-shaped delta)', () => {
  assert.throws(() => buildMethodDelta('myspace', 'x'));
});

test('every curated handle key routes to handles (shared set, no drift)', async () => {
  const { CONTACT_HANDLE_KEYS } = await import('../trust/contact-update');
  for (const k of CONTACT_HANDLE_KEYS) {
    const d = buildMethodDelta(k, 'v') as { handles?: Record<string, string> };
    assert.ok(d.handles && d.handles[k] === 'v', `${k} → handles.${k}`);
  }
});

// ── Send-side companion to verify 5b: clean what a paste brings, refuse at SEND what every recipient would refuse ──
const C = (n: number) => String.fromCharCode(n);

test('a phone pasted from an address book (bidi marks + TAB around it) goes out clean', () => {
  const pasted = `${C(0x202a)}+1 555 010 0199${C(0x202c)}${C(0x200e)}\t`;
  assert.deepEqual(buildMethodDelta('phone', pasted), { phones: ['+1 555 010 0199'] });
  assert.equal(cleanMethodValue('phone', pasted), '+1 555 010 0199');
});

test('email, site and handle values lose controls and bidi marks the same way', () => {
  assert.deepEqual(buildMethodDelta('email', `a@b.example${C(0x200f)}\n`), { emails: ['a@b.example'] });
  assert.deepEqual(buildMethodDelta('site', `https://x.example${C(0x2028)}`), { urls: ['https://x.example'] });
  assert.deepEqual(buildMethodDelta('signal', `@al${C(0x202e)}ice`), { handles: { signal: '@alice' } });
});

test('a value over the receiver\'s limit is refused at SEND (MethodValueRejected too-long), never signed', () => {
  assert.throws(() => buildMethodDelta('phone', '1'.repeat(PHONE_VALUE_MAX_LEN + 1)), (e: unknown) => e instanceof MethodValueRejected && e.problem === 'too-long');
  assert.throws(() => buildMethodDelta('signal', 'x'.repeat(HANDLE_VALUE_MAX_LEN + 1)), (e: unknown) => e instanceof MethodValueRejected && e.problem === 'too-long');
  assert.deepEqual(buildMethodDelta('phone', '1'.repeat(PHONE_VALUE_MAX_LEN)), { phones: ['1'.repeat(PHONE_VALUE_MAX_LEN)] });
  assert.equal(methodValueProblem('phone', '1'.repeat(PHONE_VALUE_MAX_LEN + 1)), 'too-long');
});

test('the limit is measured AFTER cleanup: invisible marks never push a real value over it', () => {
  const real = '1'.repeat(PHONE_VALUE_MAX_LEN);
  assert.deepEqual(buildMethodDelta('phone', `${C(0x202a)}${real}${C(0x202c)}`), { phones: [real] });
});

test('clearing is still allowed, and a kind the wire does not carry is only trimmed (local drafts keep working)', () => {
  assert.equal(methodValueProblem('phone', ''), null);
  assert.equal(cleanMethodValue('not-a-wire-kind', `  x${C(0x202e)}  `), `x${C(0x202e)}`);
  assert.equal(methodValueProblem('not-a-wire-kind', 'x'.repeat(10_000)), null);
});

test('after cleanup, the ONLY problem a method value can still have is too-long (the dialog shows one sentence for it; a new rule that cleanup does not strip fails here first)', () => {
  const marks: number[] = [];
  for (let cp = 0x00; cp <= 0x1f; cp++) marks.push(cp);
  for (let cp = 0x7f; cp <= 0x9f; cp++) marks.push(cp);
  marks.push(0x00ad, 0x061c, 0x200b, 0x200e, 0x200f, 0x2028, 0x2029, 0x2060, 0xfeff);
  for (let cp = 0x202a; cp <= 0x202e; cp++) marks.push(cp);
  for (let cp = 0x2066; cp <= 0x2069; cp++) marks.push(cp);
  for (const kind of ['phone', 'email', 'site', 'website', 'signal', 'telegram']) {
    for (const cp of marks) {
      for (const raw of [`a${String.fromCharCode(cp)}b`, `${String.fromCharCode(cp)}${'x'.repeat(300)}`]) {
        const p = methodValueProblem(kind, cleanMethodValue(kind, raw));
        assert.ok(p === null || p === 'too-long', `${kind} U+${cp.toString(16)}: ${String(p)}`);
      }
    }
  }
});
