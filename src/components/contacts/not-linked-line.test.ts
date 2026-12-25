// src/components/contacts/not-linked-line.test.ts: when the open contact card shows "{name} isn't linked yet" (Gate-admitted, mirror loaded, not 'mutual').
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cameThroughGate, notLinkedLine, NOT_LINKED_COPY } from './not-linked-line';

test('the copy is the final wording, word for word', () => {
  assert.equal(NOT_LINKED_COPY.line('Bob'), "Bob isn't linked yet. You'll be linked once you've both exchanged passes.");
  assert.equal(NOT_LINKED_COPY.repair('Bob'), 'Send Bob a new invite.');
});

test("road a ('none', Gate-admitted, mirror loaded) -> the line + the repair hint", () => {
  assert.deepEqual(notLinkedLine('Bob', { gateAdmitted: true, mirrorLoaded: true, state: 'none' }), { line: NOT_LINKED_COPY.line('Bob'), repair: NOT_LINKED_COPY.repair('Bob') });
});

test("'waiting-for-their-pass' -> the line, no repair hint", () => {
  assert.deepEqual(notLinkedLine('Bob', { gateAdmitted: true, mirrorLoaded: true, state: 'waiting-for-their-pass' }), { line: NOT_LINKED_COPY.line('Bob'), repair: null });
});

test("nothing for 'mutual', for a contact not admitted through the Gate, for an unloaded mirror, or before the state is read", () => {
  assert.equal(notLinkedLine('Bob', { gateAdmitted: true, mirrorLoaded: true, state: 'mutual' }), null);
  assert.equal(notLinkedLine('Bob', { gateAdmitted: false, mirrorLoaded: true, state: 'none' }), null);
  assert.equal(notLinkedLine('Bob', { gateAdmitted: true, mirrorLoaded: false, state: 'none' }), null);
  assert.equal(notLinkedLine('Bob', { gateAdmitted: true, mirrorLoaded: true, state: null }), null);
});

test('cameThroughGate reads the invite nonce the Admit writes; anything else is false', () => {
  assert.equal(cameThroughGate({ metadata: { grow_invite_nonce: 'nonce-1' } }), true);
  for (const c of [null, undefined, {}, { metadata: null }, { metadata: {} }, { metadata: { grow_invite_nonce: '' } }, { metadata: { grow_invite_nonce: 7 } }]) assert.equal(cameThroughGate(c as never), false);
});

test('DARK until the pass exchange goes live: the sole allowed importer is the dark line-visibility copy module (itself zero shipped callers)', async () => {
  const { readdirSync, readFileSync, statSync } = await import('node:fs');
  const { join, relative } = await import('node:path');
  const repo = join(__dirname, '..', '..', '..');
  const walk = (d: string, out: string[] = []): string[] => { for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) { if (n !== 'node_modules') walk(p, out); } else if (/\.(ts|tsx)$/.test(n) && !/\.(test|spec)\.tsx?$/.test(n) && !p.endsWith('not-linked-line.ts')) out.push(p); } return out; };
  // The one allowed importer: line-visibility's copy.ts re-uses NOT_LINKED_COPY rather than duplicating the string.
  // It is itself dark — nothing shipped imports line-visibility — so the screen words stay unwired either way.
  const ALLOWED = [join('src', 'lib', 'trust', 'line-visibility', 'copy.ts')];
  const importers = [...walk(join(repo, 'src')), ...walk(join(repo, 'app'))]
    .filter((f) => /not-linked-line['"]/.test(readFileSync(f, 'utf8')))
    .map((f) => relative(repo, f))
    .sort();
  assert.deepEqual(importers, ALLOWED);
});
