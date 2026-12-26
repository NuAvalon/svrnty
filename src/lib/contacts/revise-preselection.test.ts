// src/lib/contacts/revise-preselection.test.ts
// Who is already ticked when the Revise dialog opens. The ticked set reaches the relay as a burst of addressed deposits, so it must say nothing about trust.
// Run: npx tsx --test src/lib/contacts/revise-preselection.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { preselectedRecipients, SENT_UPDATE_NOTE } from './revise-preselection';
import { admitContact } from '@/lib/trust/admit-contact';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';

const ANN = 'aa'.repeat(32);
const BEN = 'bb'.repeat(32);
const CAT = 'cc'.repeat(32);
const OLD = 'old@example.test';

const person = (fingerprint: string, extra: Record<string, unknown> = {}) => ({ fingerprint, name: fingerprint.slice(0, 2), public_key: 'pub', pq_kem_public_key: 'kem', ...extra });
const sent = (value: string, recipientFingerprints: string[], extra: Record<string, unknown> = {}) => ({ kind: 'email', value, recipientFingerprints, note: SENT_UPDATE_NOTE, ...extra });
const ticked = (over: Partial<Parameters<typeof preselectedRecipients>[0]> = {}): string[] =>
  [...preselectedRecipients({ kind: 'email', oldValue: OLD, contacts: [person(ANN), person(BEN), person(CAT)], history: [sent(OLD, [ANN])], ...over })].sort();

// Fault this catches: any read of a trust mark in the choice (the old preset ticked every trusted contact with a key).
test('the ticked people are the same with and without trust marks', () => {
  const marks: Array<Record<string, unknown>> = [
    { trusted: true },
    { trust_level: 'trusted' },
    { trust_level: 'verified' },
    { trusted: true, mutual: { they_trust_me: true, reciprocal: true }, trust_visibility: true, open_visibility: true },
  ];
  for (const history of [[], [sent(OLD, [ANN])]]) {
    const plain = ticked({ history });
    assert.deepEqual(plain, history.length ? [ANN] : []);
    for (const mark of marks) {
      // marked on the one who was not told, on the one who was, and on everybody
      for (const who of [[BEN], [ANN], [ANN, BEN, CAT]]) {
        const contacts = [ANN, BEN, CAT].map((fp) => person(fp, who.includes(fp) ? mark : {}));
        assert.deepEqual(ticked({ history, contacts }), plain, JSON.stringify({ mark, who, history: history.length }));
      }
    }
  }
});

// Fault this catches: a caller's list built without admitContact, or a ticked person taken from the history or the tapped card without being in that list.
// Identity card path: book rows -> admitContact. Page path: book rows -> contactRecordToEdge -> admitContact (the wiring itself: revise-audience-block.guard.test.ts).
test('a blocked person is in neither list and is never ticked, on both paths', () => {
  const rows = [
    { id: '1', ...person(ANN), blocked: true },
    { id: '2', ...person(BEN), metadata: { blocked: true } },
    { id: '3', ...person(CAT) },
  ];
  const card = rows.filter(admitContact).map((c) => person(c.fingerprint));
  const page = rows.map(contactRecordToEdge).filter(admitContact).map((e) => person(e.peer_fingerprint));
  for (const [path, contacts] of [['identity card', card], ['page', page]] as const) {
    assert.deepEqual(contacts.map((c) => c.fingerprint), [CAT], `${path}: who can be selected`);
    assert.deepEqual(ticked({ contacts, history: [sent(OLD, [ANN, BEN, CAT])] }), [CAT], `${path}: told before, blocked since`);
    assert.deepEqual(ticked({ contacts, asked: [ANN] }), [], `${path}: "Send update" tapped on a card whose person is blocked`);
  }
});

// Fault this catches: a new method treated as a change (an empty old value matching empty history rows), or falling back to a default list.
test('a new method ticks nobody', () => {
  for (const oldValue of ['', '   ']) {
    assert.deepEqual(ticked({ oldValue }), []);
    assert.deepEqual(ticked({ oldValue, history: [sent('', [ANN, BEN])] }), []);
  }
});

// Fault this catches: a new method falling back to "the trusted people" (the old default). Planted on 2026-12-25: only the source-text test saw it, so this one runs it.
test('a new method ticks nobody even when the listed people carry trust marks', () => {
  const marked = [person(ANN, { trusted: true, trust_level: 'trusted' }), person(BEN, { trusted: true }), person(CAT)];
  for (const oldValue of ['', '   ']) {
    assert.deepEqual(ticked({ oldValue, contacts: marked }), []);
    assert.deepEqual(ticked({ oldValue, contacts: marked, history: [sent(OLD, [ANN, BEN])] }), []);
  }
});

// Fault this catches: ticking everyone in the history whatever value or method they were told.
test('a change ticks only the people who were told the old value of that method', () => {
  const history = [
    sent('older@example.test', [CAT]),
    sent(OLD, [ANN]),
    sent(OLD, [BEN], { kind: 'signal' }),
  ];
  assert.deepEqual(ticked({ history }), [ANN]);
  assert.deepEqual(ticked({ history: [...history, sent(OLD, [BEN])] }), [ANN, BEN], 'every send of that value counts');
  assert.deepEqual(ticked({ history, oldValue: ` ${OLD} ` }), [ANN], 'the value is compared as it is saved');
});

// Fault this catches: dropping the note check, so a draft that never went out counts as having told people.
test('a "restore previous" draft copies the recipients but told nobody', () => {
  assert.deepEqual(ticked({ history: [sent(OLD, [ANN, BEN], { note: 'Restore previous (from local v2)' })] }), []);
});

// Fault this catches: guessing when the history can't say (not open, saved locally only, or "Forget who I told").
test('a history that does not say who had the old value ticks nobody', () => {
  assert.deepEqual(ticked({ history: [] }), []);
  assert.deepEqual(ticked({ history: [sent(OLD, [])] }), []);
  assert.deepEqual(ticked({ history: [sent('other@example.test', [ANN])] }), []);
});

// Fault this catches: ticking someone the send can only skip.
test('someone with no usable key is not ticked, nor is someone who left the book', () => {
  const contacts = [person(ANN, { public_key: undefined }), person(BEN, { pq_kem_public_key: undefined })];
  assert.deepEqual(ticked({ contacts, history: [sent(OLD, [ANN, BEN, CAT])] }), []);
});

// Fault this catches: the history default added on top of the one person the owner tapped, or that person missed because their row is stored with colons.
test('"Send update" on one person ticks that person only', () => {
  assert.deepEqual(ticked({ asked: [BEN] }), [BEN]);
  const colons = BEN.toUpperCase().match(/.{2}/g)!.join(':');
  assert.deepEqual(ticked({ asked: [BEN], contacts: [person(ANN), person(colons)] }), [colons], 'ticked under the spelling the list shows');
});

// Fault this catches: a trust read put back into the dialog's selection (the preset, or the one-tap "Trusted" button), or into the pure function.
test('no code that selects people reads trust', () => {
  const code = (...p: string[]): string => readFileSync(join(__dirname, ...p), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(code('revise-preselection.ts'), /trust/i);

  const dialog = code('..', '..', 'components', 'identity', 'ContactMethodReviseDialog.tsx');
  assert.match(dialog, /setSelected\(\s*preselectedRecipients\(\{/, 'the default comes from the pure function');
  assert.doesNotMatch(dialog, /selectTrusted|trust_level|>\s*Trusted\s*</);
  // What is left is display: the type field, the sort (a, b), and the small tag.
  const left = dialog
    .replace('trusted?: boolean;', '')
    .replace('const ta = a.trusted ? 0 : 1;', '')
    .replace('const tb = b.trusted ? 0 : 1;', '')
    .replace(/\{c\.trusted \? \(\s*<span [^>]*>\s*trusted\s*<\/span>\s*\) : null\}/, '');
  assert.doesNotMatch(left, /trust/i);
});
