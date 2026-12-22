// The binding of contact-visibility.ts to the real contact book (contact-visibility-bound.ts).
// client-store has no runtime IndexedDB harness that can build a contact (the fingerprint-to-key binding needs real key material), so this file pins
// the two things that could break the binding without breaking the module's own tests:
//   W. the wiring: which store calls the binding uses, and that it adds nothing of its own (static, same style as the other client-store guards)
//   M. the REAL merge: the patch the module's decide returns, run through the real, pure mergeContactUpdate that updateContactIf applies, keeps every
//      other field and every other metadata key (the merge is SHALLOW: metadata is replaced whole, so the module must rebuild it from the held record).
// Run: npx tsx --test src/lib/contacts/contact-visibility-bound.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { contactFromPlaintextBackup, mergeContactUpdate, type ContactRecord } from '../identity/client-store';
import { contactVisibility, readKnowChoice, readShowsMe, readVisibility, SHOWS_ME_KEY } from './contact-visibility';
import { contactBookDeps, contactVisibilityFor } from './contact-visibility-bound';

const OWNER = 'a'.repeat(64);
const FP = '3'.repeat(64);

const src = readFileSync(new URL('./contact-visibility-bound.ts', import.meta.url), 'utf8');

test('W1 the binding reads through getContactByFingerprint and writes through updateContactIf, and nothing else of the store', () => {
  const imp = src.split('\n').filter((l) => /^\s*import\b/.test(l)).join('\n');
  assert.match(imp, /getContactByFingerprint/);
  assert.match(imp, /updateContactIf/);
  for (const bad of ['updateContact\\b', 'addContact', 'removeContact', 'getAllContacts', 'getContact\\b']) assert.doesNotMatch(imp, new RegExp(bad), bad);
  assert.match(src, /read: \(ownerFingerprint, fingerprint\) => getContactByFingerprint\(ownerFingerprint, fingerprint\)/);
  assert.match(src, /update: \(id, decide\) => updateContactIf\(id, /);
});

test('W2 the binding is bound to ONE owner and exposes the six calls; the deps are the two store calls only', () => {
  const cv = contactVisibilityFor(OWNER);
  assert.deepEqual(Object.keys(cv).sort(), ['canSignIntroduction', 'getVisible', 'setVisible', 'shownByMe', 'xShowsMe', 'xShowsMeKnown']);
  assert.deepEqual(Object.keys(contactBookDeps).sort(), ['read', 'update']);
});

test('M1 the module\'s patch through the REAL mergeContactUpdate keeps every other field and metadata key, and the row id', async () => {
  const held = {
    id: 'row-1', fingerprint: FP, name: 'N', email: 'e', public_key: 'pk', trust_level: 'known', added_at: 't',
    metadata: { share_settings: { share_card: true, open_visibility: true, per_contact_private: false }, notes: 'n', [SHOWS_ME_KEY]: { shown: true, roll: 4, seq: 1 } },
  } as unknown as ContactRecord;
  let seen: ContactRecord | null = null;
  let patch: { metadata: unknown } | null = null;
  const deps = {
    read: async () => structuredClone(held),
    update: async (_id: string, decide: (e: ContactRecord) => { metadata: unknown } | null) => { seen = structuredClone(held); patch = decide(seen); return { applied: patch !== null }; },
  };
  await contactVisibility(OWNER, deps).setVisible(FP, false);
  assert.ok(patch, 'a change must produce a patch');
  const merged = mergeContactUpdate(seen as unknown as ContactRecord, patch as Partial<ContactRecord>);
  const { metadata: mm, ...rest } = merged as unknown as Record<string, unknown> & { metadata: Record<string, unknown> };
  const { metadata: hm, ...heldRest } = held as unknown as Record<string, unknown> & { metadata: Record<string, unknown> };
  assert.deepEqual(rest, heldRest, 'every field outside metadata is untouched');
  assert.equal((mm.share_settings as { per_contact_private: boolean }).per_contact_private, true);
  const { know_choice: answer, ...shareRest } = mm.share_settings as Record<string, unknown>;
  assert.equal(answer, 'private', 'the answer is written with the flag');
  assert.deepEqual({ ...mm, share_settings: { ...shareRest, per_contact_private: false } }, hm, 'every other metadata key and setting is untouched');
  assert.equal((merged as { id: string }).id, 'row-1');
});

test('M2 a patch is a plain synchronous object: mergeContactUpdate accepts it (a Promise or an array would throw there)', async () => {
  const held = { id: 'r', fingerprint: FP, metadata: undefined } as unknown as ContactRecord;
  let patch: { metadata: unknown } | null = null;
  const deps = {
    read: async () => structuredClone(held),
    update: async (_id: string, decide: (e: ContactRecord) => { metadata: unknown } | null) => { patch = decide(structuredClone(held)); return { applied: true }; },
  };
  await contactVisibility(OWNER, deps).setVisible(FP, false);
  assert.equal(typeof (patch as unknown as { then?: unknown }).then, 'undefined');
  assert.doesNotThrow(() => mergeContactUpdate(held, patch as Partial<ContactRecord>));
});

test('R1 a plaintext restore never carries the ANSWER: a shown contact comes back unasked (hidden), a hidden one stays hidden, and a stored flag may only tighten', () => {
  const base = { id: 'row', fingerprint: FP, name: 'N', email: 'e', public_key: 'pk', trust_level: 'trusted', added_at: 't' };
  const restore = (share: Record<string, unknown>) => contactFromPlaintextBackup({ ...base, metadata: { share_settings: share } } as unknown as ContactRecord) as { metadata?: { share_settings?: Record<string, unknown> } };
  for (const answer of ['shown', 'private', 'junk']) {
    const r = restore({ know_choice: answer, per_contact_private: false, open_visibility: true });
    assert.equal(readKnowChoice(r.metadata), 'unasked', `answer ${answer} is dropped`);
    assert.equal(readVisibility(r.metadata), 'hidden', `answer ${answer} cannot show anybody`);
    assert.equal(r.metadata?.share_settings?.open_visibility, true, 'the other settings stay');
  }
  assert.equal(readVisibility(restore({ know_choice: 'shown', per_contact_private: true }).metadata), 'hidden', 'the flag still tightens');
  assert.equal(readVisibility(restore({ per_contact_private: false }).metadata), 'hidden', 'a stored false never shows anybody');
});

test('R2 a plaintext file can never plant "they show me": the stored bit is dropped on restore, so it reads as never heard', () => {
  for (const planted of [{ shown: true, roll: 1, seq: 0 }, { shown: false, roll: 1, seq: 0 }, 'x']) {
    const restored = contactFromPlaintextBackup({ id: 'row', fingerprint: FP, public_key: 'pk', trust_level: 'known', added_at: 't', metadata: { [SHOWS_ME_KEY]: planted, notes: 'keep me' } } as unknown as ContactRecord);
    const md = (restored as { metadata?: Record<string, unknown> }).metadata as Record<string, unknown>;
    assert.equal(readShowsMe(md), 'unknown');
    assert.equal(md.notes, 'keep me', 'only the shows-me key is dropped');
  }
});

test('R3 the drop is wired in the real function (it names the module\'s own constant, not a copy of the string)', () => {
  const store = readFileSync(new URL('../identity/client-store.ts', import.meta.url), 'utf8');
  const fn = store.slice(store.indexOf('export function contactFromPlaintextBackup('), store.indexOf('export type PlaintextImportReport'));
  assert.match(fn, /delete meta\[SHOWS_ME_KEY\]/);
  const names = /import \{([^}]*)\} from '\.\.\/contacts\/contact-visibility'/.exec(store)?.[1] ?? '';
  for (const n of ['KNOW_CHOICE_KEY', 'KNOW_ORIGIN_KEY', 'SHOWS_ME_KEY']) assert.match(names, new RegExp('\\b' + n + '\\b'), n + ' is imported from the module itself, not copied as a string');
  assert.match(fn, /delete kept\[KNOW_CHOICE_KEY\]/, 'the answer is dropped by the module own constant');
  assert.match(fn, /delete kept\[KNOW_ORIGIN_KEY\]/, 'and so is the road');
});

test('R11 a file with an OWN __proto__ key (JSON.parse makes one) carries nothing through: an Object.assign copy reads "never heard"', () => {
  const file = JSON.parse('{"id":"row","fingerprint":"' + FP + '","public_key":"pk","trust_level":"known","added_at":"t","__proto__":{"know_shows_me":{"shown":true,"roll":1,"seq":0}},"metadata":{"__proto__":{"know_shows_me":{"shown":true,"roll":1,"seq":0}},"constructor":{"x":1},"notes":"keep"}}');
  assert.equal(Object.prototype.hasOwnProperty.call(file.metadata, '__proto__'), true, 'the fixture really has an own __proto__ key');
  const restored = contactFromPlaintextBackup(file as ContactRecord) as unknown as { metadata: Record<string, unknown> } & Record<string, unknown>;
  const copy = Object.assign({}, restored.metadata);
  assert.equal(readShowsMe(copy), 'unknown');
  assert.equal(readVisibility(copy), 'hidden', 'nothing was carried: an unasked person reads hidden');
  assert.equal(restored.metadata.notes, 'keep');
});
