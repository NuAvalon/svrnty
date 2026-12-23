// The per-contact `know_choice` ('shown' | 'private') and the ONE reader that turns it into visible / hidden / unreadable.
// A person nobody asked about reads HIDDEN; only the owner's own answer ('shown') makes them visible; per_contact_private === true always wins; a stored per_contact_private:false means NOTHING.
//
// Run: npx tsx --test src/lib/contacts/know-choice.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyVisibility, contactVisibility, readKnowChoice, readVisibility, type ContactLike } from './contact-visibility';
import { applyShareSettingsChange, defaultShareSettings } from './contact-lane';
import { shareSettingsPatch } from './share-settings-patch';
import type { ContactRecord } from '@/lib/identity/client-store';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { applyVerifiedContactUpdate, CONTACT_UPDATE_ALLOWED_FIELDS as APPLY_ALLOWED, CONTACT_UPDATE_FIELD_MAP_KEYS, ContactUpdateApplyRejected, type StoredContact } from './apply-contact-update';
import { CONTACT_UPDATE_ALLOWED_FIELDS as VERIFY_ALLOWED } from '../trust/contact-update';

const FP = 'a'.repeat(64);
const md = (share: Record<string, unknown> | undefined, rest: Record<string, unknown> = {}) => ({ ...rest, ...(share === undefined ? {} : { share_settings: share }) });

test('K1 readKnowChoice: only the owner own two words read as an answer; a missing key is UNASKED; anything else is unreadable', () => {
  assert.equal(readKnowChoice(md({ know_choice: 'shown' })), 'shown');
  assert.equal(readKnowChoice(md({ know_choice: 'private' })), 'private');
  for (const none of [undefined, null, {}, md({}), md({ per_contact_private: false })]) assert.equal(readKnowChoice(none), 'unasked', JSON.stringify(none));
  for (const bad of ['Shown', 1, true, [], {}, 'SHOWN', '', null, 'shown ', 'yes']) assert.equal(readKnowChoice(md({ know_choice: bad })), 'unreadable', JSON.stringify(bad));
  for (const bad of ['x', 1, [], true]) assert.equal(readKnowChoice(bad as never), 'unreadable', `metadata ${JSON.stringify(bad)}`);
  assert.equal(readKnowChoice({ share_settings: 'x' }), 'unreadable');
  assert.equal(readKnowChoice({ share_settings: [] }), 'unreadable');
});

test('K2 readVisibility: only an answered "shown" is visible; unasked and "private" are hidden, never visible by default', () => {
  assert.equal(readVisibility(md({ know_choice: 'shown' })), 'visible');
  assert.equal(readVisibility(md({ know_choice: 'shown', per_contact_private: false })), 'visible');
  for (const m of [undefined, null, {}, md({}), md({ know_choice: 'private' })]) assert.equal(readVisibility(m), 'hidden', JSON.stringify(m));
});

test('K3 per_contact_private === true ALWAYS wins, whatever know_choice holds (even a value that cannot be read)', () => {
  for (const kc of ['shown', 'private', undefined, 'junk', 7]) {
    const s: Record<string, unknown> = { per_contact_private: true };
    if (kc !== undefined) s.know_choice = kc;
    assert.equal(readVisibility(md(s)), 'hidden', String(kc));
  }
});

test('K4 a stored per_contact_private:false means NOTHING: it never makes an unasked person visible', () => {
  assert.equal(readVisibility(md({ per_contact_private: false })), 'hidden');
  assert.equal(readVisibility(md({ per_contact_private: false, know_choice: 'private' })), 'hidden');
});

test('K5 unreadable stays unreadable, and callers treat it as hidden: a malformed container, a non-boolean per_contact_private, or a malformed know_choice with nothing that wins', () => {
  for (const m of ['x', 1, [], { share_settings: 'x' }, { share_settings: [] }, md({ per_contact_private: 'yes' }), md({ per_contact_private: 0 }), md({ per_contact_private: null }), md({ per_contact_private: 'yes', know_choice: 'shown' }), md({ know_choice: 'maybe' }), md({ know_choice: 1 })]) {
    assert.equal(readVisibility(m as never), 'unreadable', JSON.stringify(m));
  }
});

test('K6 only OWN keys are read: an inherited know_choice or per_contact_private (a polluted copy) supplies nothing', () => {
  const inheritedShown = { share_settings: Object.create({ know_choice: 'shown' }) };
  assert.equal(readKnowChoice(inheritedShown), 'unasked');
  assert.equal(readVisibility(inheritedShown), 'hidden');
  const inheritedPrivate = { share_settings: Object.create({ per_contact_private: true }) as Record<string, unknown> };
  inheritedPrivate.share_settings.know_choice = 'shown';
  assert.equal(readVisibility(inheritedPrivate), 'visible', 'an inherited per_contact_private is not read, the own know_choice is');
});

test('K7 applyVisibility writes the answer AND the legacy flag together, keeps every other key, and the reader agrees', () => {
  const base = { tags: ['x'], share_settings: { other: 1, per_contact_private: false, know_choice: 'junk' } };
  const shown = applyVisibility(base, true) as { share_settings: Record<string, unknown>; tags: string[] };
  assert.deepEqual(shown.share_settings, { other: 1, per_contact_private: false, know_choice: 'shown' });
  assert.deepEqual(shown.tags, ['x']);
  assert.equal(readVisibility(shown), 'visible');
  const priv = applyVisibility(shown, false) as { share_settings: Record<string, unknown> };
  assert.deepEqual(priv.share_settings, { other: 1, per_contact_private: true, know_choice: 'private' });
  assert.equal(readVisibility(priv), 'hidden');
  assert.deepEqual(applyVisibility(undefined, true), { share_settings: { per_contact_private: false, know_choice: 'shown' } });
  assert.deepEqual(applyVisibility('junk', false), { share_settings: { per_contact_private: true, know_choice: 'private' } });
});

// ---- setVisible against a fake book: when it writes and when it does not ----
function book(metadata: unknown) {
  const row: ContactLike = { id: 'row1', fingerprint: FP, metadata };
  let writes = 0;
  const cv = contactVisibility('o'.repeat(64), {
    read: async () => row,
    update: async (_id, decide) => { const p = decide(row); if (p) { row.metadata = p.metadata; writes++; return { applied: true }; } return { applied: false }; },
  });
  return { row, cv, writes: () => writes };
}

test('K8 setVisible on an UNASKED person writes the answer in BOTH directions (a tap on "private" must still be recorded, or the person is asked again)', async () => {
  for (const visible of [true, false]) {
    for (const start of [undefined, {}, md({}), md({ per_contact_private: false })]) {
      const b = book(start);
      await b.cv.setVisible(FP, visible);
      assert.equal(b.writes(), 1, `visible=${visible} start=${JSON.stringify(start)}`);
      assert.equal(readKnowChoice(b.row.metadata), visible ? 'shown' : 'private');
      assert.equal(readVisibility(b.row.metadata), visible ? 'visible' : 'hidden');
      assert.equal(await b.cv.getVisible(FP), visible);
    }
  }
});

test('K9 setVisible writes nothing only when the answer AND the legacy flag already say the same thing', async () => {
  const same = [
    [md({ know_choice: 'shown', per_contact_private: false }), true],
    [md({ know_choice: 'private', per_contact_private: true }), false],
  ] as const;
  for (const [start, visible] of same) { const b = book(start); await b.cv.setVisible(FP, visible); assert.equal(b.writes(), 0, JSON.stringify(start)); }
  const differs = [
    [md({ know_choice: 'shown', per_contact_private: true }), true], // the flag disagrees: the tap repairs it
    [md({ know_choice: 'shown' }), true], // no flag at all
    [md({ know_choice: 'private' }), false], // legacy readers would read this as shown
    [md({ know_choice: 'private', per_contact_private: false }), false],
    [md({ know_choice: 'junk', per_contact_private: false }), true],
  ] as const;
  for (const [start, visible] of differs) {
    const b = book(start);
    await b.cv.setVisible(FP, visible);
    assert.equal(b.writes(), 1, JSON.stringify(start));
    assert.equal(readVisibility(b.row.metadata), visible ? 'visible' : 'hidden');
    assert.equal((b.row.metadata as { share_settings: { per_contact_private: boolean } }).share_settings.per_contact_private, !visible);
  }
});

test('K10 the one-bit readers fail closed: an unasked or unreadable contact, a missing one and a bad id are all false', async () => {
  assert.equal(await book(undefined).cv.getVisible(FP), false);
  assert.equal(await book(md({ know_choice: 'junk' })).cv.shownByMe(FP), false);
  assert.equal(await book(md({ know_choice: 'junk' })).cv.canSignIntroduction(FP), false);
  assert.equal(await book(md({ know_choice: 'shown' })).cv.shownByMe(FP), true);
  assert.equal(await book(md({ know_choice: 'shown', per_contact_private: true })).cv.getVisible(FP), false);
  assert.equal(await book(md({ know_choice: 'shown' })).cv.getVisible('not-a-fingerprint'), false);
});

test('K11 the share-settings save carries the owner ANSWER through untouched: it never erases it, never invents it, and the screen cannot set it', () => {
  const seen = defaultShareSettings();
  for (const held of [{ know_choice: 'shown' }, { know_choice: 'private' }, { know_choice: 'junk' }]) {
    for (const trusted of [true, false]) {
      const out = applyShareSettingsChange(held as never, seen, { ...seen, share_card: false, per_contact_private: true }, trusted) as unknown as Record<string, unknown>;
      assert.equal(out.know_choice, held.know_choice, `held ${held.know_choice}, trusted ${trusted}`);
      assert.equal(out.share_card, false, 'the change itself still lands');
    }
  }
  const untouched = applyShareSettingsChange({ share_card: true }, seen, { ...seen, share_card: false }, true) as unknown as Record<string, unknown>;
  assert.equal('know_choice' in untouched, false, 'an unasked person stays unasked: no key is invented');
  // a value smuggled in through the screen's own object (next) is never taken: only the held record speaks
  const smuggled = applyShareSettingsChange({}, seen, { ...seen, know_choice: 'shown' } as never, true) as unknown as Record<string, unknown>;
  assert.equal('know_choice' in smuggled, false);
  const smuggledOver = applyShareSettingsChange({ know_choice: 'private' } as never, seen, { ...seen, know_choice: 'shown' } as never, true) as unknown as Record<string, unknown>;
  assert.equal(smuggledOver.know_choice, 'private');
});

test('K12 through the real patch: saving the share settings of a person the owner chose to show leaves them shown, and an unasked person unasked', () => {
  const seen = defaultShareSettings();
  const next = { ...seen, share_trusted_circle: true };
  const shown = { id: 'r', fingerprint: FP, metadata: { notes: 'n', share_settings: { know_choice: 'shown', per_contact_private: false } } } as unknown as ContactRecord;
  const p1 = shareSettingsPatch(shown, seen, next).metadata as Record<string, unknown>;
  assert.equal(readVisibility(p1), 'visible');
  assert.equal(p1.notes, 'n');
  const unasked = { id: 'r', fingerprint: FP, metadata: { share_settings: {} } } as unknown as ContactRecord;
  assert.equal(readKnowChoice(shareSettingsPatch(unasked, seen, next).metadata), 'unasked');
});

test('K13 the OTHER person cannot set the answer: a contact.update may not name know_choice, share_settings or metadata, and an allowed field with such keys beside it changes nothing', () => {
  for (const name of ['know_choice', 'share_settings', 'metadata', 'per_contact_private']) {
    assert.equal(APPLY_ALLOWED.has(name), false, `apply allowlist: ${name}`);
    assert.equal(VERIFY_ALLOWED.has(name), false, `verify allowlist: ${name}`);
    assert.equal(CONTACT_UPDATE_FIELD_MAP_KEYS.has(name), false, `field map: ${name}`);
  }
  const held: StoredContact = { id: 'r', fingerprint: FP, name: 'N', email: '', public_key: 'pk', trust_level: 'known', added_at: 't', version: 0, metadata: { share_settings: { know_choice: 'private', per_contact_private: true } } };
  for (const field of ['know_choice', 'share_settings', 'metadata']) {
    assert.throws(() => applyVerifiedContactUpdate(held, { fingerprint: FP, epoch: 0, version: 1, changed_fields: [field], delta: { [field]: { know_choice: 'shown' }, know_choice: 'shown' } }, 't2'),
      (e: unknown) => e instanceof ContactUpdateApplyRejected && (e as { reason?: string }).reason === 'field-not-allowed', field);
  }
  const { next } = applyVerifiedContactUpdate(held, { fingerprint: FP, epoch: 0, version: 1, changed_fields: ['note'], delta: { note: 'hello', know_choice: 'shown', share_settings: { know_choice: 'shown', per_contact_private: false }, metadata: { share_settings: { know_choice: 'shown' } } } }, 't2');
  assert.equal(readKnowChoice(next.metadata), 'private', 'the held answer stands');
  assert.equal(readVisibility(next.metadata), 'hidden');
  assert.equal(held.metadata && readKnowChoice(held.metadata), 'private', 'the input record is not mutated');
});

test('K14 (axis) the answer is named in exactly the files that read, write, carry or strip it; a NEW file that names it fails here until somebody decides which it is', () => {
  const root = join(new URL('../../..', import.meta.url).pathname, 'src');
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      if (n === 'node_modules') continue;
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n) && /know_choice|KNOW_CHOICE_KEY/.test(readFileSync(p, 'utf8'))) out.push(relative(root, p));
    }
  };
  walk(root);
  assert.deepEqual(out.sort(), [
    'lib/contacts/ask-once.ts', // the ask-once question: decides from the answer on the row and writes it only through applyVisibility
    'lib/contacts/contact-lane.ts', // carries the HELD answer through the share-settings save (never from the screen)
    'lib/contacts/contact-visibility.ts', // the reader, the writer (applyVisibility) and the key
    'lib/contacts/visibility-default.ts', // the type of the start value (comment + KnowChoice)
    'lib/identity/client-store.ts', // strips it from a file (contactFromPlaintextBackup); leaves it out of the keyless match; the default record's comments
  ]);
});


test('K15 "pending" (a contact added while no default was chosen) reads PENDING, is told apart from unasked and from private, and is HIDDEN everywhere', () => {
  assert.equal(readKnowChoice(md({ know_choice: 'pending' })), 'pending');
  assert.equal(readVisibility(md({ know_choice: 'pending' })), 'hidden');
  assert.equal(readVisibility(md({ know_choice: 'pending', per_contact_private: false })), 'hidden', 'a stored false adds nothing');
  assert.equal(readVisibility(md({ know_choice: 'pending', per_contact_private: true })), 'hidden');
  for (const near of ['Pending', 'PENDING', 'pending ', 'pend', '']) assert.equal(readKnowChoice(md({ know_choice: near })), 'unreadable', JSON.stringify(near));
});

test('K16 only the owner\'s own switch moves "pending": applyVisibility(true) answers shown, applyVisibility(false) answers private; no other key of the record is lost', () => {
  const m = md({ know_choice: 'pending', other: 1 }, { keep: 'me' });
  const on = applyVisibility(m, true) as { keep: string; share_settings: Record<string, unknown> };
  const off = applyVisibility(m, false) as { keep: string; share_settings: Record<string, unknown> };
  assert.equal(readKnowChoice(on), 'shown');
  assert.equal(readKnowChoice(off), 'private');
  for (const r of [on, off]) { assert.equal(r.keep, 'me'); assert.equal(r.share_settings.other, 1); }
});
