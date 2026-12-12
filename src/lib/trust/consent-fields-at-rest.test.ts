// A row written by something that holds no key must not be able to say "open to the Know layer", and the three places that read "open" must agree.
// The owner's consent is: top-level open_visibility / trust_visibility, and the share settings that grant a reveal (open_visibility, trust_visibility,
// share_trusted_circle, share_groups) inside metadata.share_settings. A row at rest or in a file may only TIGHTEN: a restriction it carries
// (per_contact_private, share_card off) is kept, a grant it carries is dropped.
//
// Run: npx tsx --test src/lib/trust/consent-fields-at-rest.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { OWNER_MADE_TOP_LEVEL, stripOwnerMadeState } from './owner-made-state';
import { contactRecordToEdge } from './contact-edge';
import { consentFromRecord } from '@/lib/contacts/share-settings-patch';

const FP = 'ab'.repeat(32);
const SHARE_ALL_ON = {
  open_visibility: true, trust_visibility: true, per_contact_private: false, share_trusted_circle: true, share_groups: true, share_card: true,
};
const planted = () => ({
  id: 'p1', fingerprint: FP, name: 'Planted', trust_level: 'known',
  open_visibility: true, trust_visibility: true,
  metadata: { notes: 'n', share_settings: { ...SHARE_ALL_ON } },
});

test('the strip list names the two top-level consent fields', () => {
  for (const k of ['open_visibility', 'trust_visibility']) assert.ok((OWNER_MADE_TOP_LEVEL as readonly string[]).includes(k), `${k} is on the list`);
});

test('strip: top-level consent goes, every grant inside share_settings goes, and each is counted', () => {
  const { clean, stripped } = stripOwnerMadeState(planted()) as { clean: ReturnType<typeof planted>; stripped: number };
  assert.equal('open_visibility' in clean, false);
  assert.equal('trust_visibility' in clean, false);
  const ss = clean.metadata.share_settings as Record<string, unknown>;
  for (const k of ['open_visibility', 'trust_visibility', 'share_trusted_circle', 'share_groups']) assert.equal(ss[k], false, `share_settings.${k}`);
  assert.equal(stripped, 6, '2 top-level + 4 grants');
});

test('strip: a restriction the row carries is kept (it only tightens), and share_card is left as it was', () => {
  const row = { ...planted(), metadata: { share_settings: { ...SHARE_ALL_ON, per_contact_private: true, share_card: false } } };
  const ss = (stripOwnerMadeState(row).clean as typeof row).metadata.share_settings as Record<string, unknown>;
  assert.equal(ss.per_contact_private, true, 'private stays private');
  assert.equal(ss.share_card, false, 'a share_card that is off stays off');
});

test('strip: a row with no consent is unchanged, counts 0, and the input is never touched', () => {
  const row = { id: 'q', fingerprint: FP, trust_level: 'known', metadata: { share_settings: { share_card: true, open_visibility: false, share_groups: false } } };
  const before = JSON.stringify(row);
  const { clean, stripped } = stripOwnerMadeState(row);
  assert.equal(stripped, 0);
  assert.equal(JSON.stringify(clean), before);
  assert.equal(JSON.stringify(row), before, 'the input is not changed');
});

test('strip: a value that is not the boolean true still counts as a grant (the edge reads it with !!), so it goes too', () => {
  const row = { id: 'n', fingerprint: FP, open_visibility: 'yes', trust_visibility: 1, metadata: { share_settings: { open_visibility: 'yes', trust_visibility: 1, share_groups: 'x', share_trusted_circle: 1 } } };
  const edge = contactRecordToEdge(stripOwnerMadeState(row).clean as never);
  assert.equal(edge.open_visibility, false);
  assert.equal(edge.trust_visibility, false);
  const ss = (stripOwnerMadeState(row).clean as typeof row).metadata.share_settings as Record<string, unknown>;
  for (const k of ['open_visibility', 'trust_visibility', 'share_groups', 'share_trusted_circle']) assert.equal(ss[k], false, k);
  assert.equal(contactRecordToEdge(row as never).open_visibility, true, 'CONTROL: unstripped, the same row reads open');
});

test('NEG: the planted row, after the strip, reads closed through the edge', () => {
  const edge = contactRecordToEdge(stripOwnerMadeState(planted()).clean as never);
  assert.equal(edge.open_visibility, false);
  assert.equal(edge.trust_visibility, false);
});

test('CONTROL: the same planted row, NOT stripped, reads open through the edge (so the NEG above can fail)', () => {
  const edge = contactRecordToEdge(planted() as never);
  assert.equal(edge.open_visibility, true);
  assert.equal(edge.trust_visibility, true);
});

// ---------- one reader for "open" ----------
const CASES: Array<[string, Record<string, unknown>]> = [
  ['top-level true, share_settings false', { open_visibility: true, metadata: { share_settings: { open_visibility: false } } }],
  ['top-level false, share_settings true', { open_visibility: false, metadata: { share_settings: { open_visibility: true } } }],
  ['top-level absent, share_settings true', { metadata: { share_settings: { open_visibility: true } } }],
  ['top-level true, no metadata', { open_visibility: true }],
  ['neither', {}],
  ['top-level true, per_contact_private true', { open_visibility: true, per_contact_private: true }],
  ['share_settings true, private in share_settings', { metadata: { share_settings: { open_visibility: true, per_contact_private: true } } }],
];

test('the consent reader and the edge projection agree on "open" and on "private" for every shape of record', () => {
  for (const [name, rec] of CASES) {
    const edge = contactRecordToEdge({ id: 'r', fingerprint: FP, trust_level: 'trusted', ...rec } as never);
    const consent = consentFromRecord({ trust_level: 'trusted', ...rec } as never);
    assert.equal(consent.openVisibility, edge.open_visibility, `open: ${name}`);
    assert.equal(consent.perContactPrivate, edge.per_contact_private, `private: ${name}`);
  }
});

test('strip: a row with NO share_settings at all gains none (a missing setting is never turned into one), whether metadata exists or not', () => {
  const withMeta = stripOwnerMadeState({ id: 'a', fingerprint: FP, metadata: { notes: 'n' } });
  assert.equal('share_settings' in (withMeta.clean.metadata as object), false, 'no share_settings invented inside metadata');
  assert.equal(withMeta.stripped, 0);
  const bare = stripOwnerMadeState({ id: 'b', fingerprint: FP });
  assert.equal('metadata' in bare.clean, false, 'no metadata invented');
  assert.equal(bare.stripped, 0);
  assert.equal(contactRecordToEdge(withMeta.clean as never).open_visibility, false, 'and it reads closed');
});

test('strip: a per_contact_private that is not the boolean true is left exactly as it was, and the edge still reads it as private', () => {
  for (const held of ['yes', 1, 'true'] as const) {
    const row = { id: 'p', fingerprint: FP, open_visibility: true, metadata: { share_settings: { open_visibility: true, per_contact_private: held } } };
    const clean = stripOwnerMadeState(row).clean as typeof row;
    assert.equal((clean.metadata.share_settings as Record<string, unknown>).per_contact_private, held, `kept as ${JSON.stringify(held)}`);
    const edge = contactRecordToEdge(clean as never);
    assert.equal(edge.per_contact_private, true, `the edge reads ${JSON.stringify(held)} as private`);
    assert.equal(edge.open_visibility, false, 'and the grant is still gone');
  }
});

test('strip: a top-level per_contact_private that is not true is dropped, so a nested true still governs (the edge reads the top level first)', () => {
  for (const planted of [false, 0, '', null] as const) {
    const row = { id: 'q', fingerprint: FP, per_contact_private: planted, metadata: { share_settings: { per_contact_private: true } } };
    assert.equal(contactRecordToEdge(row as never).per_contact_private, planted === null ? true : false, `CONTROL ${JSON.stringify(planted)}: unstripped, a falsy top level wins over the nested true (null falls through)`);
    const { clean, stripped } = stripOwnerMadeState(row);
    assert.equal('per_contact_private' in clean, false, `top-level ${JSON.stringify(planted)} dropped`);
    assert.equal(stripped, planted === null ? 1 : 1, 'counted');
    assert.equal(contactRecordToEdge(clean as never).per_contact_private, true, `after the strip the nested true governs (${JSON.stringify(planted)})`);
    assert.equal(consentFromRecord(clean as never).perContactPrivate, true, 'and so does the consent reader');
  }
});

test('strip: a top-level per_contact_private that is truthy stays (it only tightens), and a missing one is not invented', () => {
  for (const held of [true, 'yes', 1] as const) {
    const kept = stripOwnerMadeState({ id: 'k', fingerprint: FP, per_contact_private: held });
    assert.equal((kept.clean as { per_contact_private?: unknown }).per_contact_private, held, `kept ${JSON.stringify(held)}`);
    assert.equal(kept.stripped, 0);
  }
  const none = stripOwnerMadeState({ id: 'n', fingerprint: FP });
  assert.equal('per_contact_private' in none.clean, false);
  assert.equal(none.stripped, 0);
});
