// The per-person visibility switch ("Show {name} as someone I know") and the one-bit "do they show me" read.
// Governing: the trust-lines design: one switch per person, default ON, and the "tell me" bit.
// The switch is the owner's ANSWER metadata.share_settings.know_choice ('shown' | 'private'), kept in step with the legacy flag per_contact_private: a person nobody asked reads HIDDEN.
// Everything here runs against an in-memory fake of the two store calls the module takes (no IndexedDB); the fake keeps the
// compare-and-swap contract of updateContactIf: decide runs on the record held NOW, may run again on a conflict, and must be pure.
// NEGATIVES FIRST: every refusal and every fail-closed read is pinned before the happy path.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SHOWS_ME_KEY,
  applyVisibility,
  contactVisibility,
  readShowsMe,
  readVisibility,
  type ContactVisibilityDeps,
} from './contact-visibility';

const OWNER = 'a'.repeat(64);
const FP_A = '1'.repeat(64);
const FP_B = '2'.repeat(64);

type Row = { id: string; fingerprint: string; metadata?: unknown };

function fakeStore(rows: Row[], opts: { lockedRead?: boolean; lockedWrite?: boolean; conflictOnce?: boolean } = {}) {
  const book = new Map(rows.map((r) => [r.id, structuredClone(r)]));
  const log = { reads: [] as string[], writes: 0, decideCalls: 0 };
  let conflictLeft = opts.conflictOnce ? 1 : 0;
  const deps: ContactVisibilityDeps = {
    async read(owner, fp) {
      log.reads.push(`${owner}:${fp}`);
      if (opts.lockedRead) throw new Error('Session locked - cannot decrypt contact');
      for (const r of book.values()) if (r.fingerprint === fp) return structuredClone(r);
      return null;
    },
    async update(id, decide) {
      if (opts.lockedWrite) throw new Error('Session locked - cannot write');
      for (;;) {
        const held = book.get(id);
        if (!held) throw new Error('no such row');
        log.decideCalls++;
        const patch = decide(structuredClone(held));
        if (patch === null) return { applied: false };
        if (conflictLeft > 0) { // a second tab wrote meanwhile: the row changed, decide again on the newer record
          conflictLeft--;
          book.set(id, { ...held, metadata: { ...(held.metadata as object), touched_elsewhere: true } });
          continue;
        }
        book.set(id, { ...held, metadata: patch.metadata });
        log.writes++;
        return { applied: true };
      }
    },
  };
  return { deps, book, log };
}

const rec = (fingerprint: string, metadata?: unknown, id = `id-${fingerprint[0]}`): Row => ({ id, fingerprint, metadata });

// ── NEGATIVES ────────────────────────────────────────────────────────────────

test('N1 getVisible: a read that rejects (locked, undecryptable) resolves false, never rejects, never opens a door', async () => {
  const { deps } = fakeStore([rec(FP_A)], { lockedRead: true });
  assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false);
});

test('N2 getVisible: a contact that does not exist is false (not the default true)', async () => {
  const { deps } = fakeStore([rec(FP_A)]);
  assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_B), false);
});

test('N3 getVisible: a malformed per_contact_private is false, one case at a time', async () => {
  for (const bad of ['false', 'true', 0, 1, null, {}, [], 'no']) {
    const { deps } = fakeStore([rec(FP_A, { share_settings: { per_contact_private: bad } })]);
    assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false, `per_contact_private = ${JSON.stringify(bad)}`);
  }
  // a malformed container is unreadable too, not "absent"
  for (const bad of ['x', 5, [], null]) {
    const { deps } = fakeStore([rec(FP_A, { share_settings: bad })]);
    assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false, `share_settings = ${JSON.stringify(bad)}`);
  }
});

test('N4 getVisible: per_contact_private true is hidden', async () => {
  const { deps } = fakeStore([rec(FP_A, { share_settings: { per_contact_private: true } })]);
  assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false);
});

test('N5 a contactId that is not a 64-hex fingerprint never reaches the store: reads are false, the write rejects', async () => {
  const { deps, log } = fakeStore([rec(FP_A)]);
  const cv = contactVisibility(OWNER, deps);
  for (const bad of ['', 'abc', 'AB'.repeat(32), FP_A + '0', ' ' + FP_A, 'id-1', undefined as unknown as string, 5 as unknown as string]) {
    assert.equal(await cv.getVisible(bad), false);
    assert.equal(await cv.xShowsMe(bad), false);
    assert.equal(await cv.canSignIntroduction(bad), false);
    await assert.rejects(() => cv.setVisible(bad, false));
  }
  assert.equal(log.reads.length, 0);
  assert.equal(log.writes, 0);
});

test('N6 xShowsMe: unknown (never received) is false, whether the metadata is absent, empty, or holds other keys', async () => {
  for (const md of [undefined, null, {}, { share_settings: {} }, { notes: 'n' }]) {
    const { deps } = fakeStore([rec(FP_A, md)]);
    assert.equal(await contactVisibility(OWNER, deps).xShowsMe(FP_A), false, JSON.stringify(md));
  }
});

test('N7 xShowsMe: a malformed stored value is false, one case at a time (extra key, wrong types, out of range)', async () => {
  const bads: unknown[] = [
    { shown: 'true', roll: 5, seq: 0 }, { shown: 1, roll: 5, seq: 0 }, { shown: true, roll: -1, seq: 0 }, { shown: true, roll: 2 ** 32, seq: 0 },
    { shown: true, roll: 5.5, seq: 0 }, { shown: true, roll: 5, seq: -1 }, { shown: true, roll: 5 }, { shown: true, roll: 5, seq: 0, extra: 1 },
    [], null, 'x', 7, true,
  ];
  for (const bad of bads) {
    const { deps } = fakeStore([rec(FP_A, { [SHOWS_ME_KEY]: bad })]);
    assert.equal(await contactVisibility(OWNER, deps).xShowsMe(FP_A), false, JSON.stringify(bad));
  }
});

test('N8 xShowsMe: a rejected read is false and resolves; a missing contact is false', async () => {
  const locked = fakeStore([rec(FP_A, { [SHOWS_ME_KEY]: { shown: true, roll: 1, seq: 0 } })], { lockedRead: true });
  assert.equal(await contactVisibility(OWNER, locked.deps).xShowsMe(FP_A), false);
  const { deps } = fakeStore([]);
  assert.equal(await contactVisibility(OWNER, deps).xShowsMe(FP_A), false);
});

test('N9 xShowsMe reads ONLY that contact: another contact\'s bit is never an input', async () => {
  const { deps, log } = fakeStore([
    rec(FP_A, { [SHOWS_ME_KEY]: { shown: false, roll: 3, seq: 0 } }),
    rec(FP_B, { [SHOWS_ME_KEY]: { shown: true, roll: 3, seq: 0 } }),
  ]);
  const cv = contactVisibility(OWNER, deps);
  assert.equal(await cv.xShowsMe(FP_A), false);
  assert.deepEqual(log.reads, [`${OWNER}:${FP_A}`]);
});

test('N10 setVisible: a contact that does not exist rejects (a choice is never silently dropped)', async () => {
  const { deps, log } = fakeStore([rec(FP_A)]);
  await assert.rejects(() => contactVisibility(OWNER, deps).setVisible(FP_B, false));
  assert.equal(log.writes, 0);
});

test('N11 setVisible: a locked book rejects and writes nothing (it must not swallow)', async () => {
  const r1 = fakeStore([rec(FP_A)], { lockedRead: true });
  await assert.rejects(() => contactVisibility(OWNER, r1.deps).setVisible(FP_A, false));
  const r2 = fakeStore([rec(FP_A)], { lockedWrite: true });
  await assert.rejects(() => contactVisibility(OWNER, r2.deps).setVisible(FP_A, false));
  assert.equal(r1.log.writes + r2.log.writes, 0);
});

test('N12 setVisible: if the row now belongs to another person the write is refused, not applied to them', async () => {
  const { deps, book, log } = fakeStore([rec(FP_A)]);
  const swapping: ContactVisibilityDeps = { ...deps, async update(id, decide) { book.set(id, { id, fingerprint: FP_B }); return deps.update(id, decide); } };
  await assert.rejects(() => contactVisibility(OWNER, swapping).setVisible(FP_A, false));
  assert.equal(log.writes, 0);
  assert.equal((book.get('id-1')?.metadata as { share_settings?: unknown } | undefined)?.share_settings, undefined);
});

test('N13 setVisible changes exactly two keys (the answer and the flag): other share settings, other metadata and the shows-me row survive byte for byte', async () => {
  const meta = { share_settings: { share_card: false, share_trusted_circle: true, share_groups: true, open_visibility: true, per_contact_private: false }, notes: 'n', [SHOWS_ME_KEY]: { shown: true, roll: 9, seq: 2 } };
  const { deps, book } = fakeStore([rec(FP_A, structuredClone(meta))]);
  await contactVisibility(OWNER, deps).setVisible(FP_A, false);
  const after = book.get('id-1')!.metadata as typeof meta;
  assert.equal(after.share_settings.per_contact_private, true);
  const { know_choice: answer, ...restOfShare } = after.share_settings as typeof after.share_settings & { know_choice?: string };
  assert.equal(answer, 'private', 'the answer is written with the flag');
  assert.deepEqual({ ...after, share_settings: { ...restOfShare, per_contact_private: false } }, meta, 'every other key survives byte for byte');
});

test('N14 canSignIntroduction is shownByMe and nothing else: the introducer\'s own setting toward me is not an input', async () => {
  for (const mine of [true, false]) {
    for (const theirs of [true, false]) {
      const { deps } = fakeStore([rec(FP_A, { share_settings: { per_contact_private: !mine, know_choice: mine ? 'shown' : 'private' }, [SHOWS_ME_KEY]: { shown: theirs, roll: 1, seq: 0 } })]);
      const cv = contactVisibility(OWNER, deps);
      assert.equal(await cv.canSignIntroduction(FP_A), mine);
      assert.equal(await cv.shownByMe(FP_A), mine);
    }
  }
});

test('N15 the module imports no token module and no client-store (keeps the unit light)', () => {
  const src = readFileSync(new URL('./contact-visibility.ts', import.meta.url), 'utf8');
  const imports = src.split('\n').filter((l) => /^\s*import\b/.test(l) || /\brequire\(/.test(l));
  for (const l of imports) assert.doesNotMatch(l, /token|client-store|know-psi|psi-section|flags/i, l);
});

// ── POSITIVES ────────────────────────────────────────────────────────────────

test('P1 a contact nobody asked about is HIDDEN: no stored setting is never read as shown, and the reader does not read a default constant', async () => {
  for (const md of [undefined, {}, { share_settings: {} }, { share_settings: { open_visibility: false } }, { share_settings: { per_contact_private: false } }]) {
    const { deps } = fakeStore([rec(FP_A, md)]);
    assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false, JSON.stringify(md));
  }
  const src = readFileSync(new URL('./contact-visibility.ts', import.meta.url), 'utf8');
  const readers = src.slice(src.indexOf('export function readKnowChoice('), src.indexOf('export function readShowsMe('));
  assert.ok(readers.length > 200, 'the reader source was found');
  assert.doesNotMatch(readers, /DEFAULT_VISIBLE/, 'the reader decides from the stored answer only');
});

test('P2 round trip: hide, read hidden, show again, read shown; each change is one write', async () => {
  const { deps, log } = fakeStore([rec(FP_A)]);
  const cv = contactVisibility(OWNER, deps);
  await cv.setVisible(FP_A, false);
  assert.equal(await cv.getVisible(FP_A), false);
  await cv.setVisible(FP_A, true);
  assert.equal(await cv.getVisible(FP_A), true);
  assert.equal(log.writes, 2);
});

test('P3 setting the value it already has writes nothing', async () => {
  const { deps, log } = fakeStore([rec(FP_A, { share_settings: { know_choice: 'shown', per_contact_private: false } }), rec(FP_B, { share_settings: { know_choice: 'private', per_contact_private: true } })]);
  const cv = contactVisibility(OWNER, deps);
  await cv.setVisible(FP_A, true); // the answer and the flag already say shown: no write
  await cv.setVisible(FP_B, false); // already private
  assert.equal(log.writes, 0);
});

test('P4 a conflict re-decides on the newer record and keeps the other tab\'s change (decide is pure)', async () => {
  const { deps, book, log } = fakeStore([rec(FP_A, { notes: 'x' })], { conflictOnce: true });
  await contactVisibility(OWNER, deps).setVisible(FP_A, false);
  const md = book.get('id-1')!.metadata as Record<string, unknown>;
  assert.equal(md.touched_elsewhere, true);
  assert.equal((md.share_settings as { per_contact_private: boolean }).per_contact_private, true);
  assert.equal(log.decideCalls, 2);
  assert.equal(log.writes, 1);
});

test('P5 xShowsMe: shown is true, hidden is false, and a stored value is read as stored', async () => {
  const a = fakeStore([rec(FP_A, { [SHOWS_ME_KEY]: { shown: true, roll: 12, seq: 3 } })]);
  assert.equal(await contactVisibility(OWNER, a.deps).xShowsMe(FP_A), true);
  const b = fakeStore([rec(FP_A, { [SHOWS_ME_KEY]: { shown: false, roll: 12, seq: 3 } })]);
  assert.equal(await contactVisibility(OWNER, b.deps).xShowsMe(FP_A), false);
  assert.deepEqual([readShowsMe(undefined), readShowsMe({}), readShowsMe({ [SHOWS_ME_KEY]: { shown: true, roll: 0, seq: 0 } }), readShowsMe({ [SHOWS_ME_KEY]: 'x' })], ['unknown', 'unknown', 'shown', 'unreadable']);
});

test('P6 applyVisibility is pure, sets only the answer and the flag and keeps everything else (the gate builds a NEW record with it)', () => {
  const md = { share_settings: { share_card: true, per_contact_private: false }, notes: 'n' };
  const frozen = JSON.stringify(md);
  const hidden = applyVisibility(md, false) as typeof md;
  assert.equal(JSON.stringify(md), frozen);
  assert.equal(hidden.share_settings.per_contact_private, true);
  assert.equal(hidden.notes, 'n');
  assert.equal(hidden.share_settings.share_card, true);
  assert.equal((hidden.share_settings as { know_choice?: string }).know_choice, 'private');
  assert.deepEqual(applyVisibility(undefined, true), { share_settings: { per_contact_private: false, know_choice: 'shown' } });
  assert.deepEqual(readVisibility(applyVisibility(undefined, false)), 'hidden');
});

test('N16 getVisible: metadata that is not an object at all is false, one case at a time', async () => {
  for (const bad of ['x', 5, true, [], ['share_settings']]) {
    const { deps } = fakeStore([rec(FP_A, bad)]);
    assert.equal(await contactVisibility(OWNER, deps).getVisible(FP_A), false, JSON.stringify(bad));
  }
});

test('N17 setVisible with anything but a boolean rejects and writes nothing', async () => {
  const { deps, log } = fakeStore([rec(FP_A)]);
  const cv = contactVisibility(OWNER, deps);
  for (const bad of ['no', 'false', 0, 1, null, undefined, {}, []]) await assert.rejects(() => cv.setVisible(FP_A, bad as unknown as boolean), JSON.stringify(bad));
  assert.equal(log.writes, 0);
  assert.equal(log.decideCalls, 0);
});

test('NK1 xShowsMeKnown: false ONLY when nothing was ever applied; every stored value, unreadable value, missing contact, bad id and read error is true', async () => {
  const cases: Array<[string, unknown, boolean]> = [
    ['absent metadata', undefined, false], ['empty metadata', {}, false], ['other keys only', { share_settings: {}, notes: 'n' }, false],
    ['stored shown', { [SHOWS_ME_KEY]: { shown: true, roll: 3, seq: 0 } }, true], ['stored hidden', { [SHOWS_ME_KEY]: { shown: false, roll: 3, seq: 0 } }, true],
    ['malformed stored', { [SHOWS_ME_KEY]: { shown: 'yes', roll: 3, seq: 0 } }, true], ['stored garbage', { [SHOWS_ME_KEY]: 'x' }, true],
  ];
  for (const [name, md, want] of cases) {
    const { deps } = fakeStore([rec(FP_A, md)]);
    assert.equal(await contactVisibility(OWNER, deps).xShowsMeKnown(FP_A), want, name);
  }
  const missing = fakeStore([rec(FP_A)]);
  assert.equal(await contactVisibility(OWNER, missing.deps).xShowsMeKnown(FP_B), true, 'missing contact');
  const locked = fakeStore([rec(FP_A)], { lockedRead: true });
  assert.equal(await contactVisibility(OWNER, locked.deps).xShowsMeKnown(FP_A), true, 'read error');
  const bad = fakeStore([rec(FP_A)]);
  for (const id of ['', 'abc', 'AB'.repeat(32), undefined as unknown as string]) assert.equal(await contactVisibility(OWNER, bad.deps).xShowsMeKnown(id), true, `bad id ${String(id)}`);
  assert.equal(bad.log.reads.length, 0, 'a malformed id never reaches the store');
});

test('NK2 the introduce offer for N is open on "never heard" and shut on every other state, built from the three reads', async () => {
  const offer = async (md: unknown, mine: boolean) => {
    const share = { per_contact_private: !mine, know_choice: mine ? 'shown' : 'private' };
    const { deps } = fakeStore([rec(FP_A, md === undefined ? { share_settings: share } : { share_settings: share, ...(md as object) })]);
    const cv = contactVisibility(OWNER, deps);
    return (await cv.getVisible(FP_A)) && ((await cv.xShowsMe(FP_A)) || !(await cv.xShowsMeKnown(FP_A)));
  };
  assert.equal(await offer(undefined, true), true, 'never heard, mine shown');
  assert.equal(await offer({ [SHOWS_ME_KEY]: { shown: true, roll: 1, seq: 0 } }, true), true, 'shows me');
  assert.equal(await offer({ [SHOWS_ME_KEY]: { shown: false, roll: 1, seq: 0 } }, true), false, 'hides me');
  assert.equal(await offer({ [SHOWS_ME_KEY]: 'x' }, true), false, 'unreadable counts as hidden');
  assert.equal(await offer(undefined, false), false, 'I hid them');
  assert.equal(await offer({ [SHOWS_ME_KEY]: { shown: true, roll: 1, seq: 0 } }, false), false, 'I hid them even though they show me');
});

test('NK3 xShowsMeKnown reads ONLY that contact', async () => {
  const { deps, log } = fakeStore([rec(FP_A), rec(FP_B, { [SHOWS_ME_KEY]: { shown: true, roll: 3, seq: 0 } })]);
  await contactVisibility(OWNER, deps).xShowsMeKnown(FP_A);
  assert.deepEqual(log.reads, [`${OWNER}:${FP_A}`]);
});

test('NP1 a pass is a channel credential, never a permission to reveal: the answer ignores every channel state on the record', async () => {
  const channels = { gate_pass: { live: true }, passes: ['p1'], outbound: { live: true }, share_card: true, open_visibility: true, [SHOWS_ME_KEY]: { shown: true, roll: 9, seq: 9 } };
  const { deps } = fakeStore([rec(FP_A, { ...channels, share_settings: { share_card: true, open_visibility: true, per_contact_private: true } })]);
  const cv = contactVisibility(OWNER, deps);
  assert.equal(await cv.getVisible(FP_A), false);
  assert.equal(await cv.shownByMe(FP_A), false);
  assert.equal(await cv.canSignIntroduction(FP_A), false);
  assert.equal(await cv.xShowsMe(FP_A), true, 'what they show me is a separate read and does not open my switch');
});

test('TS4 a stored value is read from OWN keys only: an inherited or copied-in prototype supplies nothing', () => {
  const bit = { shown: true, roll: 1, seq: 0 };
  // An inherited ANSWER must supply nothing: if the reader followed the prototype these would read 'visible', and an unasked person reads 'hidden'.
  const inherited = Object.create({ [SHOWS_ME_KEY]: bit, share_settings: { know_choice: 'shown' } });
  assert.equal(readShowsMe(inherited), 'unknown');
  assert.equal(readVisibility(inherited), 'hidden');
  const polluted = JSON.parse('{"__proto__":{"know_shows_me":{"shown":true,"roll":1,"seq":0},"share_settings":{"know_choice":"shown"}}}');
  const copy = Object.assign({}, polluted);
  assert.equal(readShowsMe(copy), 'unknown');
  assert.equal(readVisibility(copy), 'hidden');
  // the answer is the file's own and the flag only inherited: the flag supplies nothing (an inherited true would hide, an inherited 'x' would be unreadable)
  const own = (flag: unknown) => ({ share_settings: Object.assign(Object.create({ per_contact_private: flag }), { know_choice: 'shown' }) });
  assert.equal(readVisibility(own(true)), 'visible');
  assert.equal(readVisibility(own('x')), 'visible');
  assert.equal(readVisibility({ share_settings: Object.create({ know_choice: 'shown' }) }), 'hidden');
  // the stored bit itself: three OWN keys of other names with the three real names only on a planted prototype (an Object.assign copy of a file with an own
  // __proto__ key makes one), and each real name in turn only inherited with the other two own: none of these is a stored bit
  const planted = Object.assign({}, JSON.parse('{"__proto__":{"shown":true,"roll":1,"seq":1},"a":1,"b":2,"c":3}'));
  assert.equal(readShowsMe({ [SHOWS_ME_KEY]: planted }), 'unreadable');
  for (const name of ['shown', 'roll', 'seq'] as const) {
    const real = { shown: true, roll: 1, seq: 1 };
    const ownKeys: Record<string, unknown> = { a: 0 };
    for (const k of ['shown', 'roll', 'seq'] as const) if (k !== name) ownKeys[k] = real[k];
    const v = Object.assign(Object.create({ [name]: real[name] }), ownKeys);
    assert.equal(readShowsMe({ [SHOWS_ME_KEY]: v }), 'unreadable', `${name} only inherited`);
  }
  assert.equal(readShowsMe({ [SHOWS_ME_KEY]: { shown: true, roll: 1, seq: 1 } }), 'shown', 'the real shape still reads');
  assert.deepEqual(applyVisibility(Object.create({ share_settings: { open_visibility: true } }), false), { share_settings: { per_contact_private: true, know_choice: 'private' } });
});
