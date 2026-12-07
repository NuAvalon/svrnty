// Run: npx tsx --test src/lib/trust/trust-offer.test.ts
//
// Whether the screens OFFER Trust for a person. A person is offered Trust only when the owner holds a pass from them AND has issued one to them (the two facts that make them a mutual contact) and the
// id is a canonical person id. The grant is not part of it (the grant is what Trust makes) and neither is the latch (a blocked contact is hidden by its own check, and the tap and effectiveTrusted still refuse
// and still decide). This is a reader for a screen: it answers false for anything not loaded, so a locked, unread or unreadable mirror can only HIDE the option, never show one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as E from './effective-trust';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const OWNER = '1'.repeat(64);
const OTHER_OWNER = '2'.repeat(64);

const sets = (grants: string[], outbound: string[], issued: string[], latched: string[] = []) => ({
  grants: new Set(grants),
  outbound: new Set(outbound),
  issued: new Set(issued),
  latched: new Set(latched),
});
const readers = (grants: string[], outbound: string[], issued: string[], latched: string[] = []): E.TrustEvidenceReaders => ({
  grants: async () => grants,
  outbound: async () => outbound,
  issued: async () => issued,
  latched: async (_o, c) => c.filter((p) => latched.includes(p)),
});
const offeredIn = (ev: unknown, peer: unknown): boolean => (E as unknown as { trustOfferedIn: (ev: unknown, peer: unknown) => boolean }).trustOfferedIn(ev, peer);
const offered = (owner: string, peer: unknown): boolean => (E as unknown as { trustOffered: (owner: string, peer: unknown) => boolean }).trustOffered(owner, peer);

test('O1 POS: a person both passes name is offered Trust, with or without a grant', () => {
  assert.equal(offeredIn(sets([], [A], [A]), A), true, 'mutual, no grant yet: the point');
  assert.equal(offeredIn(sets([A], [A], [A]), A), true, 'mutual and already granted');
});

test('O2 NEG: each pass alone is not enough, nor the grant alone, nor nothing', () => {
  assert.equal(offeredIn(sets([], [A], []), A), false, 'their pass alone');
  assert.equal(offeredIn(sets([], [], [A]), A), false, 'my pass alone');
  assert.equal(offeredIn(sets([A], [], []), A), false, 'grant alone');
  assert.equal(offeredIn(sets([A], [A], []), A), false, 'grant + their pass');
  assert.equal(offeredIn(sets([A], [], [A]), A), false, 'grant + my pass');
  assert.equal(offeredIn(sets([], [], []), A), false, 'nothing');
});

test('O3 NEG: the passes name someone else', () => {
  assert.equal(offeredIn(sets([], [B], [B]), A), false);
  assert.equal(offeredIn(sets([], [A], [B]), A), false, 'their pass for A, mine for B');
});

test('O4 NEG: an id that is not a canonical person id is never offered, whatever the lists hold', () => {
  const colon = 'aa:'.repeat(31) + 'aa';
  for (const bad of ['A'.repeat(64), colon, 'a'.repeat(40), 'a'.repeat(63), 'a'.repeat(65), '', ' ' + A, 5, null, undefined, {}, [A]]) {
    assert.equal(offeredIn({ ...sets([], [], []), outbound: new Set([bad as string, A]), issued: new Set([bad as string, A]) }, bad), false, JSON.stringify(bad));
  }
});

test('O5 NEG: no evidence at all, or a broken one, offers nothing', () => {
  assert.equal(offeredIn(null, A), false);
  assert.equal(offeredIn(undefined, A), false);
  assert.equal(offeredIn({}, A), false);
  assert.equal(offeredIn({ outbound: new Set([A]) }, A), false, 'only one list present');
  assert.equal(offeredIn({ outbound: [A], issued: [A] }, A), false, 'arrays, not sets');
  assert.equal(offeredIn({ outbound: new Set([A]), issued: 'x' }, A), false);
});

test('O6 the latch and the grant are NOT consulted: a latched mutual person is still offered by this reader (the card hides a blocked contact; the tap and effectiveTrusted decide the rest)', () => {
  assert.equal(offeredIn(sets([], [A], [A], [A]), A), true);
  assert.equal(E.effectiveTrustedIn(sets([A], [A], [A], [A]), A), false, 'and the decision to TRUST still reads the latch');
});

test('O7 the mirror: a loaded owner offers the mutual person and no one else', async () => {
  E.clearTrustMirror();
  assert.equal(await E.loadTrustMirror(OWNER, readers([], [A, B], [A])), true);
  assert.equal(offered(OWNER, A), true);
  assert.equal(offered(OWNER, B), false, 'their pass only');
  assert.equal(E.effectiveTrusted(OWNER, A), false, 'offered is not trusted: no grant');
  E.clearTrustMirror();
});

test('O8 the mirror is per owner and per canonical owner id', async () => {
  E.clearTrustMirror();
  const LETTERS_OWNER = 'ab'.repeat(32); // an owner id whose upper-case spelling differs (OWNER is all digits: its upper-case is itself)
  assert.notEqual(LETTERS_OWNER.toUpperCase(), LETTERS_OWNER);
  assert.equal(await E.loadTrustMirror(LETTERS_OWNER, readers([], [A], [A])), true);
  assert.equal(offered(OTHER_OWNER, A), false, 'another owner has no evidence loaded');
  assert.equal(offered('AB', A), false, 'not an owner id');
  assert.equal(offered(LETTERS_OWNER.toUpperCase(), A), true, 'the owner is lower-cased like everywhere else in the module');
  E.clearTrustMirror();
});

test('O9 fail closed: not loaded, cleared, invalidated, or a failed load all hide the option', async () => {
  E.clearTrustMirror();
  assert.equal(offered(OWNER, A), false, 'nothing loaded');
  assert.equal(await E.loadTrustMirror(OWNER, readers([], [A], [A])), true);
  assert.equal(offered(OWNER, A), true);
  E.invalidateTrustMirror(OWNER);
  assert.equal(offered(OWNER, A), false, 'a write to a list invalidated the mirror');
  assert.equal(await E.loadTrustMirror(OWNER, readers([], [A], [A])), true);
  E.clearTrustMirror();
  assert.equal(offered(OWNER, A), false, 'lock / logout cleared it');
  const failing: E.TrustEvidenceReaders = { ...readers([], [A], [A]), outbound: async () => { throw new Error('locked'); } };
  assert.equal(await E.loadTrustMirror(OWNER, failing), false);
  assert.equal(offered(OWNER, A), false, 'a failed load shows nothing');
});

test('O10 a well-formed load that fails a later check (the latch reader answers nonsense) hides the option too: the mirror is all-or-nothing', async () => {
  E.clearTrustMirror();
  const bad: E.TrustEvidenceReaders = { ...readers([], [A], [A]), latched: async () => 'nope' as never };
  assert.equal(await E.loadTrustMirror(OWNER, bad), false);
  assert.equal(offered(OWNER, A), false);
});

test('O11 offered(owner, peer) never throws, for any odd argument', () => {
  E.clearTrustMirror();
  for (const o of [undefined, null, 5, {}, [], '', OWNER]) for (const p of [undefined, null, 5, {}, [], '', A]) assert.doesNotThrow(() => offered(o as never, p));
});

test('O12 GUARD: the decision to trust is unchanged: effectiveTrustedIn still needs the grant, both passes and no latch', () => {
  assert.equal(E.effectiveTrustedIn(sets([A], [A], [A]), A), true);
  assert.equal(E.effectiveTrustedIn(sets([], [A], [A]), A), false);
  assert.equal(E.effectiveTrustedIn(sets([A], [A], [A], [A]), A), false);
});
