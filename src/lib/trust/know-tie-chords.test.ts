// src/lib/trust/know-tie-chords.test.ts
// Know lines as the trust map's Know layer: when live, the ties REPLACE the disclosed_circle path; the switch is in one place.
// Run: npx tsx --test src/lib/trust/know-tie-chords.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { knowLayerSource, knowTieChords, witnessedPeerChords, type KnowLayerSource, type KnowPair } from './peer-trust-chords';
import { withoutBlockedPeople } from './admit-person';
import { isKnowLinesLive } from './know-lines-live';
import { computeTrustLayout } from './trust-map-layout';
import type { TrustEdge } from './types';

const ANN = 'a1'.repeat(32);
const BEN = 'b2'.repeat(32);
const CAT = 'c3'.repeat(32);
const DAN = 'd4'.repeat(32);
const colon = (fp: string) => fp.toUpperCase().replace(/(..)(?=.)/g, '$1:');

function edge(fp: string, extra: Record<string, unknown> = {}): TrustEdge {
  return {
    id: fp, peer_fingerprint: fp, peer_name: fp, peer_email: '', peer_public_key: '', trusted: false, trusted_since: null,
    last_interaction: '2026-01-01T00:00:00Z', decay_days: 730, trust_history: [], verification: { method: 'none', verified_at: null },
    mutual: { they_trust_me: null, last_sync: null, reciprocal: false }, tags: [], notes: '', connection_channels: [], added_at: '2026-01-01T00:00:00Z',
    per_contact_private: false, // the bit the store's projection gives somebody I answered 'shown' for
    ...extra,
  } as unknown as TrustEdge;
}
/** The old path's shape: I opened visibility toward them, and they disclosed `circle`. */
const old = (fp: string, circle: string[]) => edge(fp, { open_visibility: true, disclosed_circle: circle });
const LIVE = (pairs: KnowPair[] = []): KnowLayerSource => ({ live: true, pairs });
const DARK: KnowLayerSource = { live: false, pairs: [] };
const drawn = (cs: TrustEdge[], know?: KnowLayerSource) => witnessedPeerChords(cs, undefined, undefined, know).map((c) => `${c.layer}:${c.a}|${c.b}`).sort();

test('dark: the default source gives the old path, and a read never turns the switch on', () => {
  assert.equal(isKnowLinesLive(), false);
  assert.deepEqual(knowLayerSource({ state: 'ok', value: [[ANN, BEN]] }), DARK, 'dark keeps no pairs');
  const contacts = [old(ANN, [BEN]), old(BEN, [ANN]), edge(CAT)];
  assert.deepEqual(drawn(contacts), [`know:${ANN}|${BEN}`]);
  assert.deepEqual(drawn(contacts, { live: false, pairs: [[ANN, CAT]] }), [`know:${ANN}|${BEN}`], 'dark ignores pairs passed in');
});

test('live: a tie between two of my contacts draws a Know line; the old visibility settings are not asked', () => {
  const contacts = [edge(ANN), edge(BEN, { open_visibility: false, metadata: { share_settings: { known_visibility: false } } }), edge(CAT)];
  assert.deepEqual(drawn(contacts, LIVE([[ANN, BEN]])), [`know:${ANN}|${BEN}`]);
  assert.deepEqual(drawn(contacts, DARK), [], 'control: the old path draws nothing for them');
});

test('NO FALLBACK: live with no ties (locked, unreadable, not rebuilt yet, withdrawn) draws nothing, even with the old field full', () => {
  const contacts = [old(ANN, [BEN]), old(BEN, [ANN]), old(CAT, [DAN]), old(DAN, [CAT])];
  assert.deepEqual(drawn(contacts, DARK).length, 2, 'control');
  assert.deepEqual(drawn(contacts, LIVE([])), []);
  assert.deepEqual(drawn(contacts, LIVE([[ANN, CAT]])), [`know:${ANN}|${CAT}`], 'exactly the ties, never both sources');
  // The constructor itself, as a build with Know on runs it: the lines of a whole answer and those found so far, and nothing for any other state.
  const value: KnowPair[] = [[ANN, BEN]];
  const reads = [{ state: 'ok', value }, { state: 'reading', value }, { state: 'unreadable' }, undefined, { state: 'unreadable', value }, { state: 'a new one', value }] as never[];
  const before = process.env.NEXT_PUBLIC_KNOW_TEST_BUILD;
  process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = 'true';
  try {
    assert.deepEqual(reads.map((r) => knowLayerSource(r)), [LIVE(value), LIVE(value), LIVE([]), LIVE([]), LIVE([]), LIVE([])]);
  } finally { if (before === undefined) delete process.env.NEXT_PUBLIC_KNOW_TEST_BUILD; else process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = before; }
  assert.deepEqual(reads.map((r) => knowLayerSource(r)), reads.map(() => DARK), 'as shipped');
});

test('who gets no line: blocked in either form, pending, not in my book, a blocked second row in any spelling, two rows of one id', () => {
  const tie: KnowPair[] = [[ANN, BEN]];
  assert.equal(knowTieChords(tie, [edge(ANN), edge(BEN)]).length, 1, 'positive control');
  const cases: [string, TrustEdge[]][] = [
    ['blocked', [edge(ANN, { blocked: true }), edge(BEN)]],
    ['metadata.blocked', [edge(ANN), edge(BEN, { metadata: { blocked: true } })]],
    ['pending connection', [edge(ANN, { connection_status: 'pending' }), edge(BEN)]],
    ['pending intro', [edge(ANN), edge(BEN, { pending_intro: { from: CAT } })]],
    ['one end not in my book', [edge(ANN)]],
    ['neither end in my book', [edge(CAT)]],
    ['a blocked colon-form row', [edge(ANN), edge(BEN), edge(colon(BEN), { blocked: true })]],
    ['a blocked prefix row', [edge(BEN.slice(0, 16), { blocked: true }), edge(ANN), edge(BEN)]],
    ['two open rows of one id', [edge(ANN), edge(BEN), edge(colon(BEN))]],
  ];
  for (const [name, contacts] of cases) assert.deepEqual(knowTieChords(tie, contacts), [], name);
});

test('a person is matched by the full id only: a prefix row, a longer id or an id with stray letters gets no line', () => {
  for (const other of [BEN.slice(0, 16), BEN.slice(0, 63), `${BEN}00`, `${BEN.slice(0, 32)}zz${BEN.slice(32)}`]) assert.deepEqual(knowTieChords([[ANN, BEN]], [edge(ANN), edge(other)]), [], other);
  assert.deepEqual(knowTieChords([[ANN, BEN]], [edge(ANN), edge(colon(BEN))]), [{ a: ANN, b: colon(BEN) }], 'a full id in another spelling is the same person, drawn under its row');
});

test('each pair once, in one order, whichever way it comes; nobody is joined to themselves', () => {
  const contacts = [edge(CAT), edge(ANN), edge(BEN)];
  assert.deepEqual(knowTieChords([[BEN, ANN], [ANN, BEN], [ANN, ANN], [CAT, ANN]], contacts), [{ a: ANN, b: BEN }, { a: ANN, b: CAT }]);
});

test('a trust line stands in front of the Know line of the same pair', () => {
  const lit = [{ presenter: ANN, voucher: BEN, roll: 1 }];
  const out = witnessedPeerChords([edge(ANN), edge(BEN), edge(CAT)], undefined, { live: true, lit }, LIVE([[ANN, BEN], [BEN, CAT]]));
  assert.deepEqual(out.map((c) => `${c.layer}:${c.a}|${c.b}`), [`trust:${ANN}|${BEN}`, `know:${BEN}|${CAT}`]);
});

test('the seed layout pulls together the pairs of the source it is given, and none when lines are withheld', () => {
  const contacts = [ANN, BEN, CAT, DAN].map((f) => edge(f));
  const at = (know?: KnowLayerSource, noBonds = false) => {
    const by = new Map(computeTrustLayout('me', 'Me', contacts, { width: 720, height: 720, know, noBonds }).nodes.map((n) => [n.id, n]));
    return JSON.stringify([ANN, BEN, CAT, DAN].map((f) => [by.get(f)!.x, by.get(f)!.y]));
  };
  assert.notEqual(at(LIVE([[ANN, CAT]])), at(LIVE([])), 'a tie moves its two people');
  assert.equal(at(LIVE([[ANN, CAT]]), true), at(LIVE([])), 'withheld: placed as if there were no tie');
});

const root = process.cwd();
function shipped(): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.tsx?$/.test(n) && !/\.test\.tsx?$/.test(n)) out.push(p);
    }
  };
  walk(join(root, 'src'));
  walk(join(root, 'app'));
  return out;
}

test('[static] the switch is in one place, and the old Know reader is called once, inside it', () => {
  const rel = (p: string) => p.slice(root.length + 1);
  const files = shipped();
  const readers = files.filter((p) => /isKnowLinesLive/.test(readFileSync(p, 'utf8'))).map(rel).sort();
  // The trust map reads it for its layout memory, the two screens with the visibility switch for the words under it.
  assert.deepEqual(readers, ['src/components/GrowGatePanel.tsx', 'src/components/TrustMap.tsx', 'src/components/contacts/ContactVisibilityControl.tsx', 'src/lib/claim-gates.ts', 'src/lib/trust/know-lines-live.ts', 'src/lib/trust/peer-trust-chords.ts']);
  assert.deepEqual(files.filter((p) => /witnessedPeerKnowChords\s*\(/.test(readFileSync(p, 'utf8'))).map(rel), ['src/lib/trust/peer-trust-chords.ts']);
  const chords = readFileSync(join(root, 'src/lib/trust/peer-trust-chords.ts'), 'utf8');
  assert.equal((chords.match(/witnessedPeerKnowChords\(contacts, globals\)/g) ?? []).length, 1);
  assert.match(chords, /source\.live \? knowTieChords\(source\.pairs, contacts\) : witnessedPeerKnowChords\(contacts, globals\)/);
});

test('[static] the map: one source for all three readers, and a blocked person leaves with ALL their rows before any line is worked out', () => {
  const map = readFileSync(join(root, 'src/components/TrustMap.tsx'), 'utf8');
  assert.equal((map.match(/knowLayerSource\(/g) ?? []).length, 1);
  assert.match(map, /const knowSource = useMemo\(\(\) => knowLayerSource\(knowPairs\), \[knowPairs\]\);/);
  assert.equal((map.match(/witnessedPeerChords\(visibleContacts, undefined, undefined, knowSource\)/g) ?? []).length, 2);
  assert.match(map, /know: knowSource,/);
  assert.match(map, /const filtered = withoutBlockedPeople\(contacts\);/);
  assert.match(map, /gateEdgeTransitiveSets\(filtered, heldAffirms, affirmNow\) : filtered;/);
});

test('a blocked person leaves the map with all their rows, and nobody else leaves with them', () => {
  const tie: KnowPair[] = [[ANN, BEN]];
  for (const flagged of [edge(colon(BEN), { blocked: true }), edge(BEN.slice(0, 16), { metadata: { blocked: true } })]) {
    const book = [edge(ANN), edge(BEN), flagged, edge(CAT)];
    assert.deepEqual(withoutBlockedPeople(book).map((c) => c.peer_fingerprint), [ANN, CAT]);
    assert.deepEqual(knowTieChords(tie, withoutBlockedPeople(book)), []);
    assert.equal(knowTieChords(tie, book.filter((c) => c !== flagged)).length, 1, 'why: with only the flagged row taken out, the other row draws');
  }
  assert.equal(withoutBlockedPeople([edge(ANN), edge(BEN)]).length, 2, 'control: nobody blocked, nobody leaves');
});
