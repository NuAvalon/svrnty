// src/lib/trust/trust-line-chords.test.ts
// Trust lines as the trust map's trust layer: when live they REPLACE the they_trust path for the trust layer (Know
// chords unchanged), through the same render checks; the switch is in one place.
// Run: npx tsx --test src/lib/trust/trust-line-chords.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  peerTrustNeighbors,
  trustLayerSource,
  trustLineChords,
  witnessedPeerChords,
  type TrustLayerSource,
} from './peer-trust-chords';
import type { LitLine } from './trust-line-matcher';
import { isTrustLinesLive } from './trust-lines-live';
import type { TrustEdge } from './types';

const BOB = '1'.repeat(64);
const CAROL = '3'.repeat(64);
const DAVE = '5'.repeat(64);
const EVE = '7'.repeat(64);
const SALLY = '9'.repeat(64);
const ZED = 'f'.repeat(64); // has letters: the case checks need one (the others are all digits)
const R = 20061;

function edge(fp: string, extra: Partial<TrustEdge> & Record<string, unknown> = {}): TrustEdge {
  return {
    id: fp,
    peer_fingerprint: fp,
    peer_name: fp,
    peer_email: '',
    peer_public_key: '',
    trusted: false,
    trusted_since: null,
    last_interaction: new Date().toISOString(),
    decay_days: 730,
    trust_history: [],
    verification: { method: 'none', verified_at: null },
    mutual: { they_trust_me: null, last_sync: null, reciprocal: false },
    tags: [],
    notes: '',
    connection_channels: [],
    added_at: new Date().toISOString(),
    ...extra,
  } as TrustEdge;
}

/** The old path's full shape: trusted both ways, open visibility, they_trust naming the other. */
function oldPath(fp: string, theyTrust: string[], extra: Record<string, unknown> = {}): TrustEdge {
  return edge(fp, {
    trusted: true,
    open_visibility: true,
    they_trust: theyTrust,
    mutual: { they_trust_me: true, last_sync: new Date().toISOString(), reciprocal: true },
    ...extra,
  });
}

const line = (p: string, v: string): LitLine => ({ presenter: p < v ? p : v, voucher: p < v ? v : p, roll: R });
const LIVE = (lit: LitLine[] = []): TrustLayerSource => ({ live: true, lit });
const DARK: TrustLayerSource = { live: false, lit: [] };
const pairs = (cs: { a: string; b: string; layer?: string }[]) => cs.map((c) => `${c.layer ?? 'trust'}:${c.a}|${c.b}`).sort();

test('the flag is dark, and the default source reads it: with no source passed the chords are the old path, unchanged', () => {
  assert.equal(isTrustLinesLive(), false);
  assert.deepEqual(trustLayerSource(), { live: false, lit: [] });
  assert.deepEqual(trustLayerSource({ state: 'ok', value: [line(BOB, CAROL)] }), { live: false, lit: [] }, 'a read never turns it on, and dark keeps no lines');
  const contacts = [oldPath(BOB, [CAROL]), oldPath(CAROL, [BOB])];
  assert.deepEqual(pairs(witnessedPeerChords(contacts)), [`trust:${BOB}|${CAROL}`]);
  assert.deepEqual(witnessedPeerChords(contacts), witnessedPeerChords(contacts, undefined, DARK));
});

test('live: a lit line between two of my contacts draws a trust chord; they need no they_trust, open visibility or trust', () => {
  const contacts = [edge(BOB), edge(CAROL), edge(DAVE)];
  assert.deepEqual(witnessedPeerChords(contacts, undefined, LIVE([line(BOB, CAROL)])), [{ a: BOB, b: CAROL, layer: 'trust' }]);
  assert.deepEqual(witnessedPeerChords(contacts, undefined, DARK), [], 'control: the old path draws nothing for them');
});

test('withdrawn through trust lines but still in they_trust: no chord with the flag on, the chord is back with it off', () => {
  const contacts = [oldPath(BOB, [CAROL]), oldPath(CAROL, [BOB])];
  assert.deepEqual(witnessedPeerChords(contacts, undefined, LIVE([])), [], 'live: the old source is not read for the trust layer');
  assert.deepEqual([...peerTrustNeighbors(BOB, contacts, undefined, LIVE([]))], []);
  assert.deepEqual(pairs(witnessedPeerChords(contacts, undefined, DARK)), [`trust:${BOB}|${CAROL}`], 'dark: the old path, unchanged');
  assert.deepEqual([...peerTrustNeighbors(BOB, contacts, undefined, DARK)], [CAROL]);
});

test('one source per flag value, never mixed: live = exactly the lit lines, dark = exactly they_trust, for chords and neighbours alike', () => {
  // The old path joins Dave and Eve; the trust lines join Bob and Carol. Each source alone gives a different pair.
  const contacts = [edge(BOB), edge(CAROL), oldPath(DAVE, [EVE]), oldPath(EVE, [DAVE])];
  const lit = [line(BOB, CAROL)];
  assert.deepEqual(pairs(witnessedPeerChords(contacts, undefined, LIVE(lit))), [`trust:${BOB}|${CAROL}`]);
  assert.deepEqual(pairs(witnessedPeerChords(contacts, undefined, { live: false, lit })), [`trust:${DAVE}|${EVE}`], 'dark ignores lines passed in');
  assert.deepEqual([...peerTrustNeighbors(BOB, contacts, undefined, LIVE(lit))], [CAROL]);
  assert.deepEqual([...peerTrustNeighbors(DAVE, contacts, undefined, LIVE(lit))], []);
  assert.deepEqual([...peerTrustNeighbors(DAVE, contacts, undefined, DARK)], [EVE]);
  assert.deepEqual([...peerTrustNeighbors(BOB, contacts, undefined, DARK)], []);
});

test('NO FALLBACK: live with a locked or unreadable store, or no read, draws no trust chord at all, even with they_trust holding Bob', () => {
  const contacts = [oldPath(BOB, [CAROL]), oldPath(CAROL, [BOB])];
  assert.deepEqual(witnessedPeerChords(contacts, undefined, { live: true, lit: [] }), []);
  assert.deepEqual([...peerTrustNeighbors(BOB, contacts, undefined, { live: true, lit: [] })], []);
  // trustLayerSource is the only constructor callers use: only an 'ok' read carries lines (a locked session reads as
  // 'unreadable'). Its live arm can't run while the flag is dark, so the same rule is pinned on its source below.
  const chords = readFileSync(join(process.cwd(), 'src/lib/trust/peer-trust-chords.ts'), 'utf8');
  assert.match(chords, /return \{ live, lit: live && read\?\.state === 'ok' \? read\.value : \[\] \};/);
});

test('same render checks: blocked (either form), pending, not in my book, or any ineligible record for that fingerprint: no chord', () => {
  const lit = [line(BOB, CAROL)];
  const ok = [edge(BOB), edge(CAROL)];
  assert.equal(trustLineChords(lit, ok).length, 1, 'positive control');
  const cases: [string, TrustEdge[]][] = [
    ['blocked', [edge(BOB, { blocked: true }), edge(CAROL)]],
    ['metadata.blocked', [edge(BOB), edge(CAROL, { metadata: { blocked: true } })]],
    ['pending connection', [edge(BOB, { connection_status: 'pending' }), edge(CAROL)]],
    ['pending intro', [edge(BOB), edge(CAROL, { pending_intro: { from: DAVE } })]],
    ['one end not in my book', [edge(BOB)]],
    ['no ends in my book', [edge(DAVE)]],
    ['a second, blocked record for the same fingerprint', [edge(BOB), edge(CAROL), edge(CAROL, { id: 'dup', blocked: true })]],
    ['a blocked record before an eligible one', [edge(BOB, { id: 'dup', blocked: true }), edge(BOB), edge(CAROL)]],
  ];
  for (const [name, contacts] of cases) assert.deepEqual(trustLineChords(lit, contacts), [], name);
});

test('each pair once, ordered by fingerprint, matched case-insensitively; a line to oneself draws nothing', () => {
  const contacts = [edge(ZED.toUpperCase()), edge(CAROL), edge(SALLY)];
  const lit = [line(CAROL, ZED), line(ZED, CAROL), { presenter: CAROL, voucher: CAROL, roll: R }, line(CAROL, SALLY)];
  assert.deepEqual(trustLineChords(lit, contacts), [
    { a: CAROL, b: ZED.toUpperCase() },
    { a: CAROL, b: SALLY },
  ]);
  // A line handed in the other way round, or in upper case, is the same pair, still ordered by fingerprint.
  assert.deepEqual(trustLineChords([{ presenter: SALLY, voucher: CAROL, roll: R }], contacts), [{ a: CAROL, b: SALLY }]);
  assert.deepEqual(trustLineChords([{ presenter: ZED.toUpperCase(), voucher: CAROL, roll: R }], contacts), [{ a: CAROL, b: ZED.toUpperCase() }]);
  assert.deepEqual(trustLineChords([{ presenter: CAROL, voucher: ZED.toUpperCase(), roll: R }], contacts), [{ a: CAROL, b: ZED.toUpperCase() }]);
});

test('live: a trust line supersedes a Know chord for the same pair, and Know chords elsewhere are unchanged', () => {
  const know = (fp: string, other: string) => edge(fp, { open_visibility: true, disclosed_circle: [other] });
  const contacts = [know(BOB, CAROL), know(CAROL, BOB), know(DAVE, EVE), know(EVE, DAVE)];
  const knowOnly = pairs(witnessedPeerChords(contacts, undefined, LIVE([])));
  assert.deepEqual(knowOnly, [`know:${BOB}|${CAROL}`, `know:${DAVE}|${EVE}`]);
  assert.deepEqual(pairs(witnessedPeerChords(contacts, undefined, LIVE([line(BOB, CAROL)]))), [`know:${DAVE}|${EVE}`, `trust:${BOB}|${CAROL}`]);
  assert.deepEqual(pairs(witnessedPeerChords(contacts, undefined, DARK)), knowOnly, 'Know is the same with the flag off');
});

test('[static] the switch is in one place: only peer-trust-chords picks the trust layer (claim-gates re-exports the flag; the trust map reads it for its layout memory only) or calls the old trust-chord reader', () => {
  const src = join(process.cwd(), 'src');
  const files: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) files.push(p);
    }
  };
  walk(src);
  const rel = (p: string) => p.slice(src.length + 1);
  const readers = files.filter((p) => /trust-lines-live|isTrustLinesLive/.test(readFileSync(p, 'utf8'))).map(rel).sort();
  // The trust map reads it too, but only to keep its layout off the disk (session-layout.test.ts pins that use).
  assert.deepEqual(readers, ['components/TrustMap.tsx', 'lib/claim-gates.ts', 'lib/trust/peer-trust-chords.ts', 'lib/trust/trust-lines-live.ts']);
  const oldReader = files.filter((p) => /witnessedPeerTrustChords\s*\(/.test(readFileSync(p, 'utf8'))).map(rel);
  assert.deepEqual(oldReader, ['lib/trust/peer-trust-chords.ts']);
  const chords = readFileSync(join(src, 'lib/trust/peer-trust-chords.ts'), 'utf8');
  assert.equal((chords.match(/witnessedPeerTrustChords\(contacts, globals\)/g) ?? []).length, 1, 'called once, inside the switch');
  assert.match(chords, /source\.live \? trustLineChords\(source\.lit, contacts\) : witnessedPeerTrustChords\(contacts, globals\)/);
  assert.match(chords, /const live = isTrustLinesLive\(\);\n  return \{ live, lit:/, 'the source reads the flag (equivalent while it is dark, so pinned here)');
  assert.match(chords, /export function trustLayerSource\(read\?: TrustLinesRead\): TrustLayerSource/, 'built only from a read result, never a LitLine array');
});

test('[static] the four places that draw trust chords pass no read today, so with the flag live they all draw none (fail closed)', () => {
  // When the map wiring passes lines, ALL FOUR take ONE trustLayerSource(read) made once per render, so the springs,
  // the drawn chords, the layout and the focus ring can never disagree; that change updates this list.
  const src = join(process.cwd(), 'src');
  const files: string[] = [];
  const walk = (d: string) => {
    for (const n of readdirSync(d)) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) files.push(p);
    }
  };
  walk(src);
  const calls: string[] = [];
  for (const p of files) {
    const rel = p.slice(src.length + 1);
    if (rel === 'lib/trust/peer-trust-chords.ts') continue;
    for (const m of readFileSync(p, 'utf8').matchAll(/\b(witnessedPeerChords|peerTrustNeighbors)\(([^)]*)\)/g)) calls.push(`${rel}: ${m[0]}`);
  }
  assert.deepEqual(calls.sort(), [
    'components/TrustMap.tsx: witnessedPeerChords(visibleContacts, undefined, undefined, knowSource)',
    'components/TrustMap.tsx: witnessedPeerChords(visibleContacts, undefined, undefined, knowSource)',
    'lib/trust/constellation.ts: peerTrustNeighbors(focusId, contacts)',
    'lib/trust/trust-map-layout.ts: witnessedPeerChords(contacts, undefined, undefined, opts.know)',
  ]);
});
