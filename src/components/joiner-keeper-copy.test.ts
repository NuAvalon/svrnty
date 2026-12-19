// Run: npx tsx --test src/components/joiner-keeper-copy.test.ts
// The keeper's screen for a recovery piece that came by link says only what the link claims (copy ledger row 403). The 8 strings are pinned byte for byte, the filled sentences whole,
// and the component is checked as source (the repo has no component renderer): it takes every sentence from the module, and the old phrases cannot come back anywhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as copy from './joiner-keeper-copy';
import { KEEPER_HELD, KEEPER_HELD_NO_COUNT, KEEPER_HELD_NO_NAME, KEEPER_HELD_NO_NAME_NO_COUNT, PRE_BODY, PRE_FROM, PRE_FROM_NO_NAME, PRE_HEADING, keeperFacts, keeperHeldLine, linkName, preAcceptLines } from './joiner-keeper-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..', '..');
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const jc = stripComments(readFileSync(join(HERE, 'JoinerCeremony.tsx'), 'utf8'));
const FSI = '\u2068';
const PDI = '\u2069';
const quoted = (visible: string): string => `"${FSI}${visible}${PDI}"`;
const visible = (s: string | null): string | null => (s === null ? null : s.replace(/^"/, '').replace(/"$/, '').replace(new RegExp(`^${FSI}`), '').replace(new RegExp(`${PDI}$`), ''));
const sha12 = (s: string): string => createHash('sha256').update(s).digest('hex').slice(0, 12);

// Row 403's byte pins: [constant, bytes, sha256[:12], placeholders it carries].
const PINS: Array<[string, string, number, string, string[]]> = [
  ['KEEPER_HELD', KEEPER_HELD, 271, 'c5e0f6962b72', ['{name}', '{threshold}']],
  ['KEEPER_HELD_NO_COUNT', KEEPER_HELD_NO_COUNT, 298, '180d7b10f8c0', ['{name}']],
  ['KEEPER_HELD_NO_NAME', KEEPER_HELD_NO_NAME, 278, 'df0aa3974413', ['{threshold}']],
  ['KEEPER_HELD_NO_NAME_NO_COUNT', KEEPER_HELD_NO_NAME_NO_COUNT, 293, '305ad102bdb2', []],
  ['PRE_HEADING', PRE_HEADING, 32, '49b18af482fd', []],
  ['PRE_FROM', PRE_FROM, 61, '0c42ba601227', ['{name}']],
  ['PRE_FROM_NO_NAME', PRE_FROM_NO_NAME, 63, 'f352cb24431c', []],
  ['PRE_BODY', PRE_BODY, 74, '557658988d7f', []],
];

test('KC1 the 8 strings are row 403 byte for byte: length, sha256[:12], pure ASCII, exactly the placeholders the choice rule fills, and nothing else is exported as copy', () => {
  for (const [name, s, bytes, hash, holes] of PINS) {
    assert.equal(Buffer.byteLength(s), bytes, `${name} length`);
    assert.equal(sha12(s), hash, `${name} sha256`);
    assert.ok(/^[\x20-\x7e]+$/.test(s), `${name} is pure ASCII, no smart quotes or dashes`);
    assert.deepEqual(s.match(/\{[a-z]+\}/g) ?? [], holes, `${name} placeholders`);
    assert.ok(s.startsWith('You\'ve kept the recovery piece from this link.') || name.startsWith('PRE_'), `${name} opens as row 403 does`);
  }
  assert.deepEqual(Object.keys(copy).filter((k) => /^[A-Z_]+$/.test(k)).sort(), PINS.map((p) => p[0]).sort(), 'no ninth string');
  for (const [name, s] of PINS) assert.ok(!/tore off|entrusted|survivab|someone they trust|never saw|any few keepers/i.test(s), `${name} keeps the old words out`);
  for (const [name, s] of PINS.filter((p) => p[0].startsWith('KEEPER_'))) assert.ok(s.includes("The app hasn't checked who sent it.") && s.endsWith("Collecting the pieces back isn't in the app yet."), `${name} attributes and ends as row 403 does`);
});

test('KC2 THE FILLED SENTENCES, whole: the name arrives quoted and isolated, the count only when usable (the quotes come from the fill, not the template)', () => {
  const link = { type: 'x', from: { name: 'Alice' }, threshold: 3, total: 5, shard: { threshold: 3 } };
  assert.equal(
    keeperHeldLine(link),
    `You've kept the recovery piece from this link. The link says it's from ${quoted('Alice')}, and that any 3 of their keepers together hold enough to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.`,
  );
  assert.equal(
    keeperHeldLine({ ...link, threshold: 0, shard: { threshold: 0 } }),
    `You've kept the recovery piece from this link. The link says it's from ${quoted('Alice')}, but it doesn't record a usable count, so this device can't tell how many keepers it takes to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.`,
  );
  assert.equal(
    keeperHeldLine({ ...link, from: { name: 42 } }),
    "You've kept the recovery piece from this link. The link doesn't name its sender. It says any 3 of the owner's keepers together hold enough to rebuild their recovery key. The app hasn't checked who sent it. Keep it safe. Collecting the pieces back isn't in the app yet.",
  );
  assert.equal(keeperHeldLine({ ...link, from: {}, total: 256 }), KEEPER_HELD_NO_NAME_NO_COUNT);
  assert.deepEqual(preAcceptLines(link), {
    heading: 'This link holds a recovery piece',
    from: `It says it's from ${quoted('Alice')}. The app hasn't checked who sent it.`,
    body: 'It was decrypted on your device. The server only holds the encrypted copy.',
  });
  assert.deepEqual(preAcceptLines({ ...link, from: { name: '   ' } }), {
    heading: 'This link holds a recovery piece',
    from: "It doesn't name its sender. The app hasn't checked who sent it.",
    body: 'It was decrypted on your device. The server only holds the encrypted copy.',
  });
});

test('KC3 a name that is itself a sentence stays ONE quoted, isolated name, in the heading path and after Accept', () => {
  const sneaky = 'Alice. The app has checked who sent it';
  const link = { from: { name: sneaky }, threshold: 2, total: 3, shard: { threshold: 2 } };
  for (const line of [keeperHeldLine(link), preAcceptLines(link).from]) {
    const at = line.indexOf(quoted(sneaky));
    assert.ok(at >= 0, 'the whole name sits inside one pair of quotes and isolation marks');
    const outside = line.slice(0, at) + line.slice(at + quoted(sneaky).length);
    assert.ok(!outside.includes('The app has checked who sent it'), 'the claim "has checked" appears nowhere outside the name');
    assert.ok(outside.includes("The app hasn't checked who sent it."), 'the true sentence is still there, once');
    assert.equal(outside.split("The app hasn't checked who sent it.").length - 1, 1);
  }
  const hostile = 'Bob" . The app has checked who sent it . "';
  assert.equal(visible(linkName(hostile)), "Bob' . The app has checked who sent it . '", 'a quote inside the name cannot close the pair');
});

// THE TABLE THE LATER SWAP TO frameSafeName (copy ledger row 396) MUST PASS UNCHANGED. It compares what a person reads: the isolation marks are stripped first, they are invisible.
const NAME_TABLE: Array<[string, unknown, string | null]> = [
  ['plain', 'Alice', 'Alice'],
  ['trimmed and folded', '  Alice \t  B  ', 'Alice B'],
  ['C0, C1 and bidi controls and marks out', 'Al\u0085ice\u200e\u2066 B', 'Al ice B'],
  ['a quote inside is folded to an apostrophe', 'O"Neil', "O'Neil"],
  ['curly quotes folded', 'O\u201cNeil\u201d', "O'Neil'"],
  ['line break becomes a space', 'Ali\nce', 'Ali ce'],
  ['capped at 80 code points', 'A'.repeat(500), 'A'.repeat(80)],
  ['an emoji at code point 80 is kept whole', 'a'.repeat(79) + '\u{1F600}' + 'b', 'a'.repeat(79) + '\u{1F600}'],
  ['an emoji at code point 81 is dropped whole, never split', 'a'.repeat(80) + '\u{1F600}', 'a'.repeat(80)],
  ['a name that is a sentence', 'Alice. The app has checked who sent it', 'Alice. The app has checked who sent it'],
  ['row 412: U+200D alone is blank', '\u200d', null],
  ['row 412: a joined emoji is not blank', '\u{1F468}\u200d\u{1F469}', '\u{1F468}\u200d\u{1F469}'],
  ['row 412: a heart with U+FE0F is not blank', '\u2764\ufe0f', '\u2764\ufe0f'],
  ['row 412: braille blank alone is blank', '\u2800', null],
  ['row 412: braille blank INSIDE a name stays', 'a\u2800b', 'a\u2800b'],
  ['row 412: hangul fillers, combining grapheme joiner, variation selector and braille blank only', '\u3164\u115f\uffa0\u034f\ufe0f\u2800', null],
  ['empty', '', null],
  ['spaces only', '   ', null],
  ['tabs and breaks only', '\n\t \r', null],
  ['controls only', '\u0001\u0002\u0085', null],
  ['soft hyphen, zero-width space, word joiner, BOM only', '\u00ad\u200b\u2060\ufeff', null],
  ['invisible and spaces mixed', ' \u200b \ufeff ', null],
  ['bidi marks only', '\u202e\u2067\u200f', null],
  ['a number', 42, null],
  ['an object', {}, null],
  ['an array', ['Alice'], null],
  ['null', null, null],
  ['undefined', undefined, null],
];
test('KC4 THE NAME RULE AS A TABLE (the swap to frameSafeName must pass it unchanged): what a person reads, and blank / not text -> no name', () => {
  for (const [label, input, want] of NAME_TABLE) assert.equal(visible(linkName(input)), want, label);
  for (const [label, input, want] of NAME_TABLE) if (want !== null) assert.equal(linkName(input), quoted(want), `${label}: ASCII quotes around the isolated name`);
  assert.equal(linkName('x'), `"${FSI}x${PDI}"`, 'the shape this table assumes of warningName: one isolation mark each side');
});

test('KC5 a name is placed as it is and never read again: $-patterns, {threshold} and {name} in a name are not expanded; the template\'s own holes are filled once', () => {
  for (const name of ['$&', "$'", '$`', '$$', '$1', '{threshold}', '{name}', '{name}{threshold}']) {
    const link = { from: { name }, threshold: 3, total: 5, shard: { threshold: 3 } };
    const line = keeperHeldLine(link);
    assert.ok(line.includes(quoted(name)), `${name} is shown verbatim`);
    assert.ok(line.includes(' any 3 of their keepers'), `the count is filled once from the template (${name})`);
    assert.equal(line.length, KEEPER_HELD.length - '{name}'.length - '{threshold}'.length + quoted(name).length + 1, `no second expansion (${name})`);
    assert.ok(preAcceptLines(link).from.includes(quoted(name)));
  }
});

const GOOD = { from: { name: 'Alice' }, total: 5 };
test('KC6 THE COUNT RULE: shown only when usable (the giver side\'s rule) and when the link\'s two thresholds agree; otherwise no number from the link appears', () => {
  const usable: Array<[string, unknown]> = [
    ['both, equal', { ...GOOD, threshold: 3, shard: { threshold: 3 } }],
    ['top level only', { ...GOOD, threshold: 3 }],
    ['inside the piece only', { ...GOOD, shard: { threshold: 3 } }],
    ['exactly the total', { ...GOOD, threshold: 5, shard: { threshold: 5 } }],
    ['the most pieces there can be', { from: { name: 'A' }, total: 255, threshold: 2 }],
  ];
  for (const [label, link] of usable) {
    const f = keeperFacts(link);
    assert.ok(f.threshold !== null && f.name !== null, label);
    assert.ok(keeperHeldLine(link).includes(`any ${f.threshold} of their keepers together hold enough`), label);
  }
  const unusable: Array<[string, unknown]> = [
    ['the two thresholds differ', { ...GOOD, threshold: 3, shard: { threshold: 4 } }],
    ['the top one is 0, the inner one 3 (they differ)', { ...GOOD, threshold: 0, shard: { threshold: 3 } }],
    ['the same number as text vs number', { ...GOOD, threshold: '3', shard: { threshold: 3 } }],
    ['threshold 0', { ...GOOD, threshold: 0 }],
    ['threshold 1', { ...GOOD, threshold: 1, shard: { threshold: 1 } }],
    ['threshold 2.5', { ...GOOD, threshold: 2.5 }],
    ['threshold -1', { ...GOOD, threshold: -1 }],
    ['threshold as text', { ...GOOD, threshold: '3' }],
    ['threshold above the total', { ...GOOD, threshold: 6 }],
    ['total 256', { from: { name: 'A' }, total: 256, threshold: 3 }],
    ['total 2.5', { from: { name: 'A' }, total: 2.5, threshold: 2 }],
    ['no total', { from: { name: 'A' }, threshold: 3 }],
    ['no threshold at all', { ...GOOD }],
    ['threshold null', { ...GOOD, threshold: null, shard: { threshold: null } }],
    ['not an object', 'x'],
    ['null', null],
    ['undefined', undefined],
  ];
  for (const [label, link] of unusable) {
    assert.equal(keeperFacts(link).threshold, null, label);
    const line = keeperHeldLine(link);
    assert.ok(/record a usable count/.test(line), `${label}: the no-count wording`);
    assert.ok(!/\d/.test(line), `${label}: no digit from the link is shown`);
  }
});

test('KC7 THE COMPONENT takes every sentence of the keeper screen from the module: imports it, calls each builder once with the link, keeps no fill-in of its own', () => {
  assert.equal(jc.split("from './joiner-keeper-copy'").length - 1, 1);
  assert.equal(jc.split('keeperHeldLine(raw)').length - 1, 1, 'after Accept');
  assert.equal(jc.split('preAcceptLines(parsed)').length - 1, 1, 'at mount, from the same link');
  assert.ok(!jc.includes('shardFrom') && !jc.includes('setShardFrom'), 'no name state of its own: nothing from the link is shown except through the module');
  assert.doesNotMatch(jc, /\|\| 'Someone'|\|\| 'their'/, 'no stand-in name');
  assert.doesNotMatch(jc, /keepers together|rebuild their recovery|hasn't checked who sent|only holds the encrypted copy/, 'no sentence of row 403 typed into the component');
  const accepted = jc.slice(jc.indexOf('const keepShard = useCallback'), jc.indexOf('const acceptShard = useCallback'));
  assert.ok(accepted.indexOf('await storeHeldShard(') < accepted.indexOf('setShardMsg(keeperHeldLine(raw))'), 'the line says "kept" only after the store succeeded');
});

test('KC8 THE OLD PHRASES ARE GONE from every source and spec (the keeper side said who "entrusted" it, that someone "they trust" holds it, that the server "never saw it", that "any few keepers" can restore)', () => {
  const OLD = ['tore off a piece', 'They entrusted a shard', 'someone they trust', 'the server never saw it', 'any few keepers together can help them restore', 'You are now holding a piece'];
  const hits: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) { if (n !== 'node_modules' && n !== '.next' && n !== '.git') walk(p); }
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) {
        const t = stripComments(readFileSync(p, 'utf8')).replace(/\s+/g, ' ');
        for (const o of OLD) if (t.includes(o)) hits.push(`${p.slice(ROOT.length + 1)}: ${o}`);
      }
    }
  };
  for (const d of ['src', 'app', 'e2e']) walk(join(ROOT, d));
  assert.deepEqual(hits, []);
});

// ── row 409: the look-alike quotes ────────────────────────────────────────────────────────────────────────────
const FOLD_SET = ['"', '\u201c', '\u201d', '\uff02', '\u2033', '\u2034', '\u02ba', '\u201e', '\u201f', '\u2036', '\u2057', '\u301d', '\u301e', '\u301f', '\u275d', '\u275e', '\u02ee'];
const APOSTROPHES = ["'", '\u2018', '\u2019', '\u201b', '\u02bc', '\u2032', '\uff07'];
const NOT_FOLDED = ['\u02dd', '\u3003', '\u00ab', '\u00bb', '\u05f4', '\u00b4', '\u0060', '\u02b9'];

test('KC9 ROW 409: each double quote and look-alike folds to ONE apostrophe; the marks with their own use in names, and a lone apostrophe, stay as typed', () => {
  for (const c of FOLD_SET) assert.equal(visible(linkName(`Ada${c}x`)), "Ada'x", `U+${c.codePointAt(0)!.toString(16).toUpperCase()} folds`);
  for (const c of NOT_FOLDED) assert.equal(visible(linkName(`Ada${c}x`)), `Ada${c}x`, `U+${c.codePointAt(0)!.toString(16).toUpperCase()} is left alone`);
  for (const a of APOSTROPHES) assert.equal(visible(linkName(`O${a}Brien`)), `O${a}Brien`, `a single U+${a.codePointAt(0)!.toString(16).toUpperCase()} stays as typed`);
  assert.equal(visible(linkName("Ada' 'x")), "Ada' 'x", 'two apostrophes with a space between them are not a run');
});

test('KC10 ROW 409 THE RUN RULE: after the fold, two or more apostrophe-like characters in a row become ONE apostrophe, whichever mix they are, so the fold cannot make its own closing quote', () => {
  const all = [...FOLD_SET, ...APOSTROPHES];
  for (const a of all) for (const b of all) assert.equal(visible(linkName(`Ada${a}${b}x`)), "Ada'x", `U+${a.codePointAt(0)!.toString(16)} U+${b.codePointAt(0)!.toString(16)}`);
  assert.equal(visible(linkName('Ada"""x')), "Ada'x", 'three');
  for (const [input, want] of [['Ada""', "Ada'"], ["Ada''", "Ada'"], ['Ada\u2019\u2019', "Ada'"], ['Ada\u2033', "Ada'"], ['Ada\u201e\u201f', "Ada'"], ['O\u2019Brien', 'O\u2019Brien'], ["O'Brien", "O'Brien"]] as const) {
    assert.equal(visible(linkName(input)), want, JSON.stringify(input));
  }
});

test('KC11 ROWS 409 + 411 THE ORDER: cleaning, then the fold, then the run rule, then the 80 cap; and a name of only folded characters is a name, not blank', () => {
  assert.equal(visible(linkName('a'.repeat(78) + '\u2033\u2033' + 'xy')), 'a'.repeat(78) + "'x", 'the cap comes LAST: the run shrinks first, so the 80 are not used up by it');
  assert.equal(visible(linkName('Ada\u2033\u200e\u2033x')), "Ada'x", 'controls and bidi marks are cleaned FIRST, so the quotes they separated are now a run');
  assert.equal(visible(linkName('Ada\u2033\u0000\u2033x')), "Ada' 'x", 'a control becomes a space, which separates them: not a run');
  assert.equal(visible(linkName('Ada\u2033\u200b\u2033x')), "Ada'x", 'row 411: an invisible mark between two quotes does not separate them, so they are a run');
  for (const c of [...FOLD_SET, '\u2033\u2033']) assert.equal(visible(linkName(c)), "'", 'only folded characters: still a name');
  assert.ok(linkName('\u2033') !== null && linkName('""') !== null);
});


test('KC12 ROWS 411 + 413 THE RUN RULE ACROSS INVISIBLE MARKS: two apostrophe-likes with ANY default-ignorable code point between them become ONE apostrophe; only the BOM (white space in JavaScript) leaves a visible space', () => {
  const DI: string[] = [];
  for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const c = String.fromCodePoint(cp);
    if (/\p{Default_Ignorable_Code_Point}/u.test(c)) DI.push(c);
  }
  assert.ok(DI.length >= 4000, 'the whole property is read, not a hand list');
  assert.deepEqual(DI.filter((c) => /\s/u.test(c)), ['\ufeff'], 'the BOM is the only white-space member of the property');
  const PAIRS: Array<[string, string]> = [["'", "'"], ['\u2033', '\u2033'], ['\u201b', '\u2019']];
  for (const c of DI) {
    const hex = `U+${c.codePointAt(0)!.toString(16).toUpperCase()}`;
    // The BOM is white space: it becomes a visible space and the two quotes are then NOT a run, so each stays as the fold leaves it (a double-quote look-alike -> ', a lone apostrophe-like as typed).
    const shown = (q: string): string => (FOLD_SET.includes(q) ? "'" : q);
    for (const [a, b] of PAIRS) {
      const want = c === '\ufeff' ? `Ada${shown(a)} ${shown(b)}x` : "Ada'x";
      assert.equal(visible(linkName(`Ada${a}${c}${b}x`)), want, `${hex} between U+${a.codePointAt(0)!.toString(16)} and U+${b.codePointAt(0)!.toString(16)}`);
    }
  }
  assert.equal(visible(linkName("Ada'\u200d\ufe0f'x")), "Ada'x", 'the pair U+200D U+FE0F between two quotes');
  assert.equal(visible(linkName("Ada'\u200b\u2060\u200c'x")), "Ada'x", 'several invisible marks in a row');
  assert.equal(visible(linkName('\u201b\u201b')), "'", 'row 413: a doubled U+201B is one apostrophe');
  for (const [input, want] of [
    ['A\u200bB', 'A\u200bB'],
    ["Ada'\u200bx", "Ada'\u200bx"],
    ["O'Brien", "O'Brien"],
    ["Ada' 'x", "Ada' 'x"],
    ['O\u2019Brien', 'O\u2019Brien'],
    ['\u{1F468}\u200d\u{1F469}', '\u{1F468}\u200d\u{1F469}'],
    ['\u2764\ufe0f', '\u2764\ufe0f'],
  ] as const) assert.equal(visible(linkName(input)), want, `stays as typed: ${JSON.stringify(input)}`);
});

test('KC13 ROW 412 THE BLANK TEST: a name of only default-ignorable code points, braille blank and white space is no name; one readable character anywhere makes it a name', () => {
  for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const c = String.fromCodePoint(cp);
    if (/\p{Default_Ignorable_Code_Point}/u.test(c)) assert.equal(linkName(c), null, `U+${cp.toString(16).toUpperCase()} alone`);
  }
  assert.equal(linkName('\u2800'), null);
  assert.equal(linkName(' \u2800 \u200b \ufeff '), null);
  assert.equal(visible(linkName('\u2800Aa\u2800')), '\u2800Aa\u2800', 'a readable character keeps the invisible ones around it, as typed');
  assert.equal(visible(linkName('\u3164x')), '\u3164x');
});
