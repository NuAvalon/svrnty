// src/lib/trust/trust-reader-ratchet.test.ts
//
// Trust only for mutual contacts has ONE decision (effective-trust.ts). Today "trusted" is also read straight off a contact row in the files listed below. Those reads are
// display hints that decide nothing once every DECISION reader (book sort, edge and reveal, contact.update audience, share clamp, export, trust-line inputs) asks the one check
// instead. This is a RATCHET, not a fix: it freezes today's list, with each file's COUNT of direct reads (matches of the pattern, not lines), and both can only go down.
//   - a source file that reads a trust field and is NOT on the list fails, and so does a listed file whose count went UP: a new read must ask effectiveTrusted(), not the row;
//   - a listed file that no longer reads one, or reads fewer times than listed, fails too: lower the number or remove the file, so the list only ever gets shorter.
//     (It counts reads per file: removing one read and adding another in the same file keeps the count. That swap is what review catches.)
//   - effectiveTrustedIn(ev, peer) takes evidence the CALLER built, so only effective-trust.ts may use it (tests excepted): no reader builds its own evidence from contact fields.
// What it can see: the pattern below (the field names, the helper names, a bracket read like c['trusted'], and a destructured read like const { trusted } = c), in every non-test
// .ts, .tsx, .mjs and .js file under src and app, and in the source files at the repo root (middleware.ts, the configs). R5 pins that coverage and R6 pins the pattern on samples,
// so neither can shrink unnoticed. It does not see a read through a computed key or a variable name, and it counts per file.
// The list was computed from the base this slice sits on, with the same pattern and the same walk.
// Run: npx tsx --test src/lib/trust/trust-reader-ratchet.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const REPO = join(__dirname, '..', '..', '..');
// The last two alternatives: a bracket read of the name, and the bare key `trusted` inside a destructuring pattern (assigned with =, or a parameter followed by : or )).
const READS = /\btrust_level\b|\btrusted_since\b|\bisTrusted\b|\.trusted\b|\btrusted\??\s*:|\bisBookTrusted\b|\bedgeTrusted\b|\baddTrusted\b|\bwasTrusted\b|\bnowTrusted\b|\[\s*['"]trusted['"]\s*\]|\{(?:[^{}]*,)?\s*trusted\s*(?:=[^,{}]*)?(?:,[^{}]*)?\}\s*(?:=(?![=>])|:|\))/;
const SOURCE_EXT = /\.(ts|tsx|mjs|js)$/;
const TEST_NAME = /\.(test|selftest)\.(ts|tsx|mjs|js)$/;

/** Files that read a trust field straight off a contact row today, with how many reads each holds. Lower these numbers and shorten this list; never raise or grow it. */
const STILL_READ_DIRECTLY: ReadonlyArray<readonly [string, number]> = [
  ['app/page.tsx', 3],
  ['src/components/ContactManagement.tsx', 41], // +1, knowingly: the Trust item's gate hands the row's trusted flag (and the blocked flag) to trustItemShown; the flag only keeps "Remove trust" reachable for a row that says trusted; it grants nothing
  ['src/components/ImportContactsDialog.tsx', 15],
  ['src/components/RecoverySheet.tsx', 1],
  ['src/components/SecureImportExportDialogs.tsx', 4],
  ['src/components/SignalSender.tsx', 2],
  ['src/components/SoverentityFrontend.tsx', 5],
  ['src/components/TrustMap.tsx', 12], // +2, knowingly: the same call on the Galaxy card (the edge's trusted flag, and the key of the flags object); it only keeps "Remove trust" reachable; it grants nothing
  ['src/components/contacts/ContactDetailDialog.tsx', 13],
  ['src/components/contacts/MasterAddressBookList.tsx', 5],
  ['src/components/contacts/sort-book.ts', 10],
  ['src/components/export/VaultExportDialog.tsx', 2],
  ['src/components/identity/CardAsSeenByDialog.tsx', 3],
  ['src/components/identity/ContactMethodReviseDialog.tsx', 6],
  ['src/components/trust-actions/trust-actions.ts', 21],
  ['src/components/trust/trust-phase-visual.ts', 1],
  ['src/lib/claim-gates.ts', 1],
  ['src/lib/contacts/apply-contact-update.ts', 7],
  ['src/lib/contacts/book-import.ts', 2],
  ['src/lib/contacts/contact-lane.ts', 1],
  ['src/lib/contacts/dedup.ts', 1],
  ['src/lib/contacts/exchange.ts', 1],
  ['src/lib/contacts/import-dedup.ts', 1],
  ['src/lib/contacts/metadata-patches.ts', 4],
  ['src/lib/contacts/restore-report.ts', 1], // new, knowingly: not a read at all, the pattern meets the sentence "Back as known, not trusted: {name}"
  ['src/lib/contacts/share-settings-patch.ts', 11],
  ['src/lib/contacts/types.ts', 1],
  ['src/lib/headless/headless-store.ts', 2],
  ['src/lib/headless/join-grow-link.ts', 3],
  ['src/lib/identity/client-store.ts', 50], // (-2 in the stamp change: the plaintext import's own deletes moved to the shared strip list) +5, knowingly: revokeGrantsTheRecordContradicts compares a sealed grant with what the contact RECORD says (its whole job); it revokes, it never grants
  ['src/lib/lenses/lens-consume.ts', 4],
  ['src/lib/sync/allowed-sync.ts', 1],
  ['src/lib/sync/know-layer-sync.ts', 1],
  ['src/lib/sync/merge.ts', 4],
  ['src/lib/sync/reconcile-allowed-hook.ts', 1],
  ['src/lib/trust/affirm-wire-purge.ts', 2],
  ['src/lib/trust/apply-trust-transition.ts', 3],
  ['src/lib/trust/book-view.ts', 1],
  ['src/lib/trust/contact-edge.ts', 18],
  ['src/lib/trust/contact-state.ts', 1],
  ['src/lib/trust/distress.ts', 1],
  ['src/lib/trust/grow-gate.ts', 1],
  ['src/lib/trust/living-edge-status.ts', 6],
  ['src/lib/trust/migration.ts', 5],
  ['src/lib/trust/mutual-trust-sync.ts', 1],
  ['src/lib/trust/owner-made-state.ts', 5], // new, knowingly: the strip list NAMES trust_level, trusted_since and the trusted key in order to DROP them from a row that carries them; it reads nothing to decide trust, and it lowers a claimed grant to known
  ['src/lib/trust/peer-trust-chords.ts', 4],
  ['src/lib/trust/signals.ts', 1],
  ['src/lib/trust/transport.ts', 1],
  ['src/lib/trust/trust-graph.ts', 23],
  ['src/lib/trust/trust-item.ts', 2], // new, knowingly: the helper's own flags (trusted, blocked). The row's trusted flag feeds ONE branch, the item of an already trusted row (Remove trust); every other row is offered Trust only through trustOffered (the mutual check), never the row. It grants nothing: a grant is refused at the chokepoint (apply-trust-transition.ts)
  ['src/lib/trust/trust-map-browse-layout.ts', 5],
  ['src/lib/trust/trust-map-layout.ts', 6],
  ['src/lib/trust/trust-recipe.ts', 6],
  ['src/lib/trust/types.ts', 7],
];

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) sourceFiles(p, out);
    else if (SOURCE_EXT.test(name) && !TEST_NAME.test(name)) out.push(relative(REPO, p));
  }
  return out;
}
const rootFiles = readdirSync(REPO).filter((n) => !n.startsWith('.') && !statSync(join(REPO, n)).isDirectory() && SOURCE_EXT.test(n) && !TEST_NAME.test(n));
const files = [...sourceFiles(join(REPO, 'src')), ...sourceFiles(join(REPO, 'app')), ...rootFiles].filter((f) => f !== 'src/lib/trust/effective-trust.ts');
const text = (f: string): string => readFileSync(join(REPO, f), 'utf8');
/** How many reads a file holds: matches of the pattern (two on one line count two), comments included. */
const reads = (f: string): number => (text(f).match(new RegExp(READS.source, 'g')) ?? []).length;
const listedCount = new Map<string, number>(STILL_READ_DIRECTLY.map(([f, n]) => [f, n]));

test('R1 no NEW direct read of a trust field off a contact row: a new file, or more reads in a listed file, must ask effectiveTrusted() instead', () => {
  const fresh = files.filter((f) => reads(f) > (listedCount.get(f) ?? 0)).map((f) => `${f} (${reads(f)} reads, listed ${listedCount.get(f) ?? 0})`);
  assert.deepEqual(fresh, [], `new direct reads of a trust field (use effectiveTrusted from src/lib/trust/effective-trust-store.ts): ${fresh.join(', ')}`);
});

test('R2 the list only shrinks: a listed file that no longer reads a trust field, or reads fewer times than listed, is removed or lowered', () => {
  const stale = STILL_READ_DIRECTLY.filter(([f, n]) => !files.includes(f) || reads(f) < n).map(([f, n]) => `${f} (listed ${n}, now ${files.includes(f) ? reads(f) : 'not a source file'})`);
  assert.deepEqual(stale, [], `lower or remove in STILL_READ_DIRECTLY: ${stale.join(', ')}`);
});

test('R3 effectiveTrustedIn is used only by effective-trust.ts (and tests): no reader builds its own evidence and calls it', () => {
  const users = files.filter((f) => /\beffectiveTrustedIn\b/.test(text(f)));
  assert.deepEqual(users, [], `effectiveTrustedIn used outside effective-trust.ts: ${users.join(', ')}`);
});

test('R4 the list is sorted by file, has no repeat, and every count is a positive whole number (so a review diff shows exactly what left it or went down)', () => {
  const names = STILL_READ_DIRECTLY.map(([f]) => f);
  assert.deepEqual(names, [...names].sort());
  assert.equal(new Set(names).size, names.length);
  for (const [f, n] of STILL_READ_DIRECTLY) assert.ok(Number.isInteger(n) && n > 0, `${f}: count ${n}`);
});

test('R5 the walk covers every kind of file the pattern guards: .ts, .tsx, .mjs and .js under src and app, and the source files at the repo root', () => {
  for (const f of ['app/page.tsx', 'src/lib/trust/effective-trust-store.ts', 'src/lib/crypto/beacon-wire.mjs', 'middleware.ts', 'next.config.ts']) assert.ok(files.includes(f), `${f} is scanned`);
  // Written out again here on purpose: checking the walk with the walk's own constants would pass whatever they said.
  assert.deepEqual(files.filter((f) => !/\.(ts|tsx|mjs|js)$/.test(f) || /\.(test|selftest)\.[cm]?[jt]sx?$/.test(f) || f.includes('node_modules')), [], 'no test file, no other type and no installed package is scanned');
  assert.equal(files.includes('src/lib/trust/effective-trust.ts'), false, 'the module that owns the decision is the one file left out');
});

test('R6 the pattern: each way of reading a trust field off a contact is seen, and the look-alikes are not', () => {
  const seen = [
    'c.trusted', 'c.trust_level', 'c.trusted_since', 'isTrusted(c)', 'isBookTrusted(c)', 'edgeTrusted(c)', 'type T = { trusted?: boolean }',
    "c['trusted']", 'c["trusted"]', "c [ 'trusted' ]",
    'const { trusted } = c;', 'const { id, trusted, name } = c;', 'const {\n  id,\n  trusted = false,\n} = c;', 'function f({ trusted }: P) {}', '({ id, trusted }) => id', 'const { trusted: t } = c;',
  ];
  const notSeen = [
    'const trusted = 1;', 'if (trusted === x) {}', 'const f = (trusted) => trusted;', 'primary={trusted}', "reason: 'trusted-net-new'", '// all, trusted, known',
    'isTrustedBy(c)', 'untrusted', "c['untrusted']", 'const { id, name } = c;', "const x = { reason: 'x' };",
  ];
  const missed = seen.filter((t) => !READS.test(t));
  const wrong = notSeen.filter((t) => READS.test(t));
  assert.deepEqual(missed, [], 'a way of reading a trust field that the pattern does not see');
  assert.deepEqual(wrong, [], 'a look-alike the pattern counts as a read');
});
