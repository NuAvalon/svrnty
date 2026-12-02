// src/lib/identity/issued-code-no-export.test.ts
// (d): the issued-code row (accepted joiners, `consumed`, the replay counts and whatever flags ride on it) stays ON THIS DEVICE.
//
// Measured 2026-12-01 on cfc4d544: the row lives in the `settings` store under ISSUED_GROW_CODES_KEY; exportAll builds the backup from NAMED fields (identity, contacts, delivery default, keys, vault,
// shards, device mailbox) and never reads `settings` wholesale; the sealed vault is built from VaultExportDialog's named keys (classical, pq, beacon, gate_outbound) and a fixed VaultSettings shape.
// So today a backup, an export or a vault file carries no count of forged or late replies and no trace that a link was used. This file PINS that, so a later edit that reads the row into an export
// must fail here and be decided by a person (what it would reveal: that a link was used and how many replies failed, to whoever holds the file).
// Source-scan pins, like the other "never carried" pins in this folder. Run: npx tsx --test src/lib/identity/issued-code-no-export.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..', '..', '..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8');
// The row, its accessors, and (slice 4b) the per-owner expired-notice count that sits beside it in the settings store and the functions that read the notice state.
const ISSUED_WORDS = /ISSUED_GROW_CODES_KEY|issued_grow_codes|loadIssuedCodeMap|IssuedCodeMap|IssuedCodeEntry|recordJoinerReplays|readIssuedGrowCodes|issued_grow_notices_expired|ISSUED_NOTICES_EXPIRED_KEY|countExpiredJoinerNotices|listPendingJoinerNotices|dismissJoinerNotices|isNoticePending/;

/** The text of one top-level function: from its `export async function NAME` line to the next top-level `export`. */
function functionText(src: string, name: string): string {
  const start = src.indexOf(`export async function ${name}(`);
  assert.ok(start >= 0, `${name} exists`);
  const rest = src.slice(start + 10);
  const next = rest.search(/\nexport /);
  return next < 0 ? rest : rest.slice(0, next);
}

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const f of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}/${f}`;
    if (statSync(join(ROOT, rel)).isDirectory()) sourceFiles(rel, out);
    else if (/\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f)) out.push(rel);
  }
  return out;
}

test('X1 exportAll never reads the issued-code row, by any name it could be reached through', () => {
  const body = functionText(read('src/lib/identity/client-store.ts'), 'exportAll');
  assert.ok(body.includes('getAllContacts(fingerprint)'), 'control: this is the real exportAll body');
  assert.doesNotMatch(body, ISSUED_WORDS, 'exportAll names the issued-code row');
  assert.doesNotMatch(body, /'settings'|"settings"|txGetAll|getAll\(/, 'exportAll reads a store wholesale (the settings store holds the row)');
});

test('X2 the sealed-vault builders (dialog, vault module, merge) never name the issued-code row', () => {
  for (const rel of ['src/components/export/VaultExportDialog.tsx', 'src/lib/sync/vault.ts', 'src/lib/sync/merge.ts']) {
    const text = read(rel);
    assert.ok(text.length > 500, `control: ${rel} was read`);
    assert.doesNotMatch(text, ISSUED_WORDS, `${rel} names the issued-code row`);
  }
});

test('X3 outside client-store.ts the row is named only by the poll, the share sheet and the Gate consume path: no export, restore or sync file names it', () => {
  const importers = sourceFiles('src').concat(sourceFiles('app'))
    .filter((rel) => rel !== 'src/lib/identity/client-store.ts')
    .filter((rel) => ISSUED_WORDS.test(read(rel)));
  // every non-test source file that names an issued-code accessor, with the reason it may. A NEW name here is a decision for a person, not an edit to this list.
  const ALLOWED = [
    'src/lib/sync/live-book-poll.ts', // the per-cycle flush of the replay counts and the Gate consume path
    'src/components/GrowSheet.tsx', // reads the map every 4 s to show "spent" on the open share sheet (local, read only)
    'src/lib/trust/grow-gate.ts', // acceptJoinerAtGate takes the map as a parameter to mark an accepted joiner (local)
    'src/components/notes/joiner-reply-notice.ts', // the notice composer: its doc comment names the two accessors whose results it renders (a count and a list in, lines out; no storage, no export)
    'src/components/notes/NotesInbox.tsx', // the one SCREEN that shows the failed-check notice: it calls the three notice functions with the owner fingerprint and renders the composed text (notes-inbox-joiner-notice-wiring.test.ts J1-J5 pin that it names nothing else)
  ];
  const surprise = importers.filter((rel) => !ALLOWED.includes(rel));
  assert.deepEqual(surprise, [], `a file other than the poll names the issued-code row: ${surprise.join(', ')}`);
  assert.ok(importers.includes('src/lib/sync/live-book-poll.ts'), 'control: the scan DOES find the one known user (it can find a hit)');
});

test('X4 the per-owner expired-notice key string appears in no non-test file but client-store.ts (it is keyed by the owner fingerprint: no export, restore, sync or vault file may name it)', () => {
  const named = sourceFiles('src').concat(sourceFiles('app')).concat(sourceFiles('scripts'))
    .filter((rel) => /issued_grow_notices_expired/.test(read(rel)));
  assert.deepEqual(named, ['src/lib/identity/client-store.ts'], 'only client-store.ts names the key');
});
