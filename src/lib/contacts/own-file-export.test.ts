// src/lib/contacts/own-file-export.test.ts
// The password-protected contact file: everybody goes in, a blocked contact with the mark that brings them back blocked; what is written is an explicit list of fields, with no trust label under
// any name; and the dialog can only write what this module returns. The round trip through the real store is in own-file-export-store.test.ts.
// Run: npx tsx --test src/lib/contacts/own-file-export.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { ownFileBook, ownFileNote, standingInOwnFile } from './own-file-export';
import { exportable } from './exportable';

const OWNER = 'a'.repeat(64);
const AT = '2026-01-02T03:04:05.000Z';
const ON = { owner: OWNER, exportedAt: AT, includePublicKeys: true };
const OFF = { ...ON, includePublicKeys: false };

const rec = (i: number, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: `id-${i}`, name: `Person${i}`, email: `p${i}@example.org`, fingerprint: String(i).repeat(64).slice(0, 64), added_at: '2025-05-05T00:00:00.000Z',
  public_key: `PUB${i}`, pq_kem_public_key: `KEM${i}`, pq_sig_public_key: `SIG${i}`, ...over,
});
const rows = (json: string): Array<Record<string, unknown>> => JSON.parse(json).contacts;
const names = (json: string): unknown[] => rows(json).map((r) => r.name);
/** The per-contact "show as someone I know" switch, off: what the other export leaves out. */
const SWITCHED_OFF = { metadata: { share_settings: { per_contact_private: true } } };

test('O1 a blocked contact goes in MARKED, whichever of the two places holds the flag; nobody else is marked; and each one is counted', () => {
  const cases: Array<[string, Record<string, unknown>]> = [
    ['at the top', { blocked: true }],
    ['only in metadata', { metadata: { blocked: true } }],
    ['in both', { blocked: true, metadata: { blocked: true } }],
    ['in metadata, with a top flag that says no', { blocked: false, metadata: { blocked: true } }],
  ];
  for (const [where, over] of cases) {
    const r = ownFileBook([rec(1), rec(2, over), rec(3, { blocked: false, metadata: { blocked: false } })], ON);
    assert.deepEqual(rows(r.json).map((c) => [c.name, c.blocked]), [['Person1', undefined], ['Person2', true], ['Person3', undefined]], `blocked ${where}`);
    assert.deepEqual(rows(r.json).map((c) => 'blocked' in c), [false, true, false], `blocked ${where}: an open contact carries no such field at all`);
    assert.deepEqual(r.counts, { total: 3, blocked: 1, leftOut: 0 }, `blocked ${where}: counted`);
  }
});

test('O2 a contact whose "show as someone I know" switch is off goes in like any other, while the shared rule of the other export leaves the same contact out', () => {
  const off = rec(2, SWITCHED_OFF);
  assert.equal(exportable([off], 'vcf').leftOut, 1, 'control: this record really is switched off for the other export');
  const r = ownFileBook([rec(1), off], ON);
  assert.deepEqual(names(r.json), ['Person1', 'Person2']);
  assert.equal('blocked' in rows(r.json)[1], false, 'switched off is not blocked');
  assert.equal(r.json.includes('private') || r.json.includes('share'), false, 'and the file does not say that the switch is off');
  assert.equal(r.counts.leftOut, 0);
  assert.equal(rows(ownFileBook([rec(2, { metadata: { ...SWITCHED_OFF.metadata, blocked: true } })], ON).json)[0].blocked, true, 'switched off AND blocked: marked');
});

test('O3 the file says nothing about trust, under any name: exactly the listed fields are written, whatever the record carries', () => {
  const loaded = rec(1, {
    trust_level: 'SENTINEL_level', trusted: true, trusted_since: 'SENTINEL_since', trust_history: ['SENTINEL_history'], mutual: { they_trust_me: 'SENTINEL_mutual' },
    verification: { status: 'SENTINEL_verification' }, owner_verify: { owner_verified_at: 'SENTINEL_owner_verify' }, tags: ['SENTINEL_tag'], notes: 'SENTINEL_note',
    last_interaction: 'SENTINEL_last', owner_fingerprint: 'SENTINEL_owner', epoch: 42, version: 7, contact_info: { phones: ['SENTINEL_phone'] }, a_field_added_later: 'SENTINEL_later',
    metadata: { notes: 'SENTINEL_meta', share_settings: { open_visibility: 'SENTINEL_share' } },
  });
  const withKeys = ownFileBook([loaded], ON).json, without = ownFileBook([loaded], OFF).json;
  assert.deepEqual(Object.keys(rows(withKeys)[0]).sort(), ['added_at', 'email', 'fingerprint', 'id', 'name', 'pq_kem_public_key', 'pq_sig_public_key', 'public_key']);
  assert.deepEqual(Object.keys(rows(without)[0]).sort(), ['added_at', 'email', 'fingerprint', 'id', 'name']);
  for (const json of [withKeys, without]) {
    assert.equal(json.includes('SENTINEL'), false, 'no private or later field rides along');
    assert.equal(/trust|verif|mutual/i.test(json), false, 'no word of trust in the file');
  }
});

test('O4 the fields of the file around the contacts are unchanged: version, date, owner, contacts, in the shape the import reads', () => {
  const file = JSON.parse(ownFileBook([rec(1)], ON).json);
  assert.deepEqual(Object.keys(file), ['version', 'exported_at', 'owner_fingerprint', 'contacts'], 'and no count of who was left out');
  assert.equal(file.version, '1.0');
  assert.equal(file.exported_at, AT);
  assert.equal(file.owner_fingerprint, OWNER);
});

test('O5 with the tick, all three public keys go in with their own values (without the post-quantum ones no key-bound contact can be imported back); without it, none does', () => {
  const [on] = rows(ownFileBook([rec(1)], ON).json), [off] = rows(ownFileBook([rec(1)], OFF).json);
  assert.deepEqual([on.public_key, on.pq_kem_public_key, on.pq_sig_public_key], ['PUB1', 'KEM1', 'SIG1']);
  for (const k of ['public_key', 'pq_kem_public_key', 'pq_sig_public_key']) assert.equal(k in off, false, `${k} stays home without the tick`);
  const [classical] = rows(ownFileBook([rec(1, { pq_kem_public_key: '', pq_sig_public_key: undefined })], ON).json);
  assert.deepEqual(Object.keys(classical).sort(), ['added_at', 'email', 'fingerprint', 'id', 'name', 'public_key'], 'a contact without post-quantum keys gets no empty key fields');
  const [keyless] = rows(ownFileBook([rec(1, { public_key: '' })], ON).json);
  assert.deepEqual(Object.keys(keyless).sort(), ['added_at', 'email', 'fingerprint', 'id', 'name'], 'a contact with no key at all still goes in, without key fields');
});

test('O6 an entry that is not a record, or whose flag cannot be read, is left out and counted, never written as if it were open, and never breaks the export', () => {
  const trap = rec(9);
  Object.defineProperty(trap, 'blocked', { enumerable: true, get() { throw new Error('unreadable'); } });
  const odd: unknown[] = [null, undefined, 5, 'text', true, [rec(8)], trap];
  let r: ReturnType<typeof ownFileBook> | undefined;
  assert.doesNotThrow(() => { r = ownFileBook([rec(1), ...odd, rec(2)], ON); });
  assert.deepEqual(names(r!.json), ['Person1', 'Person2']);
  assert.deepEqual(r!.counts, { total: 2, blocked: 0, leftOut: odd.length });
  for (const x of odd) assert.equal(standingInOwnFile(x), 'out');
  assert.deepEqual([standingInOwnFile(rec(1)), standingInOwnFile(rec(1, { blocked: true }))], ['open', 'blocked']);
});

test('O7 a field that should be text and is not is left away, so nothing can hide inside it', () => {
  const r = ownFileBook([rec(1, { name: { trust_level: 'SENTINEL' }, email: ['SENTINEL'], added_at: { x: 'SENTINEL' }, public_key: { x: 'SENTINEL' } })], ON);
  assert.equal(r.json.includes('SENTINEL'), false);
  assert.deepEqual(Object.keys(rows(r.json)[0]).sort(), ['fingerprint', 'id']);
});

test('O8 a blocked contact is marked with or without its keys, and an empty book still gives a readable file', () => {
  for (const [c, o] of [[rec(1, { blocked: true }), OFF], [rec(1, { blocked: true, public_key: '' }), ON], [rec(1, { blocked: true, fingerprint: undefined }), ON]] as const) {
    const r = ownFileBook([c], o);
    assert.equal(rows(r.json)[0].blocked, true);
    assert.deepEqual(r.counts, { total: 1, blocked: 1, leftOut: 0 });
  }
  const none = ownFileBook([], ON);
  assert.deepEqual([rows(none.json), none.counts], [[], { total: 0, blocked: 0, leftOut: 0 }]);
});

test('O9 the records handed in are not changed', () => {
  const book = [rec(1, { trust_level: 'trusted' }), rec(2, { blocked: true })];
  const before = JSON.stringify(book);
  ownFileBook(book, ON);
  assert.equal(JSON.stringify(book), before);
});

test('O15 one person in two saved rows with the Block on only one: both go in marked, under any spelling of the id, and nobody else does', () => {
  for (const spelling of ['1'.repeat(64), '1'.repeat(20), '11:11:'.repeat(10) + '1111']) {
    const r = ownFileBook([rec(1), rec(2), rec(3, { fingerprint: spelling, blocked: true })], ON);
    assert.deepEqual([rows(r.json).map((c) => c.blocked), r.counts], [[true, undefined, true], { total: 3, blocked: 2, leftOut: 0 }], spelling);
  }
});

// ── the screen: it can only write what the function returned ──────────────────────────────────────────────────────────────────────────────
const REPO = join(__dirname, '..', '..', '..');
const code = (p: string): string => readFileSync(join(REPO, p), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const DIALOG = 'src/components/SecureImportExportDialogs.tsx';
function exportDialog(): { whole: string; handler: string; close: string } {
  const src = code(DIALOG);
  const a = src.indexOf('export function SecureExportDialog('), b = src.indexOf('export function PrivateKeyExportDialog(');
  assert.ok(a >= 0 && b > a, 'the export dialog is found');
  const whole = src.slice(a, b);
  const h = whole.indexOf('const handleExport = async'), c = whole.indexOf('const handleCopyToClipboard');
  const z = whole.indexOf('const handleClose ='), r = whole.indexOf('return (', z);
  assert.ok(h >= 0 && c > h && z > c && r > z, 'its handlers are found');
  return { whole, handler: whole.slice(h, c), close: whole.slice(z, r) };
}

test('O10 the dialog builds the file only through ownFileBook: one call, fed by the store\'s list, and only its text is sealed', () => {
  const { handler } = exportDialog();
  assert.match(handler, /const\s*\{\s*json\s*,\s*counts\s*\}\s*=\s*ownFileBook\(\s*await getAllContacts\(identityFingerprint\)\s*,/, 'the store\'s list goes straight into ownFileBook and is held under no name');
  assert.equal((handler.match(/\bownFileBook\(/g) ?? []).length, 1);
  assert.equal((handler.match(/\bgetAllContacts\(/g) ?? []).length, 1, 'no second read of the book');
  assert.match(handler, /sealWithPassword\(new TextEncoder\(\)\.encode\(json\), password, ctl\.signal\)/, 'what is sealed is exactly the returned text');
  assert.equal((handler.match(/JSON\.stringify\(/g) ?? []).length, 1, 'the only other text built here is the envelope around the sealed bytes');
  assert.match(handler, /JSON\.stringify\(\{ encrypted: true, \.\.\.sealed \}\)/);
  assert.match(handler, /includePublicKeys\s*[,}]/, 'the tick is handed on');
});

test('O11 the note: built from the counts, shown only with the finished file, and gone when the dialog closes or the next export starts', () => {
  const { whole, handler, close } = exportDialog();
  assert.match(handler, /setFileNote\(ownFileNote\(counts\)\)/);
  assert.ok(handler.indexOf('setFileNote(null)') >= 0 && handler.indexOf('setFileNote(null)') < handler.indexOf('ownFileBook('), 'a new export starts without the old note');
  assert.match(close, /setFileNote\(null\)/);
  const done = whole.indexOf('Your contacts have been exported with password protection.'), line = whole.indexOf('{fileNote && ('), start = whole.indexOf('{!exportComplete ? (');
  assert.ok(start >= 0 && done > start && line > done, 'the note stands in the finished view, below the success sentence');
  assert.match(whole.slice(line, line + 300), /data-testid="contacts-export-note"[\s\S]*\{fileNote\}/);
});

test('O12 no other application file writes this kind of file by itself: "owner_fingerprint" beside a contacts list is put together in this module only', () => {
  const writers: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(join(REPO, dir))) {
      if (n === 'node_modules' || n.startsWith('.')) continue;
      const rel = `${dir}/${n}`;
      if (statSync(join(REPO, rel)).isDirectory()) walk(rel);
      else if (/\.(ts|tsx)$/.test(n) && !/\.(test|selftest)\.(ts|tsx)$/.test(n) && /owner_fingerprint:[^;}]{0,80}\bcontacts\b\s*[:,}]/.test(code(rel))) writers.push(rel);
    }
  };
  walk('src');
  walk('app');
  assert.deepEqual(writers, ['src/lib/contacts/own-file-export.ts']);
});

test('O13 the module asks the app\'s one block check and reads no switch: no second copy of either', () => {
  const src = code('src/lib/contacts/own-file-export.ts');
  assert.match(src, /import\s*\{\s*isContactBlocked\s*\}\s*from\s*'@\/components\/trust-actions\/trust-actions'/);
  assert.equal((src.match(/\bisContactBlocked\(/g) ?? []).length, 1);
  assert.equal(/\b(entry|c)\.(blocked|metadata)\b|readVisibility|per_contact_private|mayLeave/.test(src), false);
  assert.equal(/\.\.\./.test(src), false, 'nothing is spread into the file');
});

test('O14 the note: how many, how many of them blocked, who can read the file, how many were left out; numbers only, and no promise that a Block comes back', () => {
  assert.equal(ownFileNote({ total: 5, blocked: 2, leftOut: 0 }), 'This file holds 5 contacts, 2 of them blocked. Anyone who opens it with its password can see every card in it, blocked ones too.');
  assert.equal(ownFileNote({ total: 5, blocked: 0, leftOut: 0 }), 'This file holds 5 contacts. Anyone who opens it with its password can see every card in it.', 'nobody blocked: not a word about it');
  assert.equal(ownFileNote({ total: 1, blocked: 0, leftOut: 2 }), "This file holds 1 contact. Anyone who opens it with its password can see every card in it. 2 contacts weren't included.");
  assert.equal(ownFileNote({ total: 0, blocked: 0, leftOut: 0 }), 'This file holds 0 contacts.');
  assert.doesNotMatch(ownFileNote({ total: 5, blocked: 2, leftOut: 1 }), /saved|stay|backup|restore/i);
});
