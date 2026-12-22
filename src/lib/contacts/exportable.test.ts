// src/lib/contacts/exportable.test.ts
// Who may leave the device in a contact-book export. ONE function, `exportable`, that both export formats (.json and .vcf) must call: a contact is left out when it is blocked, when
// its "show as someone I know" switch is off, or when that switch cannot be read; the owner's private notes never go out; and the caller gets ONE count of how many were left out,
// never a name or a reason. This file also pins, by reading the source, that the screen routes both formats through it and that the introduction sender stays unwired until its call site
// goes through it too.
// Run: npx tsx --test src/lib/contacts/exportable.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { ContactRecord } from '../identity/client-store';
import { exportable, exportCountLine, mayLeave, mayLeaveBook, vcfEdge } from './exportable';
import { toContactBookJson } from './book-export';
import { toVCardFile } from './vcard';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import type { TrustEdge } from '@/lib/trust/types';

const REPO = join(__dirname, '..', '..', '..');
const fp = (i: number): string => i.toString(16).padStart(2, '0').repeat(32);

/** A contact with a findable name, and a note that must never leave. `over` is merged on top (including the open-bag keys). */
const rec = (i: number, over: Record<string, unknown> = {}): ContactRecord =>
  ({
    id: `id-${i}`,
    fingerprint: fp(i),
    name: `Person${i}`,
    email: `p${i}@example.org`,
    public_key: `KEY${i}`,
    trust_level: 'known',
    added_at: '2026-01-01T00:00:00.000Z',
    notes: `TOPSECRETNOTE${i}`,
    metadata: { notes: `METANOTE${i}` },
    ...over,
  }) as unknown as ContactRecord;

const names = (rs: ContactRecord[]): string[] => rs.map((r) => r.name);

/** The .json book file's filter (the BASE meaning): blocked, a legacy private mark, an explicit 'private' answer and anything unreadable stay home; nobody-asked-yet stays in. */
const book = (e: readonly unknown[]) => exportable(e, 'book');
/** The strict filter (.vcf, send, introduce): only an answered 'shown' leaves. */
const strict = (e: readonly unknown[]) => exportable(e, 'vcf');
const shownMd = (extra: Record<string, unknown> = {}) => ({ ...extra, share_settings: { know_choice: 'shown', per_contact_private: false } });

test('E1 a visible, unblocked contact is kept, in order, and nothing is counted as left out', () => {
  const r = book([rec(1), rec(2), rec(3)]);
  assert.deepEqual(names(r.records), ['Person1', 'Person2', 'Person3']);
  assert.equal(r.leftOut, 0);
});

test('E1b mayLeave, the one check per entry (what anything that sends or reveals a contact asks first): the same verdicts as the list, never throws, needs no fingerprint', () => {
  const throwing = Object.defineProperty({ name: 'T' }, 'blocked', { get() { throw new Error('boom'); }, enumerable: true });
  assert.equal(mayLeaveBook(rec(1)), true);
  assert.equal(mayLeaveBook({ name: 'PhoneOnly' }), true, 'a row with no fingerprint is judged on its flags');
  for (const no of [rec(2, { blocked: true }), rec(3, { metadata: { blocked: true } }), rec(4, { metadata: { share_settings: { per_contact_private: true } } }), rec(5, { metadata: { share_settings: 'x' } }), throwing, null, undefined, 'x', 5, []]) {
    assert.equal(mayLeaveBook(no), false);
  }
  const mixed = [rec(1), rec(2, { blocked: true }), { name: 'PhoneOnly' }, rec(4, { metadata: { share_settings: { per_contact_private: true } } })];
  assert.deepEqual(book(mixed).records.length, mixed.filter((e) => mayLeaveBook(e)).length, 'the list keeps exactly the entries mayLeave allows');
});

test('E2 a BLOCKED contact is left out of the export: the flag at the top level, in metadata, or in both, and any truthy value', () => {
  const r = book([
    rec(1),
    rec(2, { blocked: true }),
    rec(3, { metadata: { blocked: true } }),
    rec(4, { blocked: true, metadata: { blocked: true } }),
    rec(5, { blocked: 'yes' }),
    rec(6, { blocked: 1 }),
    rec(7, { blocked: false, metadata: { blocked: false } }),
  ]);
  assert.deepEqual(names(r.records), ['Person1', 'Person7'], 'only the unblocked ones stay');
  assert.equal(r.leftOut, 5);
});

test('E3 a contact whose "show as someone I know" switch is OFF (per_contact_private) is left out; ON or absent stays', () => {
  const r = book([
    rec(1, { metadata: { share_settings: { per_contact_private: true } } }),
    rec(2, { metadata: { share_settings: { per_contact_private: false } } }),
    rec(3, { metadata: { share_settings: {} } }),
    rec(4, { metadata: {} }),
    rec(5, { metadata: undefined }),
  ]);
  assert.deepEqual(names(r.records), ['Person2', 'Person3', 'Person4', 'Person5']);
  assert.equal(r.leftOut, 1);
});

test('E4 FAIL CLOSED: a switch that cannot be read leaves the contact out (a string, a number, null, an object, a broken container, metadata that is not an object)', () => {
  const unreadable: unknown[] = [
    { metadata: { share_settings: { per_contact_private: 'false' } } },
    { metadata: { share_settings: { per_contact_private: 0 } } },
    { metadata: { share_settings: { per_contact_private: null } } },
    { metadata: { share_settings: { per_contact_private: {} } } },
    { metadata: { share_settings: 'private' } },
    { metadata: { share_settings: [true] } },
    { metadata: 'nope' },
    { metadata: [] },
  ];
  const r = book([rec(100), ...unreadable.map((o, i) => rec(i + 1, o as Record<string, unknown>))]);
  assert.deepEqual(names(r.records), ['Person100'], 'only the one with a readable (absent) switch stays');
  assert.equal(r.leftOut, unreadable.length);
});

test('E4b an entry that is not a record at all (null, undefined, a string, a number, an array) is left out and counted, never thrown on; a record with no fingerprint (a phone-imported contact) is a contact and stays', () => {
  const junk = [null, undefined, 'x', 5, []];
  const phoneOnly = { id: 'p', name: 'PhoneOnly', email: '', public_key: '' } as unknown as ContactRecord;
  const r = book([rec(1), phoneOnly, ...(junk as unknown as ContactRecord[])]);
  assert.deepEqual(names(r.records), ['Person1', 'PhoneOnly']);
  assert.equal(r.leftOut, junk.length);
});

test('E4c an entry that THROWS when it is read (a getter that fails, on the block flag or on the metadata) is left out and counted, and does not stop the others', () => {
  const throwsOnBlocked = Object.defineProperty({ name: 'ThrowsA' }, 'blocked', { get() { throw new Error('boom'); }, enumerable: true });
  const throwsOnMetadata = Object.defineProperty({ name: 'ThrowsB' }, 'metadata', { get() { throw new Error('boom'); }, enumerable: true });
  const r = book([rec(1), throwsOnBlocked, throwsOnMetadata, rec(2)]);
  assert.deepEqual(names(r.records), ['Person1', 'Person2']);
  assert.equal(r.leftOut, 2);
});

test('E5 ONE count: blocked, switched off and unreadable add up in a single number; the result carries no name, no reason and no list of the left-out', () => {
  const r = book([
    rec(1),
    rec(2, { blocked: true, name: 'BlockedName' }),
    rec(3, { metadata: { share_settings: { per_contact_private: true } }, name: 'PrivateName' }),
    rec(4, { metadata: { share_settings: { per_contact_private: 'x' } }, name: 'UnreadableName' }),
  ]);
  assert.equal(r.leftOut, 3);
  assert.deepEqual(Object.keys(r).sort(), ['leftOut', 'records'], 'two keys and nothing else');
  assert.equal(typeof r.leftOut, 'number');
  const blob = JSON.stringify(r);
  for (const leak of ['BlockedName', 'PrivateName', 'UnreadableName']) assert.equal(blob.includes(leak), false, `${leak} is not in the result`);
  assert.equal(/blocked|private|unreadable/i.test(Object.keys(r).join(' ')), false, 'no reason in the keys either');
});

test('E6 the owner\'s private NOTES never leave: not at the top level, not in metadata; every other field and the input are untouched', () => {
  const input = [rec(1), rec(2, { metadata: { notes: 'M2', tags: ['t'], share_settings: { per_contact_private: false } } })];
  const before = JSON.stringify(input);
  const r = book(input);
  assert.equal(JSON.stringify(input), before, 'the input records are not mutated');
  for (const out of r.records) {
    assert.equal((out as unknown as Record<string, unknown>).notes, undefined);
    assert.equal(((out.metadata ?? {}) as Record<string, unknown>).notes, undefined);
    assert.equal(JSON.stringify(out).includes('SECRETNOTE') || JSON.stringify(out).includes('METANOTE') || JSON.stringify(out).includes('M2'), false);
  }
  assert.equal(r.records[0].name, 'Person1');
  assert.equal(r.records[0].fingerprint, fp(1));
  assert.deepEqual((r.records[1].metadata as Record<string, unknown>).tags, ['t'], 'other metadata keys stay (the formats have their own allowlists)');
});

test('E7 through BOTH formats: a blocked, a switched-off and an unreadable contact appear in neither the .json nor the .vcf, and a sentinel note is not in the .vcf', () => {
  const all = [
    rec(1, { name: 'KeepMe', metadata: shownMd({ notes: 'METANOTE1' }) }),
    rec(2, { name: 'BlockedName', blocked: true }),
    rec(3, { name: 'PrivateName', metadata: { share_settings: { per_contact_private: true }, notes: 'PRIVNOTE' } }),
    rec(4, { name: 'UnreadableName', metadata: { share_settings: 'garbage' } }),
  ];
  const json = toContactBookJson(book(all).records, '2026-01-02T03:04:05.000Z');
  const vcf = toVCardFile(strict(all).records.map((r) => vcfEdge(contactRecordToEdge(r))));
  for (const [label, text] of [['json', json], ['vcf', vcf]] as const) {
    assert.ok(text.includes('KeepMe'), `${label}: the kept contact is there`);
    for (const gone of ['BlockedName', 'PrivateName', 'UnreadableName', 'PRIVNOTE']) assert.equal(text.includes(gone), false, `${label} must not carry ${gone}`);
    assert.equal(text.includes('TOPSECRETNOTE'), false, `${label}: the note of the kept contact is not there`);
  }
  assert.equal(/^NOTE[:;]/m.test(vcf), false, 'no NOTE line in the .vcf');
  // control: without the filter the same records put the blocked name and the note in the file, so this test is able to see them
  const raw = toVCardFile(all.map((r) => contactRecordToEdge(r)) as TrustEdge[]);
  assert.ok(raw.includes('BlockedName') && raw.includes('TOPSECRETNOTE1'), 'control: the unfiltered records carry both, so the filter is what keeps them out');
});

test('E8 the count line: nothing when 0, the number only otherwise, never a name or a reason', () => {
  assert.equal(exportCountLine(0), null);
  assert.equal(exportCountLine(-3), null);
  assert.equal(exportCountLine(Number.NaN), null);
  assert.equal(exportCountLine(1), "1 contact wasn't included.");
  assert.equal(exportCountLine(2), "2 contacts weren't included.");
  assert.equal(exportCountLine(40), "40 contacts weren't included.");
  for (const n of [1, 2, 40]) assert.equal(/blocked|private|unreadable|name/i.test(exportCountLine(n) ?? ''), false);
});

// ── the .vcf projection: field by field, no X- line ───────────────────────────────────────────────────────────────────────────────────

const RICH = rec(1, {
  metadata: shownMd({ notes: 'METANOTE1' }),
  name: 'Ada Lovelace',
  email: 'ada@example.org',
  tags: ['TAGSENTINEL'],
  verification: { method: 'qr', verified_at: 'VERIFIEDSENTINEL' },
  contact_info: {
    emails: ['ada2@example.org'],
    phones: ['+15550001'],
    handles: { instagram: 'HANDLESENTINEL', signal: 'HANDLESENTINEL2' },
    urls: ['https://example.org/ada'],
    extras: [{ label: 'Custom Thing', value: 'EXTRASENTINEL' }],
    org: 'Analytical Engines',
    title: 'Countess',
    nickname: 'Ada',
    bday: '1815-12-10',
    adr: '12 Rue Example',
  },
});
const ALLOWED_LINE = /^(BEGIN:VCARD|VERSION:3\.0|FN:|N:|EMAIL;TYPE=INTERNET:|TEL;TYPE=CELL:|URL:|ORG:|TITLE:|NICKNAME:|BDAY:|ADR;TYPE=HOME:|END:VCARD)/;
const vcfOf = (records: ContactRecord[]): string => toVCardFile(records.map((r) => vcfEdge(contactRecordToEdge(r))));

test('V1 the .vcf carries the phone-book fields and NOTHING else: every line is one of the allowed kinds, there is no X- line, and no handle, custom field, note, tag or trust word is in it', () => {
  const vcf = vcfOf(strict([RICH]).records);
  for (const line of vcf.split(/\r\n/)) assert.ok(ALLOWED_LINE.test(line), `a line outside the allowlist: ${line.slice(0, 40)}`);
  assert.equal(/^X-/m.test(vcf), false, 'no X- line at all');
  for (const gone of ['HANDLESENTINEL', 'HANDLESENTINEL2', 'EXTRASENTINEL', 'CUSTOMTHING', 'TOPSECRETNOTE', 'METANOTE', 'TAGSENTINEL', 'VERIFIEDSENTINEL', 'trust', 'fingerprint']) {
    assert.equal(vcf.toLowerCase().includes(gone.toLowerCase()), false, `${gone} is not in the file`);
  }
  // the control: the same record through the edge WITHOUT the projection does carry the handles, the extras and the note
  const raw = toVCardFile([contactRecordToEdge(RICH)] as TrustEdge[]);
  assert.ok(raw.includes('HANDLESENTINEL') && raw.includes('EXTRASENTINEL') && raw.includes('TOPSECRETNOTE1'), 'control: without the projection they would all ride along');
});

test('V2 every phone-book field still goes out: name, both emails, phone, url, org, title, nickname, birthday and address', () => {
  const vcf = vcfOf(strict([RICH]).records);
  for (const want of ['FN:Ada Lovelace', 'N:Lovelace;Ada;;;', 'EMAIL;TYPE=INTERNET:ada@example.org', 'EMAIL;TYPE=INTERNET:ada2@example.org', 'TEL;TYPE=CELL:+15550001', 'URL:https://example.org/ada', 'ORG:Analytical Engines', 'TITLE:Countess', 'NICKNAME:Ada', 'BDAY:1815-12-10', 'ADR;TYPE=HOME:;;12 Rue Example;;;;']) {
    assert.ok(vcf.includes(want), `${want} is in the file`);
  }
});

test('V3b vcfEdge on a fully loaded edge returns exactly the name, the email and the allowed contact fields: no notes, no tags, no trust, no keys, no handles, no extras', () => {
  const loaded = contactRecordToEdge({ ...RICH, notes: 'NOTESENTINEL', pq_sig_public_key: 'PQSENTINEL', trust_level: 'trusted' });
  const out = vcfEdge(loaded) as unknown as Record<string, unknown>;
  assert.deepEqual(Object.keys(out).sort(), ['contact_info', 'peer_email', 'peer_name']);
  assert.deepEqual(Object.keys(out.contact_info as object).sort(), ['adr', 'bday', 'emails', 'nickname', 'org', 'phones', 'title', 'urls']);
  assert.equal(JSON.stringify(out).includes('SENTINEL'), false, 'no sentinel of any private or extra field survives');
});

test('V3 vcfEdge never throws and never lets an odd value through: a missing edge, a name that is not text, contact info that is not an object, a list holding non-text', () => {
  assert.doesNotThrow(() => vcfEdge(undefined as never));
  assert.doesNotThrow(() => vcfEdge(null as never));
  const e = vcfEdge({ peer_name: 5, peer_email: {}, contact_info: 'x' } as never) as unknown as { peer_name: string; peer_email: string; contact_info: Record<string, unknown> };
  assert.equal(e.peer_name, '');
  assert.equal(e.peer_email, '');
  assert.deepEqual(e.contact_info.phones, []);
  const f = vcfEdge({ peer_name: 'N', peer_email: '', contact_info: { phones: ['1', 2, null, '3'], org: 7, bday: '' } } as never) as unknown as { contact_info: Record<string, unknown> };
  assert.deepEqual(f.contact_info.phones, ['1', '3']);
  assert.equal(f.contact_info.org, undefined);
  assert.equal(f.contact_info.bday, undefined);
  assert.deepEqual(Object.keys(f.contact_info).sort(), ['adr', 'bday', 'emails', 'nickname', 'org', 'phones', 'title', 'urls'], 'exactly the allowed keys: no handles, no extras');
});

// ── static pins: the source says what the tests above assume ───────────────────────────────────────────────────────────────────────────────

const read = (p: string): string => readFileSync(join(REPO, p), 'utf8');
const code = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
function fnBody(src: string, header: string): string {
  const at = src.indexOf(header);
  assert.ok(at >= 0, `${header} exists`);
  let depth = 0;
  for (let i = src.indexOf('{', at); i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}' && --depth === 0) return src.slice(at, i + 1);
  }
  throw new Error(`${header}: no closing brace`);
}

test('E9 the screen: BOTH formats are built only from what exportable() returned, exportable runs once, and the count line is shown', () => {
  const body = code(fnBody(read('src/components/ContactManagement.tsx'), 'const runBookExport = async'));
  assert.equal((body.match(/\bexportable\(/g) ?? []).length, 1, 'exportable is called exactly once, before the formats');
  const m = body.match(/const\s*\{\s*records\s*(?::\s*(\w+))?\s*,\s*leftOut\s*\}\s*=\s*exportable\(\s*(\w+)\s*,\s*kind === 'json' \? 'book' : 'vcf'\s*\)/);
  assert.ok(m, 'the result is destructured as { records, leftOut }');
  const kept = m![1] ?? 'records';
  const raw = m![2];
  assert.match(body, new RegExp(`const ${raw} = await getAllContacts\\(`), 'the raw list comes from the store');
  assert.equal(new RegExp(`\\b${raw}\\b`).test(body.replace(new RegExp(`exportable\\(\\s*${raw}\\s*,\\s*kind === 'json' \\? 'book' : 'vcf'\\s*\\)`), '').replace(new RegExp(`const ${raw} = await getAllContacts`), '')), false, 'the raw list is not used anywhere else');
  assert.match(body, new RegExp(`toContactBookJson\\(\\s*${kept}\\b`), 'the .json is built from the kept records');
  assert.match(body, new RegExp(`${kept}\\.map\\(\\(\\w+\\) => vcfEdge\\(contactRecordToEdge\\(`), 'the .vcf is built from the kept records, through the field-by-field projection');
  assert.match(body, /exportCountLine\(\s*leftOut\s*\)/, 'the count line is built from the count');
});

test('E10 the only places that build a book file are the one in runBookExport: toContactBookJson and toVCardFile have no other non-test caller', () => {
  const callers: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(join(REPO, dir))) {
      if (n === 'node_modules' || n.startsWith('.')) continue;
      const rel = `${dir}/${n}`;
      if (statSync(join(REPO, rel)).isDirectory()) walk(rel);
      else if (/\.(ts|tsx)$/.test(n) && !/\.(test|selftest)\.(ts|tsx)$/.test(n)) {
        const t = code(read(rel)).split('\n').filter((l) => !/^export function (toContactBookJson|toVCardFile)\b/.test(l)).join('\n');
        if (/\b(toContactBookJson|toVCardFile)\(/.test(t)) callers.push(rel);
      }
    }
  };
  walk('src');
  walk('app');
  assert.deepEqual(callers, ['src/components/ContactManagement.tsx'], 'a new file that builds a contact file must go through exportable() first, then be added here on purpose');
});

test('E11 the introduction sender is DARK and stays so: no non-test file imports sync/send-introduction until its call site goes through exportable()', () => {
  const importers: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(join(REPO, dir))) {
      if (n === 'node_modules' || n.startsWith('.')) continue;
      const rel = `${dir}/${n}`;
      if (statSync(join(REPO, rel)).isDirectory()) walk(rel);
      else if (/\.(ts|tsx|mjs|js)$/.test(n) && !/\.(test|selftest)\.(ts|tsx|mjs|js)$/.test(n) && rel !== 'src/lib/sync/send-introduction.ts') {
        if (/from\s+['"][^'"]*send-introduction['"]/.test(code(read(rel)))) importers.push(rel);
      }
    }
  };
  walk('src');
  walk('app');
  assert.deepEqual(importers, [], 'sendIntroduction is not wired anywhere yet: when it is, route its recipients through exportable() (src/lib/contacts) and move this pin on purpose');
});

test('E12b vcfEdge is written field by field: no spread and no delete in its body, and it names no handle, extra or note', () => {
  const body = code(fnBody(read('src/lib/contacts/exportable.ts'), 'export function vcfEdge'));
  assert.equal(/\.\.\./.test(body), false, 'nothing is spread from the edge');
  assert.equal(/\b(handles|extras|notes|tags)\b/.test(body), false, 'it does not so much as name the fields that stay out');
});

test('E12 exportable uses the SAME two predicates as the rest of the app (isContactBlocked, readVisibility), not a copy of either', () => {
  const src = code(read('src/lib/contacts/exportable.ts'));
  assert.match(src, /import\s*\{[^}]*\bisContactBlocked\b[^}]*\}\s*from\s*'@\/components\/trust-actions\/trust-actions'/);
  assert.match(src, /import\s*\{[^}]*\breadVisibility\b[^}]*\}\s*from\s*'\.\/contact-visibility'/);
  assert.match(src, /\bisContactBlocked\(/);
  assert.match(src, /export function mayLeave\(/, 'the per-entry check is exported');
  assert.match(src.slice(src.indexOf('export function exportable')), /kind === 'book' \? mayLeaveBook : mayLeave\b[\s\S]*\bmay\(entry\)/, 'the list filter calls one of the two named checks (strict for the .vcf, the book one for the .json)');
  assert.match(src, /\breadVisibility\(/);
  assert.equal(/\.blocked\s*\|\|/.test(src) || /per_contact_private/.test(src), false, 'no second copy of either rule');
});

test('E13 a contact that was REMOVED is not in the list the screen exports: Remove deletes the row, and the export reads the store\'s list', () => {
  const removal = code(read('src/lib/trust/block-latch.ts'));
  assert.match(removal, /removeContactRecord/, 'Remove calls the record deletion');
  const store = code(read('src/lib/identity/client-store.ts'));
  assert.match(fnBody(store, 'export async function removeContact('), /delete|\.delete\(/, 'removeContact deletes the stored row');
  assert.match(code(fnBody(read('src/components/ContactManagement.tsx'), 'const runBookExport = async')), /getAllContacts\(/);
});

// ── Two filters, one per file ───────────────────────────────────────────────────────────
const ans = (know: unknown, flag?: unknown) => ({ share_settings: { ...(know === undefined ? {} : { know_choice: know }), ...(flag === undefined ? {} : { per_contact_private: flag }) } });

test('X1 STRICT (.vcf, send, introduce): only an answered "shown" leaves; unasked, pending, private, the old mark, unreadable and blocked all stay home', () => {
  assert.equal(mayLeave(rec(1, { metadata: ans('shown') })), true);
  for (const [label, md] of [['unasked', {}], ['pending', ans('pending')], ['private', ans('private')], ['old mark over shown', ans('shown', true)], ['junk answer', ans('junk')], ['broken container', { share_settings: 'x' }]] as const) {
    assert.equal(mayLeave(rec(2, { metadata: md })), false, label);
  }
  assert.equal(mayLeave(rec(3, { blocked: true, metadata: ans('shown') })), false);
});

test('X2 BOOK (.json): the BASE meaning: unasked and pending stay IN; explicit private, the old mark (even over shown), unreadable and blocked stay home; shown is in', () => {
  for (const [label, md] of [['unasked', {}], ['unasked, no container', undefined], ['pending', ans('pending')], ['shown', ans('shown')], ['stored false', ans(undefined, false)]] as const) {
    assert.equal(mayLeaveBook(rec(1, { metadata: md })), true, label);
  }
  for (const [label, md] of [['explicit private', ans('private')], ['old mark', ans(undefined, true)], ['old mark over shown', ans('shown', true)], ['old mark over pending', ans('pending', true)], ['junk answer', ans('junk')], ['junk flag', ans(undefined, 'x')], ['broken container', { share_settings: 'x' }], ['metadata not an object', 'nope']] as const) {
    assert.equal(mayLeaveBook(rec(2, { metadata: md as never })), false, label);
  }
  assert.equal(mayLeaveBook(rec(3, { blocked: true })), false);
  for (const junk of [null, undefined, 'x', 5, []]) assert.equal(mayLeaveBook(junk), false);
});

test('X3 an explicit "private" answer is in NEITHER file, and a pending one is only in the .json', () => {
  const all = [rec(1, { name: 'PrivAnswer', metadata: ans('private') }), rec(2, { name: 'PendingName', metadata: ans('pending') }), rec(3, { name: 'ShownName', metadata: ans('shown') })];
  const json = toContactBookJson(exportable(all, 'book').records, '2026-01-02T03:04:05.000Z');
  const vcf = toVCardFile(exportable(all, 'vcf').records.map((r) => vcfEdge(contactRecordToEdge(r))));
  assert.equal(json.includes('PrivAnswer') || vcf.includes('PrivAnswer'), false);
  assert.ok(json.includes('PendingName') && json.includes('ShownName'));
  assert.equal(vcf.includes('PendingName'), false);
  assert.ok(vcf.includes('ShownName'));
  assert.equal(exportable(all, 'book').leftOut, 1);
  assert.equal(exportable(all, 'vcf').leftOut, 2);
});

test('X4 mayLeaveBook has ONE non-test caller (exportable, kind book) and exportable always names its kind: a new use fails here until it is reviewed', () => {
  const callers: string[] = [];
  const walk = (dir: string): void => {
    for (const n of readdirSync(join(REPO, dir))) {
      if (n === 'node_modules' || n.startsWith('.')) continue;
      const rel = `${dir}/${n}`;
      if (statSync(join(REPO, rel)).isDirectory()) walk(rel);
      else if (/\.(ts|tsx)$/.test(n) && !/\.(test|selftest)\.(ts|tsx)$/.test(n)) { const t = code(read(rel)); if (/\bmayLeaveBook\b/.test(t)) callers.push(rel); }
    }
  };
  walk('src');
  assert.deepEqual(callers, ['src/lib/contacts/exportable.ts']);
  const src = code(read('src/lib/contacts/exportable.ts'));
  assert.equal((src.match(/\bmayLeaveBook\b/g) ?? []).length, 2, 'its definition and the one use inside exportable');
  assert.match(src, /kind === 'book' \? mayLeaveBook : mayLeave/);
});
