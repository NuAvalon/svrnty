// Run: npx tsx --test src/components/import-contacts-size.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FILE_TOO_LARGE_MESSAGE, FileTooLarge } from '@/lib/sync/cloud/within';
import { PHONE_ADDRESS_BOOK_MAX_BYTES_PLACEHOLDER } from '@/lib/sync/cloud/size-limits';
import { vcfReadFailureMessage } from './import-contacts-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const dialog = stripComments(readFileSync(join(HERE, 'ImportContactsDialog.tsx'), 'utf8'));

test('the phone-book byte cap is 500 MB and the too-large sentence is the existing sentence byte for byte', () => {
  assert.equal(PHONE_ADDRESS_BOOK_MAX_BYTES_PLACEHOLDER, 500 * 1024 * 1024);
  assert.equal(FILE_TOO_LARGE_MESSAGE, 'That file is too large to import.');
  assert.equal(vcfReadFailureMessage(new FileTooLarge()), 'That file is too large to import.');
});

test('GUARD: the vcf file is opened with openWithin before parsing, and both come before the book comparison and every write', () => {
  const handleFile = dialog.slice(dialog.indexOf('const handleFile = async'), dialog.indexOf('const handleConfirm = async'));
  const openAt = handleFile.indexOf('await openWithin(file, PHONE_ADDRESS_BOOK_MAX_BYTES_PLACEHOLDER)');
  const parseAt = handleFile.indexOf('fromVCard(text)');
  const bookAt = handleFile.indexOf('await getAllContacts(');
  assert.ok(openAt >= 0 && parseAt > openAt, 'bounded open before parse');
  assert.ok(bookAt > parseAt, 'the file is parsed before even the comparison read');
  assert.ok(!/\b(?:addContactFromFile|updateContact|applyImportPlan)\(/.test(handleFile), 'the parse/preview step writes nothing');
});
