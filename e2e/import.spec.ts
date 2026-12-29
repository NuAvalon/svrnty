import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';
import path from 'path';

// The 0.12 "import the gray sea" demo-arc flow (T11). Drives the REAL app end-to-end:
// create identity → import a multi-contact vCard → dedup preview → confirm-gate → re-import merges.
// This is the standing verification for ImportContactsDialog (React not checkable in-container).
// Multi-contact fixture is deliberate: it exercises the keyless-fingerprint fix —
// with the old fingerprint='' the 2nd gray would ConstraintError on the UNIQUE index.

const VCF = path.join(__dirname, 'fixtures', 'contacts.vcf'); // 3 distinct grays (name/phone/email)

// Reuses the create-identity foundation (mirrors e2e/identity.spec.ts). Each test = fresh context
// → empty IndexedDB, so the first import lands into an empty book.
async function createIdentity(page: Page) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Alice E2E');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 15_000 });
}

test('import the gray sea: vCard → grays → dedup preview → confirm; re-import merges (idempotent)', async ({ page }) => {
  await createIdentity(page);
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();

  // First import: 3 gray contacts into an empty book → all fresh.
  await page.getByTestId('import-contacts-trigger').click();
  await expect(page.getByTestId('import-contacts-dialog')).toBeVisible();
  await page.getByTestId('vcf-input').setInputFiles(VCF);
  await expect(page.getByTestId('import-preview')).toBeVisible();
  await expect(page.getByTestId('fresh-count')).toHaveText('3');

  // Confirm-gate (B2): nothing is written until the explicit confirm — the preview above proves
  // the set is SHOWN before any addContact runs.
  await page.getByTestId('import-confirm').click();
  await expect(page.getByTestId('import-done')).toBeVisible();
  await page.getByRole('button', { name: /^Done$/ }).click();

  // Re-import the SAME .vcf → the dedup engine catches all 3 as merges (idempotent), 0 new.
  // Proves: multi-gray stored without collision + exact-key dedup end-to-end.
  await page.getByTestId('import-contacts-trigger').click();
  await page.getByTestId('vcf-input').setInputFiles(VCF);
  await expect(page.getByTestId('merge-count')).toHaveText('3');
  await expect(page.getByTestId('fresh-count')).toHaveText('0');
});

test('a whole address book again: the list of matches scrolls and Import stays in reach on a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await createIdentity(page);
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  const book = Array.from({ length: 300 }, (_, i) => `BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Person ${i}\r\nTEL:+1555${1000000 + i}\r\nEND:VCARD\r\n`).join('');
  const choose = async () => {
    await page.getByTestId('import-contacts-trigger').click();
    await page.getByTestId('vcf-input').setInputFiles({ name: 'book.vcf', mimeType: 'text/vcard', buffer: Buffer.from(book) });
  };
  await choose();
  await expect(page.getByTestId('fresh-count')).toHaveText('300');
  await page.getByTestId('import-confirm').click();
  await expect(page.getByTestId('import-done')).toContainText('Added 300 new contacts.', { timeout: 20_000 }); // it took 12 seconds when every add opened the whole book
  await page.getByRole('button', { name: /^Done$/ }).click();
  await choose();
  await expect(page.getByTestId('merge-count')).toHaveText('300');
  await expect(page.getByTestId('merge-row')).toHaveCount(100);
  await expect(page.getByTestId('merge-more')).toHaveText('Showing 100 of 300. Import updates all 300.');
  await page.getByTestId('import-confirm').click({ timeout: 10_000 });
  await expect(page.getByTestId('import-done')).toContainText('300 were already in your book.');
});

test('people with only a name: two of one name come in as two, and the same file again adds nobody', async ({ page }) => {
  await createIdentity(page);
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  const book = ['Ben', 'Ben', 'Aunt May'].map((n) => `BEGIN:VCARD\r\nVERSION:3.0\r\nFN:${n}\r\nEND:VCARD\r\n`).join('');
  const bring = async (line: string) => {
    await page.getByTestId('import-contacts-trigger').click();
    await page.getByTestId('vcf-input').setInputFiles({ name: 'names.vcf', mimeType: 'text/vcard', buffer: Buffer.from(book) });
    await page.getByTestId('import-confirm').click();
    await expect(page.getByTestId('import-done')).toContainText(line);
    await page.getByRole('button', { name: /^Done$/ }).click();
  };
  await bring('Added 3 new contacts.');
  await bring('3 were already in your book.');
});
