import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';

/**
 * A person restores an older backup on a new phone and changes their email there: the contact takes the change.
 *
 * The backup is made BEFORE two updates went out, so the restored phone knows a lower number than the contact has already seen. With a plain counter
 * the contact drops the next update in silence, while the sender's screen says it was sent. Everything goes through the screens and a real relay:
 * genesis, the signed packages, the vault export, the restore in an empty browser profile, the Revise dialog, and the receiver's own poll.
 * Contacts are encrypted at rest, so the receiver's card is read, not its database. Desktop Chromium only: a transport path, not a layout.
 */
const UNLOCK_PW = 'e2e-passphrase-1234';
const EXPORT_PW = 'export-e2e-pass-5678';

async function genesis(page: Page, name: string, email: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const e = page.getByPlaceholder('your@email.com');
  if (await e.count()) await e.fill(email);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(UNLOCK_PW);
  await page.getByPlaceholder('Confirm passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
}

async function copyPackage(page: Page): Promise<string> {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('share-identity-from-card').click();
  await page.getByRole('tab', { name: 'Copy' }).click();
  const pre = page.locator('[role="dialog"] pre').first();
  await expect(pre).toBeVisible();
  const text = (await pre.innerText()).trim();
  await page.keyboard.press('Escape');
  return text;
}

async function importPackage(page: Page, pkg: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  // two buttons say "Import Contact": the vCard one carries a test id, the signed-package one does not
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await page.getByPlaceholder('Paste the signed identity package here...').fill(pkg);
  await page.getByRole('button', { name: /Verify & Import/ }).click();
  await expect(page.locator('[role="dialog"]').getByText(/imported|added|verified|success/i).first()).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}

/** Open a contact's card in the book and return the card text (More expanded). */
async function cardText(page: Page, name: string): Promise<string> {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  const row = page.locator('[data-testid="contact-row"]').filter({ hasText: name }).first();
  await expect(row).toBeVisible({ timeout: 20_000 });
  const card = page.locator('.contacts-book-pane [data-testid="contact-action-card"]');
  if (!(await card.count())) await row.click(); // a row click TOGGLES its card: only open it if it is closed
  await expect(card).toBeVisible();
  const more = card.getByTestId('star-sheet-expand');
  if (await more.count()) {
    const t = (await more.innerText()).trim();
    if (/more/i.test(t)) await more.click();
  }
  return (await card.innerText()).replace(/\s+/g, ' ');
}

async function exportVault(page: Page, dest: string) {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('card-actions-toggle').click();
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await page.getByTestId('vault-export-passphrase').fill(EXPORT_PW);
  await page.getByTestId('vault-export-confirm').fill(EXPORT_PW);
  const downloading = page.waitForEvent('download');
  await page.getByTestId('vault-export-download').click();
  await (await downloading).saveAs(dest);
  await page.keyboard.press('Escape');
}

/** Change the email on the Identity card and send it to Bob. */
async function sendEmail(page: Page, email: string) {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('identity-card-methods').getByRole('button', { name: /^Revise .*mail/i }).first().click();
  const dlg = page.locator('[role="dialog"]').filter({ hasText: /Revise/ });
  await expect(dlg).toBeVisible();
  await dlg.locator('input[type="text"], input:not([type])').first().fill(email);
  await dlg.getByText('Bob Receiver').first().click(); // the row's label wraps the recipient checkbox
  await dlg.getByRole('button', { name: /Send update/ }).click();
  await expect(dlg.getByText(/Sent to 1 contact/i)).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}

async function bobSees(page: Page, email: string) {
  await expect.poll(async () => (await cardText(page, 'Alice Sender')).includes(email), { timeout: 90_000, intervals: [3000, 5000] }).toBe(true);
}

test('after an older backup is restored on a new phone, a contact takes the next change', async ({ browser }, testInfo) => {
  test.setTimeout(360_000);
  const oldPhone = await browser.newContext();
  const A = await oldPhone.newPage();
  const B = await (await browser.newContext()).newPage();
  await genesis(A, 'Alice Sender', 'alice-0@example.test');
  await genesis(B, 'Bob Receiver', 'bob-recv@example.test');
  const pkgA = await copyPackage(A);
  const pkgB = await copyPackage(B);
  await importPackage(B, pkgA);
  await importPackage(A, pkgB);

  const vault = testInfo.outputPath('vault.svrnty');
  await exportVault(A, vault);
  // Two changes after the backup. Control: Bob takes both, so the road works and his last seen number is above the backup's.
  await sendEmail(A, 'alice-1@example.test');
  await bobSees(B, 'alice-1@example.test');
  await sendEmail(A, 'alice-2@example.test');
  await bobSees(B, 'alice-2@example.test');
  await oldPhone.close(); // the old phone is gone

  const C = await (await browser.newContext()).newPage();
  await C.goto('/');
  await C.getByRole('button', { name: /restore your identity from a vault file/i }).click();
  await C.setInputFiles('[data-testid="restore-file-input"]', vault);
  await C.getByPlaceholder('Encryption password from export').fill(EXPORT_PW);
  await C.getByRole('button', { name: /^restore identity$/i }).click();
  await expect(C.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await sendEmail(C, 'alice-3@example.test');
  await bobSees(B, 'alice-3@example.test');
});
