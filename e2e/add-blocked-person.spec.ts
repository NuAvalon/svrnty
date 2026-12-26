import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';
import { realCard, importCard } from './helpers/real-card';

/**
 * Adding somebody the owner blocked, in the real app, with a real signed card, on a desktop and on a phone screen.
 *   AB1 blocked, then removed: the card is refused with the sentence and Unblock beside it, nobody is added; after Unblock the same card, still in the dialog, adds them
 *   AB2 blocked and still in the contacts: refused the same way; Unblock says they are here already, and they are back in the book
 *   AB3 (control) removed only, never blocked: the card adds them as before
 */
const PASS = crypto.randomUUID(); // a fresh one for every run
const REFUSED = "You can't add this person. They were blocked previously. Unblock them before you add them again.";

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

const rowOf = (page: Page, who: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: who });
const bookCard = (page: Page) => page.locator('.contacts-book-pane [data-testid="contact-action-card"]');

/** Open this person's card in the book (a row click toggles it) and pick one item of its menu, then confirm. */
async function act(page: Page, who: string, item: 'Block' | 'Remove') {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await expect(rowOf(page, who).first()).toBeVisible({ timeout: 20_000 });
  await rowOf(page, who).first().click();
  if (!(await bookCard(page).count())) await rowOf(page, who).first().click();
  await expect(bookCard(page)).toHaveCount(1);
  const toggle = bookCard(page).getByTestId('card-actions-toggle');
  await toggle.scrollIntoViewIfNeeded();
  await toggle.click({ timeout: 10_000 });
  await bookCard(page).getByTestId('card-actions-toggle-menu').getByRole('menuitem', { name: item, exact: true }).click();
  const confirm = page.getByTestId('trust-action-confirm');
  await expect(confirm).toHaveAttribute('data-action-kind', item.toLowerCase());
  await confirm.getByTestId('trust-action-confirm-btn').click();
  await expect(confirm).toHaveCount(0);
}

async function blockedView(page: Page, show: boolean) {
  await page.getByRole('button', { name: 'Book options' }).click();
  await page.getByRole('menuitem', { name: show ? /view blocked contacts/i : /hide blocked contacts/i }).click();
}

const dialog = (page: Page) => page.getByRole('dialog').filter({ hasText: 'Import Contact' });
const notice = (page: Page) => dialog(page).getByTestId('add-blocked');
const addTap = (page: Page) => dialog(page).getByRole('button', { name: /Verify & Import/ }).click();

/** The card goes into the dialog and is refused: the sentence, and Unblock, whole on the screen. The dialog stays open. */
async function refused(page: Page, card: string, shot: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await dialog(page).getByPlaceholder('Paste the signed identity package here...').fill(card);
  await addTap(page);
  await expect(notice(page)).toContainText(REFUSED, { timeout: 30_000 });
  await expect(dialog(page).getByText(/added successfully/i)).toHaveCount(0);
  const unblock = notice(page).getByTestId('add-blocked-unblock');
  await unblock.scrollIntoViewIfNeeded();
  await expect(unblock).toBeInViewport({ ratio: 1 });
  const width = page.viewportSize()!.width;
  for (const el of [notice(page), unblock]) {
    const box = (await el.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
  }
  expect((await unblock.boundingBox())!.height).toBeGreaterThanOrEqual(44);
  await page.screenshot({ path: test.info().outputPath(shot) });
  await unblock.click();
}

for (const [vpName, viewport] of [['desktop', { width: 1280, height: 800 }], ['phone 390x844', { width: 390, height: 844 }]] as const) {
  test.describe(`Adding a blocked person from their card: ${vpName}`, () => {
    test.setTimeout(180_000);
    test.use({ viewport });

    test('AB1 blocked, then removed: refused with Unblock beside it; after Unblock the same card adds them', async ({ page }) => {
      const x = await realCard('Blocked Xavier');
      await genesis(page, 'Gina');
      await importCard(page, x.card);
      await act(page, 'Blocked Xavier', 'Block');
      await blockedView(page, true);
      await act(page, 'Blocked Xavier', 'Remove');
      await expect(rowOf(page, 'Blocked Xavier')).toHaveCount(0);
      await blockedView(page, false);

      await refused(page, x.card, 'refused.png');
      await expect(notice(page)).toContainText('Unblocked. Tap Verify & Import to add them.', { timeout: 15_000 });
      await expect(notice(page).getByTestId('add-blocked-unblock')).toHaveCount(0);
      await expect(rowOf(page, 'Blocked Xavier'), 'an Unblock never adds by itself').toHaveCount(0);
      await page.screenshot({ path: test.info().outputPath('unblocked.png') });

      await addTap(page);
      await expect(dialog(page).getByText(/added successfully/i).first()).toBeVisible({ timeout: 30_000 });
      await page.keyboard.press('Escape');
      await expect(rowOf(page, 'Blocked Xavier').first()).toBeVisible({ timeout: 15_000 });
    });

    test('AB2 blocked and still in the contacts: refused; Unblock says they are here already', async ({ page }) => {
      const y = await realCard('Blocked Yvonne');
      await genesis(page, 'Gina');
      await importCard(page, y.card);
      await act(page, 'Blocked Yvonne', 'Block');
      await expect(rowOf(page, 'Blocked Yvonne')).toHaveCount(0);

      await refused(page, y.card, 'refused-here.png');
      await expect(notice(page)).toContainText("Unblocked. They're in your contacts already.", { timeout: 15_000 });
      await page.keyboard.press('Escape');
      await expect(rowOf(page, 'Blocked Yvonne').first()).toBeVisible({ timeout: 15_000 });
    });

    test('AB3 control: removed only, never blocked: the card adds them as before', async ({ page }) => {
      const z = await realCard('Removed Zoe');
      await genesis(page, 'Gina');
      await importCard(page, z.card);
      await act(page, 'Removed Zoe', 'Remove');
      await expect(rowOf(page, 'Removed Zoe')).toHaveCount(0);
      await importCard(page, z.card);
      await expect(rowOf(page, 'Removed Zoe').first()).toBeVisible({ timeout: 15_000 });
    });
  });
}
