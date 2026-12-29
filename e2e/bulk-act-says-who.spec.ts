import { confirmRecovery } from './fixtures/confirm-recovery';
import { importClassicalContacts } from './helpers/classical-contacts';
import { test, expect, type Page } from '@playwright/test';

/**
 * Several people selected, Block tapped once, and the write for the first of them fails: the screen says who isn't blocked and keeps them selected.
 * Before, the next person's success cleared the message and the whole selection. Only the one failing write is staged.
 */
const UNLOCK_PW = 'e2e-passphrase-1234';

async function genesis(page: Page) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Bulk Owner');
  const email = page.getByPlaceholder('your@email.com');
  if (await email.count()) await email.fill('bulk-owner@example.test');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(UNLOCK_PW);
  await page.getByPlaceholder('Confirm passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
}

test('a Block that fails for one of three people names that person, and a second tap blocks them', async ({ page }, testInfo) => {
  test.setTimeout(120_000);
  await page.addInitScript(() => {
    const put = IDBObjectStore.prototype.put;
    const w = window as unknown as { failContactWrites: number };
    w.failContactWrites = 0;
    IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...args: Parameters<typeof put>) {
      if (this.name === 'contacts' && w.failContactWrites > 0) { w.failContactWrites -= 1; throw new DOMException('staged', 'QuotaExceededError'); }
      return put.apply(this, args);
    };
  });
  await genesis(page);
  const everybody = ['Ana Arc', 'Ben Bow', 'Cleo Coe'];
  await importClassicalContacts(page, everybody);
  const row = (name: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: name });
  const block = page.getByRole('button', { name: 'Block', exact: true });
  const result = page.getByTestId('bulk-result');

  await page.getByRole('button', { name: 'Select multiple' }).click();
  for (const name of everybody) await row(name).click();
  await expect(page.getByText('3 selected')).toBeVisible();
  await page.evaluate(() => { (window as unknown as { failContactWrites: number }).failContactWrites = 1; });
  await block.click();

  await expect(result).toContainText("wasn't blocked. They stay selected.", { timeout: 30_000 });
  await expect(result).toContainText("Blocking didn't finish. Try again.");
  await expect(result).toContainText('The other 2 are blocked.');
  await expect(page.getByText('1 selected')).toBeVisible();
  const said = await result.innerText();
  const named = everybody.filter((name) => said.includes(name));
  expect(named, 'exactly one person is named').toHaveLength(1);
  await expect(row(named[0]), 'and that person is still in the open list').toBeVisible();
  for (const name of everybody.filter((n) => n !== named[0])) await expect(row(name)).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath('bulk-desktop.png') });
  await page.setViewportSize({ width: 390, height: 844 });
  await result.scrollIntoViewIfNeeded();
  await page.screenshot({ path: testInfo.outputPath('bulk-phone.png') });

  await block.click();
  await expect(page.getByText('0 selected')).toBeVisible({ timeout: 30_000 });
  await expect(result, 'all went well: nothing to say').toHaveCount(0);
  await expect(row(named[0])).toHaveCount(0);
});
