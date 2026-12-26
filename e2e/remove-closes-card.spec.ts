import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';
import { importClassicalContacts } from './helpers/classical-contacts';

/**
 * After somebody is removed, their open card closes: the screen shows no name and no button of a person the list says is gone.
 * R1: open, Remove: the row and the card are gone. The person beside them is untouched.
 * R2: a Remove that is refused (a row of the book doesn't open) keeps the row AND the card, beside the error.
 * R4: a Remove that is refused at the write itself (the book is held by another write) keeps them too, and the next try closes the card.
 * R3: removing others from the list (Select, Delete) leaves the card of a person who stays open, and closes the card of one who goes.
 */
const PASS = 'e2e-passphrase-1234';

async function bookOf(page: Page, names: string[]): Promise<void> {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Card Closer');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
  await importClassicalContacts(page, names);
}
const rowOf = (page: Page, name: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: name });
const cardOf = (page: Page) => page.getByTestId('contact-action-card');
async function tapRemove(page: Page): Promise<void> {
  await page.getByRole('button', { name: /^actions$/i }).click();
  await page.getByRole('menuitem', { name: /^remove$/i }).click();
  await page.getByTestId('trust-action-confirm-btn').click();
}

for (const [size, viewport] of [['desktop', { width: 1280, height: 800 }], ['phone', { width: 390, height: 844 }]] as const) {
  test.describe(size, () => {
    test.use({ viewport });
    test('R1 Remove closes the card of the removed person', async ({ page }, info) => {
      test.setTimeout(90_000);
      await bookOf(page, ['Alan Turing', 'Grace Hopper']);
      await rowOf(page, 'Alan Turing').click();
      await expect(cardOf(page), 'premise: the card is his').toContainText('Alan Turing');
      await tapRemove(page);
      await expect(rowOf(page, 'Alan Turing')).toHaveCount(0, { timeout: 20_000 });
      await expect(cardOf(page), 'no card of somebody who is gone').toHaveCount(0);
      await expect(page.getByText('Alan Turing')).toHaveCount(0);
      await expect(rowOf(page, 'Grace Hopper')).toBeVisible();
      await page.screenshot({ path: info.outputPath(`r1-${size}.png`) });
      await rowOf(page, 'Grace Hopper').click();
      await expect(cardOf(page), 'the next card opens as usual').toContainText('Grace Hopper');
    });
  });
}

test('R2 a refused Remove keeps the person and the card', async ({ page }) => {
  test.setTimeout(90_000);
  await bookOf(page, ['Alan Turing', 'Grace Hopper']);
  await rowOf(page, 'Alan Turing').click();
  await expect(cardOf(page)).toContainText('Alan Turing');
  // Another row of the book that doesn't open: every write to the book is refused while it is there.
  await page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((ok, no) => { const o = indexedDB.open('svrnty'); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); });
    await new Promise<void>((ok, no) => {
      const tx = db.transaction('contacts', 'readwrite'); const store = tx.objectStore('contacts'); const all = store.getAll();
      all.onsuccess = () => { store.put({ ...all.result[0], id: 'a-row-that-does-not-open' }); };
      tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error);
    });
    db.close();
  });
  await tapRemove(page);
  await expect(page.getByRole('alert').first(), 'the refusal is said').toBeVisible({ timeout: 20_000 });
  await expect(rowOf(page, 'Alan Turing')).toHaveCount(1);
  await expect(cardOf(page), 'he is still in the book, so his card stays').toContainText('Alan Turing');
});

test('R4 a Remove refused at the write itself keeps the person and the card, and the next try closes it', async ({ page }) => {
  test.setTimeout(120_000);
  await bookOf(page, ['Alan Turing', 'Grace Hopper']);
  await rowOf(page, 'Alan Turing').click();
  await expect(cardOf(page)).toContainText('Alan Turing');
  // Another write holds the book: every check before the write passes, then the write gives up after its wait.
  await page.evaluate(() => new Promise<void>((held) => {
    void navigator.locks.request('svrnty-contact-book', { mode: 'exclusive' }, () => new Promise<void>((free) => {
      (window as unknown as { freeBook: () => void }).freeBook = free;
      held();
    }));
  }));
  await tapRemove(page);
  await expect(page.getByText('Remove not saved. Try again.').first(), 'the refusal is said').toBeVisible({ timeout: 30_000 });
  await expect(rowOf(page, 'Alan Turing')).toHaveCount(1);
  await expect(cardOf(page), 'nothing was removed, so his card stays').toContainText('Alan Turing');
  await page.evaluate(() => (window as unknown as { freeBook: () => void }).freeBook());
  await tapRemove(page);
  await expect(rowOf(page, 'Alan Turing')).toHaveCount(0, { timeout: 20_000 });
  await expect(cardOf(page)).toHaveCount(0);
});

test('R3 removing people from the list closes only the card of somebody who goes', async ({ page }) => {
  test.setTimeout(90_000);
  page.on('dialog', (d) => void d.accept());
  await bookOf(page, ['Alan Turing', 'Grace Hopper', 'Ada Lovelace']);
  const removeFromList = async (name: string) => {
    await page.getByRole('button', { name: /^select multiple$/i }).click();
    await rowOf(page, name).click();
    await page.getByRole('button', { name: /^delete$/i }).click();
    await expect(rowOf(page, name)).toHaveCount(0, { timeout: 20_000 });
  };
  await rowOf(page, 'Alan Turing').click();
  await expect(cardOf(page)).toContainText('Alan Turing');
  await removeFromList('Grace Hopper');
  await expect(cardOf(page), 'somebody else was removed: his card is back as it was').toContainText('Alan Turing');
  await removeFromList('Alan Turing');
  await expect(rowOf(page, 'Ada Lovelace')).toBeVisible();
  await expect(cardOf(page), 'he is gone, and so is his card').toHaveCount(0);
});
