import { test, expect, type Page } from '@playwright/test';
import { seedAliceWithBob } from './fixtures/deposit-note';
import { NOTE_BODY_MAX_BYTES } from '../src/lib/messaging/note-size';
import { NOTES_COPY } from '../src/components/notes/notes-copy';

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

test('T5 an over-cap draft cannot send, and a 413 keeps the accepted-size draft in the box', async ({ page }) => {
  test.setTimeout(120_000);
  await page.route('**/api/relay/envelope', (route) => {
    if (route.request().method() === 'POST') {
      return route.fulfill({ status: 413, contentType: 'application/json', body: '{"error":"too large"}' });
    }
    return route.fallback();
  });

  await genesis(page, 'Size Cap Owner');
  const { bob } = await seedAliceWithBob(page);
  await page.getByTestId('tab-notes').click();
  const panel = page.getByTestId('notes-inbox');
  await expect(panel).toBeVisible();
  await panel.getByTestId('notes-contact-picker').selectOption(bob.fingerprint);

  const overCapBody = 'x'.repeat(NOTE_BODY_MAX_BYTES + 1);
  await panel.getByTestId('notes-compose').fill(overCapBody);
  await expect(panel.getByTestId('notes-send-btn')).toBeDisabled();
  await expect(panel.getByTestId('notes-size-status')).toHaveText(NOTES_COPY.sizeOver(1));

  const sendableBody = 'short enough for the relay';
  await panel.getByTestId('notes-compose').fill(sendableBody);
  await expect(panel.getByTestId('notes-size-status')).toHaveCount(0);
  await expect(panel.getByTestId('notes-send-btn')).toBeEnabled();
  await panel.getByTestId('notes-send-btn').click();

  await expect(panel.getByTestId('notes-send-status')).toHaveText(NOTES_COPY.notSentTooLong, { timeout: 30_000 });
  await expect(panel.getByTestId('notes-compose')).toHaveValue(sendableBody);
  const outbound = panel.locator('[data-direction="outbound"]').filter({ hasText: sendableBody });
  await expect(outbound).toHaveCount(1);
  await expect(outbound.getByTestId('notes-sent-status')).toHaveText(NOTES_COPY.notSent);
});
