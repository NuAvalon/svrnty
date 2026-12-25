import type { Page } from '@playwright/test';

export async function confirmRecovery(page: Page) {
  const display = page.getByTestId('seed-phrase-display');
  await display.waitFor({ timeout: 90_000 });
  const phrase = (await display.textContent()) ?? '';
  const words = phrase.split(' ');
  await page.getByRole('checkbox', { name: /written this down offline/i }).check();
  await page.getByRole('button', { name: /i have it/i }).click();
  const inputs = page.locator('input[data-position]');
  await inputs.first().waitFor();
  for (const input of await inputs.all()) {
    await input.fill(words[Number(await input.getAttribute('data-position')) - 1]);
  }
  await page.getByRole('button', { name: 'Continue', exact: true }).click();
  return phrase;
}
