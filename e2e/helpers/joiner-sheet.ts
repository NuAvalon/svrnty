// The joiner's sheet, as a person drives it. Somebody new: "Apply defaults", then, if the default lens would give them anything they were never given, one
// confirm per method and Accept (no "confirm all" exists to press). Somebody already in the book: "Keep as it is". Both end on the done screen's lines.
import { expect, type Page } from '@playwright/test';

export async function acceptDefaults(page: Page): Promise<void> {
  const defaults = page.getByTestId('join-sheet-defaults');
  await expect(defaults).toBeVisible({ timeout: 60_000 });
  await defaults.click();
  const done = page.getByTestId('join-done-line').first();
  const accept = page.getByTestId('join-sheet-accept');
  await expect(done.or(accept)).toBeVisible({ timeout: 60_000 });
  if (await accept.isVisible()) {
    for (const box of await page.locator('[data-testid^="join-widen-"]').all()) await box.check();
    await accept.click();
  }
  await expect(done).toBeVisible({ timeout: 60_000 });
}

export async function keepAsItIs(page: Page): Promise<void> {
  const keep = page.getByTestId('join-sheet-keep');
  await expect(keep).toBeVisible({ timeout: 60_000 });
  await keep.click();
  await expect(page.getByTestId('join-done-line').first()).toBeVisible({ timeout: 60_000 });
}

/** Tap Accept for somebody new without waiting for the outcome (a test that expects a stop line instead of the done screen): "Apply defaults", then the confirms and Accept if asked. */
export async function tapAccept(page: Page): Promise<void> {
  await page.getByTestId('join-sheet-defaults').click();
  const accept = page.getByTestId('join-sheet-accept');
  const asked = await accept.waitFor({ state: 'visible', timeout: 3_000 }).then(() => true, () => false);
  if (!asked) return;
  for (const box of await page.locator('[data-testid^="join-widen-"]').all()) await box.check();
  await accept.click();
}
