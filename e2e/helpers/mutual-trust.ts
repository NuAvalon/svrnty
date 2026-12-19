// Test helpers for a KEYED contact with the evidence the Trust tap reads, and the Verify sheet path, shared by the specs that need a real trusted or verified contact.
// Everything here goes through the app's own screens and the store's own functions (see mutual-contact-harness.ts); nothing is written to the app from outside.
import { expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { realCard, importCard } from './real-card';

export const PASS = 'e2e-passphrase-1234'; // the one genesis() below uses
export const BEFORE_TRUST = 'Before you Trust them, make sure this key is theirs.';
export const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

/**
 * Open Verify on the node, tick the box on the other-channel path (the key is on the sheet; the box starts unchecked and Confirm waits for it), and close the saved sheet.
 * via 'verify': the Verify entry (the sheet carries no Trust line). via 'trust': the Trust tap on an unverified contact (the sheet carries the one line saying why Verify comes first).
 */
export async function verifyThroughSheet(page: Page, node: ReturnType<Page['locator']>, via: 'verify' | 'trust' = 'verify') {
  const sheet = page.getByTestId('verify-sheet');
  await node.click();
  await page.getByTestId('card-actions-toggle').click();
  await page.getByTestId(via === 'trust' ? 'galaxy-trust' : 'galaxy-verify').click();
  await expect(sheet).toBeVisible();
  if (via === 'trust') await expect(sheet.getByTestId('verify-before-trust')).toHaveText(BEFORE_TRUST);
  else await expect(sheet.getByTestId('verify-before-trust')).toHaveCount(0);
  await expect(sheet.getByTestId('verify-fingerprint')).toBeVisible();
  await sheet.getByTestId('verify-path-other-channel').click();
  await expect(sheet.getByTestId('verify-code-matches'), 'the box starts unchecked: nothing ticks it for the owner').not.toBeChecked();
  await expect(sheet.getByTestId('verify-confirm'), 'Confirm waits for the box').toBeDisabled();
  await sheet.getByTestId('verify-code-matches').check();
  await sheet.getByTestId('verify-confirm').click();
  await expect(sheet.getByTestId('verify-saved')).toBeVisible({ timeout: 15_000 });
  await sheet.getByTestId('verify-close').click();
  await expect(sheet).toHaveCount(0);
}

/** Pin the state before reading the menu: the card is open (a node click toggles it) and its actions menu is open. */
export async function openCardMenu(page: Page, node: ReturnType<Page['locator']>) {
  if (!(await page.getByTestId('trust-node-detail').isVisible())) await node.click();
  await expect(page.getByTestId('trust-node-detail')).toBeVisible();
  if (!(await page.getByTestId('galaxy-verify').isVisible())) await page.getByTestId('card-actions-toggle').click();
  await expect(page.getByTestId('galaxy-verify')).toBeVisible();
}

export async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const email = page.getByPlaceholder('your@email.com');
  if (await email.count()) await email.fill('trust-e2e@example.test');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  const welcome = page.getByRole('heading', { name: /welcome back/i });
  try {
    await welcome.waitFor({ state: 'visible', timeout: 3_000 });
    await page.getByPlaceholder('Enter passphrase').fill('e2e-passphrase-1234');
    await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  } catch {
    /* already unlocked */
  }
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

/**
 * A KEYED contact imported through the real dialog (a canonical id), then given the evidence the Trust tap reads (the owner's pass to them, and optionally theirs to the owner) through the
 * store's own functions. The page is then reloaded and unlocked, as a person coming back to the app would, so the screens read the sealed lists afresh; the Galaxy lists the contact.
 */
export async function keyedContactWithPasses(page: Page, name: string, passes: 'mine' | 'both', ownerName = 'Verify Binds Key ' + name) {
  const person = await realCard(name);
  await genesis(page, ownerName);
  await importCard(page, person.card);
  await page.addScriptTag({ content: bundle('e2e/helpers/mutual-contact-harness.ts') });
  await page.evaluate((p) => window.__mu.init(p), PASS);
  const owner = await page.evaluate(() => window.__mu.owner());
  await page.evaluate(([o, f]) => window.__mu.iAdmittedThem(o, f), [owner, person.fingerprint] as const);
  if (passes === 'both') await page.evaluate(([o, f]) => window.__mu.theyAdmittedMe(o, f), [owner, person.fingerprint] as const);
  await page.reload();
  await page.getByPlaceholder('Enter passphrase').fill(PASS);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  await expect(page.getByRole('tab', { name: 'Galaxy', exact: true })).toBeVisible({ timeout: 30_000 });
  await page.addScriptTag({ content: bundle('e2e/helpers/mutual-contact-harness.ts') });
  await page.evaluate((p) => window.__mu.init(p), PASS);
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
  await expect(page.getByTestId('trust-map')).toBeVisible();
  const node = page.locator(`[data-testid="trust-node"][data-fingerprint="${person.fingerprint}"]`);
  await expect(node, 'the imported contact is in the galaxy, not yet trusted').toBeVisible({ timeout: 20_000 });
  await expect(node).not.toHaveAttribute('data-bond-state', 'trust-sent');
  return { node, owner, fingerprint: person.fingerprint };
}
