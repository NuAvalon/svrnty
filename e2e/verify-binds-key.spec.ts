// Trust needs a Verify stamp for the contact's current key, on the user path in a real browser (desktop and a 390 px phone):
//  1. the trusted demo contacts exist after the seed (the store's create gate accepted their stamps),
//  2. a contact who has not added the owner back (the keyless demo row has no canonical id and can never be mutual; a keyed one-way contact) is NOT offered Trust, but Verify is its own entry and works,
//  3. for a contact who HAS added the owner back (both passes held), a Trust tap on an unverified contact opens Verify with one line saying why, and does NOT trust it; after Verify the Trust goes on
//     to its confirmation and works,
//  4. a plain Verify on a mutual contact does not go on to the Trust confirmation.
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { seedSampleGalaxy, SAMPLE_TESLA_FP } from './helpers/seed-sample-galaxy';
import { realCard, importCard } from './helpers/real-card';

const PASS = 'e2e-passphrase-1234'; // the one genesis() below uses
const BEFORE_TRUST = 'Before you Trust them, make sure this key is theirs.';
const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

/**
 * Open Verify on the node, tick the box on the other-channel path (the key is on the sheet; the box starts unchecked and Confirm waits for it), and close the saved sheet.
 * via 'verify': the Verify entry (the sheet carries no Trust line). via 'trust': the Trust tap on an unverified contact (the sheet carries the one line saying why Verify comes first).
 */
async function verifyThroughSheet(page: Page, node: ReturnType<Page['locator']>, via: 'verify' | 'trust' = 'verify') {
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
async function openCardMenu(page: Page, node: ReturnType<Page['locator']>) {
  if (!(await page.getByTestId('trust-node-detail').isVisible())) await node.click();
  await expect(page.getByTestId('trust-node-detail')).toBeVisible();
  if (!(await page.getByTestId('galaxy-verify').isVisible())) await page.getByTestId('card-actions-toggle').click();
  await expect(page.getByTestId('galaxy-verify')).toBeVisible();
}

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const email = page.getByPlaceholder('your@email.com');
  if (await email.count()) await email.fill('verify-binds-key@example.test');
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

const VIEWPORTS: Array<[string, { width: number; height: number } | null]> = [
  ['desktop', null],
  ['phone 390x844', { width: 390, height: 844 }],
];

for (const [vpName, viewport] of VIEWPORTS) {
  test.describe(`verify binds the key: ${vpName}`, () => {
    test.use({ bypassCSP: true }); // the harness is injected with addScriptTag, which the page's script policy refuses, as it should
    if (viewport) test.use({ viewport });

    test('the trusted demo contacts exist; a keyless demo row (no canonical id) is not offered Trust, and Verify, its own entry, works on it without trusting it', async ({ page }) => {
      test.setTimeout(120_000);
      await genesis(page, 'Verify Binds Key E2E');
      await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
      await expect(page.getByTestId('trust-map')).toBeVisible();
      await seedSampleGalaxy(page);

      // 1. the seed created trusted contacts through the store's real create gate
      const trusted = page.locator('[data-testid="trust-node"][data-bond-state="trust-sent"]');
      await expect(trusted.first()).toBeVisible({ timeout: 20_000 });
      expect(await trusted.count(), 'trusted demo contacts were created (their stamps passed the create gate)').toBeGreaterThan(0);

      // 2. the demo row has no canonical id and never added the owner back: it is NOT offered Trust. Verify is its own entry, reads "Verify", and opens the sheet without the Trust line.
      const tesla = page.locator(`[data-testid="trust-node"][data-fingerprint="${SAMPLE_TESLA_FP}"]`);
      await expect(tesla).toHaveAttribute('data-verified', 'false', { timeout: 15_000 });
      await expect(tesla).not.toHaveAttribute('data-bond-state', 'trust-sent');
      await tesla.click();
      await expect(page.getByTestId('trust-node-detail')).toBeVisible();
      await page.getByTestId('card-actions-toggle').click();
      await expect(page.getByTestId('galaxy-verify')).toHaveText('Verify');
      await expect(page.getByTestId('galaxy-trust'), 'a contact who never added the owner back is not offered Trust').toHaveCount(0);
      await page.getByTestId('galaxy-verify').click();
      const sheet = page.getByTestId('verify-sheet');
      await expect(sheet, 'the Verify entry opens the sheet').toBeVisible();
      await expect(sheet.getByTestId('verify-before-trust'), 'opened from Verify, not from Trust: no Trust line').toHaveCount(0);
      await page.keyboard.press('Escape'); // dismissed without confirming (verify-close only exists after a save)
      await expect(sheet).toHaveCount(0);
      await expect(tesla, 'closing Verify trusted nothing').not.toHaveAttribute('data-bond-state', 'trust-sent');
      await expect(tesla).toHaveAttribute('data-verified', 'false');

      // 3. Verify works on a keyless demo row
      await verifyThroughSheet(page, tesla, 'verify');
      await expect(tesla, 'the stamp counts for this contact\'s own key').toHaveAttribute('data-verified', 'true', { timeout: 15_000 });

      // 4. after Verify there is still no Trust for it: no confirmation opened, the entry now reads "Verified", the row stays known.
      await expect(page.getByTestId('trust-action-confirm'), 'a plain Verify never goes on to the Trust confirmation').toHaveCount(0);
      await openCardMenu(page, tesla);
      await expect(page.getByTestId('galaxy-verify')).toHaveText('Verified');
      await expect(page.getByTestId('galaxy-trust')).toHaveCount(0);
      await expect(tesla).toHaveAttribute('data-bond-state', 'known');
    });

    /**
     * A KEYED contact imported through the real dialog (a canonical id), then given the evidence the Trust tap reads (the owner's pass to them, and optionally theirs to the owner) through the
     * store's own functions. The page is then reloaded and unlocked, as a person coming back to the app would, so the screens read the sealed lists afresh; the Galaxy lists the contact.
     */
    async function keyedContactWithPasses(page: Page, name: string, passes: 'mine' | 'both') {
      const person = await realCard(name);
      await genesis(page, 'Verify Binds Key ' + name);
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

    test('NEG: a KEYED contact who has NOT added the owner back (only the owner\'s pass is held): no Trust item; Verify works and reads Verified; nothing is trusted', async ({ page }) => {
      test.setTimeout(180_000);
      const { node, owner, fingerprint } = await keyedContactWithPasses(page, 'Oneway Olga', 'mine');
      await node.click();
      await page.getByTestId('card-actions-toggle').click();
      await expect(page.getByTestId('galaxy-verify')).toHaveText('Verify');
      await expect(page.getByTestId('galaxy-trust'), 'a one-way contact is not offered Trust').toHaveCount(0);
      await page.keyboard.press('Escape');
      await verifyThroughSheet(page, node, 'verify');
      await expect(node).toHaveAttribute('data-verified', 'true', { timeout: 15_000 });
      await expect(page.getByTestId('trust-action-confirm'), 'a plain Verify never goes on to the Trust confirmation').toHaveCount(0);
      await openCardMenu(page, node);
      await expect(page.getByTestId('galaxy-verify')).toHaveText('Verified');
      await expect(page.getByTestId('galaxy-trust'), 'verified does not make a one-way contact offered Trust').toHaveCount(0);
      await expect(node, 'a contact who never added the owner back is not trusted').toHaveAttribute('data-bond-state', 'known');
      expect(await page.evaluate((o) => window.__mu.grants(o), owner), 'no grant was written').not.toContain(fingerprint);
    });

    test('POS: a KEYED contact who HAS added the owner back (both passes held): a Trust tap opens Verify with its one line; Verify then Trust works end to end', async ({ page }) => {
      test.setTimeout(180_000);
      const { node, owner, fingerprint } = await keyedContactWithPasses(page, 'Mutual Mallory', 'both');
      await verifyThroughSheet(page, node, 'trust');
      await expect(node).toHaveAttribute('data-verified', 'true', { timeout: 15_000 });
      await expect(page.getByTestId('trust-action-confirm'), 'Verify then Trust: the confirmation opens').toBeVisible({ timeout: 15_000 });
      await page.getByTestId('trust-action-confirm-btn').click();
      await expect(node, 'a mutual, verified contact is trusted').toHaveAttribute('data-bond-state', 'trust-sent', { timeout: 15_000 });
      expect(await page.evaluate((o) => window.__mu.grants(o), owner), 'the Trust tap wrote the owner\'s grant').toContain(fingerprint);
    });

    test('POS2: a mutual contact: a plain Verify does not go on to Trust; the Trust item then goes straight to its confirmation (no second Verify)', async ({ page }) => {
      test.setTimeout(180_000);
      const { node, owner, fingerprint } = await keyedContactWithPasses(page, 'Mutual Mina', 'both');
      await verifyThroughSheet(page, node, 'verify');
      await expect(node).toHaveAttribute('data-verified', 'true', { timeout: 15_000 });
      await expect(page.getByTestId('trust-action-confirm'), 'a plain Verify never goes on to the Trust confirmation').toHaveCount(0);
      await expect(node, 'Verify alone trusts nothing').toHaveAttribute('data-bond-state', 'known');
      expect(await page.evaluate((o) => window.__mu.grants(o), owner), 'Verify alone wrote no grant').not.toContain(fingerprint);
      await openCardMenu(page, node);
      await expect(page.getByTestId('galaxy-verify')).toHaveText('Verified');
      await page.getByTestId('galaxy-trust').click();
      await expect(page.getByTestId('verify-sheet'), 'already verified: no second Verify').toHaveCount(0);
      await expect(page.getByTestId('trust-action-confirm')).toBeVisible({ timeout: 15_000 });
      await page.getByTestId('trust-action-confirm-btn').click();
      await expect(node).toHaveAttribute('data-bond-state', 'trust-sent', { timeout: 15_000 });
    });
  });
}
