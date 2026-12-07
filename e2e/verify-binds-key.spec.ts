// Trust needs a Verify stamp for the contact's current key, on the user path in a real browser (desktop and a 390 px phone):
//  1. the trusted demo contacts exist after the seed (the store's create gate accepted their stamps),
//  2. a Trust tap on a contact that is not verified opens Verify and does NOT trust it,
//  3. Verify works on a keyless demo row (the store drops its real fingerprint field; its stand-in is the key),
//  4. after Verify, Trust works for a contact who HAS added the owner back (both passes held), and is refused, with its sentence on screen, for one who has not (the keyless demo row has no
//     canonical id and can never be mutual).
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { seedSampleGalaxy, SAMPLE_TESLA_FP } from './helpers/seed-sample-galaxy';
import { realCard, importCard } from './helpers/real-card';

const PASS = 'e2e-passphrase-1234'; // the one genesis() below uses
const NOT_MUTUAL = "Trust opens once you've both added each other.";
const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

/** Open Verify on the node (Trust tap on an unverified contact), do the other-channel check with the grouped fingerprint the sheet shows, and close the saved sheet. */
async function verifyThroughSheet(page: Page, node: ReturnType<Page['locator']>) {
  const sheet = page.getByTestId('verify-sheet');
  await node.click();
  await page.getByTestId('card-actions-toggle').click();
  await page.getByTestId('galaxy-trust').click();
  await expect(sheet).toBeVisible();
  const grouped = (await sheet.getByTestId('verify-fingerprint').innerText()).trim();
  await sheet.getByTestId('verify-path-other-channel').click();
  await sheet.getByTestId('verify-paste').fill(grouped);
  await sheet.getByTestId('verify-code-matches').check();
  await sheet.getByTestId('verify-confirm').click();
  await expect(sheet.getByTestId('verify-saved')).toBeVisible({ timeout: 15_000 });
  await sheet.getByTestId('verify-close').click();
  await expect(sheet).toHaveCount(0);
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

    test('the trusted demo contacts exist; a Trust tap on an unverified contact opens Verify and does not trust; Verify then Trust is refused on a keyless demo row (it has no canonical id)', async ({ page }) => {
      test.setTimeout(120_000);
      await genesis(page, 'Verify Binds Key E2E');
      await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
      await expect(page.getByTestId('trust-map')).toBeVisible();
      await seedSampleGalaxy(page);

      // 1. the seed created trusted contacts through the store's real create gate
      const trusted = page.locator('[data-testid="trust-node"][data-bond-state="trust-sent"]');
      await expect(trusted.first()).toBeVisible({ timeout: 20_000 });
      expect(await trusted.count(), 'trusted demo contacts were created (their stamps passed the create gate)').toBeGreaterThan(0);

      // 2. a Trust tap on a contact that is not verified opens Verify and trusts nothing
      const tesla = page.locator(`[data-testid="trust-node"][data-fingerprint="${SAMPLE_TESLA_FP}"]`);
      await expect(tesla).toHaveAttribute('data-verified', 'false', { timeout: 15_000 });
      await expect(tesla).not.toHaveAttribute('data-bond-state', 'trust-sent');
      await tesla.click();
      await expect(page.getByTestId('trust-node-detail')).toBeVisible();
      await page.getByTestId('card-actions-toggle').click();
      await page.getByTestId('galaxy-trust').click();
      const sheet = page.getByTestId('verify-sheet');
      await expect(sheet, 'Trust on an unverified contact opens Verify').toBeVisible();
      await page.keyboard.press('Escape'); // dismissed without confirming (verify-close only exists after a save)
      await expect(sheet).toHaveCount(0);
      await expect(tesla, 'closing Verify trusted nothing').not.toHaveAttribute('data-bond-state', 'trust-sent');
      await expect(tesla).toHaveAttribute('data-verified', 'false');

      // 3. Verify works on a keyless demo row
      await verifyThroughSheet(page, tesla);
      await expect(tesla, 'the stamp counts for this contact\'s own key').toHaveAttribute('data-verified', 'true', { timeout: 15_000 });

      // 4. the keyless demo row has no canonical id and never added the owner back: after Verify the Trust the owner asked for goes on to its confirmation, and confirming it is REFUSED. The row stays
      //    known and the sentence that names the reason is on screen. (The Trust option is still offered for such a row; hiding it is a separate change, not pinned here as correct.)
      await expect(page.getByTestId('trust-action-confirm'), 'Verify then Trust: the confirmation opens').toBeVisible({ timeout: 15_000 });
      await expect(tesla, 'nothing is trusted before the confirmation').not.toHaveAttribute('data-bond-state', 'trust-sent');
      await expect(page.getByText(NOT_MUTUAL), 'the sentence is the refusal itself: it is not on screen before the click').toHaveCount(0);
      await page.getByTestId('trust-action-confirm-btn').click();
      await expect(page.getByText(NOT_MUTUAL).first(), 'the refusal names its reason on screen').toBeVisible({ timeout: 15_000 });
      await expect(tesla, 'a contact who never added the owner back is not trusted').not.toHaveAttribute('data-bond-state', 'trust-sent');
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

    test('NEG: a KEYED contact who has NOT added the owner back (only the owner\'s pass is held): Verify then Trust is refused, with its sentence', async ({ page }) => {
      test.setTimeout(180_000);
      const { node, owner, fingerprint } = await keyedContactWithPasses(page, 'Oneway Olga', 'mine');
      await verifyThroughSheet(page, node);
      await expect(node).toHaveAttribute('data-verified', 'true', { timeout: 15_000 });
      await expect(page.getByTestId('trust-action-confirm'), 'Verify then Trust: the confirmation opens').toBeVisible({ timeout: 15_000 });
      await expect(page.getByText(NOT_MUTUAL), 'the sentence is the refusal itself: it is not on screen before the click').toHaveCount(0);
      await page.getByTestId('trust-action-confirm-btn').click();
      await expect(page.getByText(NOT_MUTUAL).first(), 'the refusal names its reason on screen').toBeVisible({ timeout: 15_000 });
      await expect(node, 'a contact who never added the owner back is not trusted').toHaveAttribute('data-bond-state', 'known');
      expect(await page.evaluate((o) => window.__mu.grants(o), owner), 'a refused tap writes no grant').not.toContain(fingerprint);
    });

    test('POS: a KEYED contact who HAS added the owner back (both passes held): Verify then Trust works end to end', async ({ page }) => {
      test.setTimeout(180_000);
      const { node, owner, fingerprint } = await keyedContactWithPasses(page, 'Mutual Mallory', 'both');
      await verifyThroughSheet(page, node);
      await expect(node).toHaveAttribute('data-verified', 'true', { timeout: 15_000 });
      await expect(page.getByTestId('trust-action-confirm'), 'Verify then Trust: the confirmation opens').toBeVisible({ timeout: 15_000 });
      await page.getByTestId('trust-action-confirm-btn').click();
      await expect(node, 'a mutual, verified contact is trusted').toHaveAttribute('data-bond-state', 'trust-sent', { timeout: 15_000 });
      await expect(page.getByText(NOT_MUTUAL), 'and no refusal sentence is shown').toHaveCount(0);
      expect(await page.evaluate((o) => window.__mu.grants(o), owner), 'the Trust tap wrote the owner\'s grant').toContain(fingerprint);
    });
  });
}
