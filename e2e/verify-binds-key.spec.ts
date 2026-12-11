// Trust needs a Verify stamp for the contact's current key, on the user path in a real browser (desktop and a 390 px phone):
//  1. a contact who has not added the owner back (a keyed one-way contact) is NOT offered Trust, but Verify is its own entry and works,
//  2. for a contact who HAS added the owner back (both passes held), a Trust tap on an unverified contact opens Verify with one line saying why, and does NOT trust it; after Verify the Trust goes on
//     to its confirmation and works,
//  3. a plain Verify on a mutual contact does not go on to the Trust confirmation.
import { test, expect, type Page } from '@playwright/test';
import { PASS, BEFORE_TRUST, verifyThroughSheet, openCardMenu, genesis, keyedContactWithPasses } from './helpers/mutual-trust';

const VIEWPORTS: Array<[string, { width: number; height: number } | null]> = [
  ['desktop', null],
  ['phone 390x844', { width: 390, height: 844 }],
];

for (const [vpName, viewport] of VIEWPORTS) {
  test.describe(`verify binds the key: ${vpName}`, () => {
    test.use({ bypassCSP: true }); // the harness is injected with addScriptTag, which the page's script policy refuses, as it should
    if (viewport) test.use({ viewport });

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
