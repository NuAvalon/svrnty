import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { seedAliceWithBob } from './fixtures/deposit-note';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * A row written straight into the book as PLAINTEXT with a trust claim ("verified") and no verification is not trusted once the app unlocks: the unlock
 * heal drops what the row says about the owner's own marks before it seals the row. So a contact seeded that way is Known, and promoting it needs the
 * owner's own Verify first. The store must refuse a promotion without one (the regression this pins), and accept it after the owner's Verify.
 */
const PASS = 'e2e-passphrase-1234';
const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

async function seedAndUnlock(page: Page) {
  await genesis(page, 'Plaintext Seed');
  const seeded = await seedAliceWithBob(page);   // writes Bob as a plaintext row with trust_level 'verified' and no verification
  await page.addScriptTag({ content: bundle('e2e/helpers/freeze-store-harness.ts') });
  await page.evaluate(([o, p]) => window.__fz.initApp(o, p), [seeded.aliceFp, PASS]);   // the unlock (and its heal) runs here
  return { bobId: `e2e-bob-${seeded.bob.fingerprint.slice(0, 12)}` };
}

test.describe('A plaintext trust claim does not survive the unlock', () => {
  test.setTimeout(120_000);

  test('NEG: the seeded "verified" contact is Known and unverified after the unlock, and promoting it WITHOUT a Verify is refused', async ({ page }) => {
    const { bobId } = await seedAndUnlock(page);
    const before = await page.evaluate(([id]) => window.__fz.contactTrust(id as string), [bobId]);
    expect(before, 'the contact is in the book').not.toBeNull();
    expect(before!.trust_level, 'the claim was dropped before the row was sealed').not.toBe('verified');
    expect(before!.trust_level).not.toBe('trusted');
    expect(before!.verified, 'and no verification counts').toBe(false);

    const outcome = await page.evaluate(async ([id]) => {
      try { await window.__fz.promoteWithoutVerify(id as string); return 'ALLOWED'; } catch (e) { return `${(e as { name?: string }).name}: ${(e as Error).message}`; }
    }, [bobId]);
    expect(outcome, 'the store refuses a promotion with no Verify').toMatch(/^ContactUpdateRefused: verify-before-trust/);

    const after = await page.evaluate(([id]) => window.__fz.contactTrust(id as string), [bobId]);
    expect(after, 'a refused promotion changes nothing').toEqual(before);
  });

  test('after the owner Verifies, the same contact can be trusted (the helper reaches trusted the way a person does)', async ({ page }) => {
    const { bobId } = await seedAndUnlock(page);
    await page.evaluate(([id]) => window.__fz.setOpenVisible(id as string, true), [bobId]);   // Verify through the app's own entry, then Trust
    const trusted = await page.evaluate(([id]) => window.__fz.contactTrust(id as string), [bobId]);
    expect(trusted!.trust_level).toBe('trusted');
    expect(trusted!.verified, 'a verification for the current key counts').toBe(true);
  });
});
