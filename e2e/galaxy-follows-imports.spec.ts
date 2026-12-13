import { test, expect, type Page } from '@playwright/test';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { realCard, importCard } from './helpers/real-card';

// The Galaxy shows svrnty contacts, and only those. Two imports bring svrnty contacts in (a pasted identity card, and a contact-book
// file the app itself exported); after either, the Galaxy must show them with no "Check for updates". A phone .vcf import brings in
// keyless address-book rows, which are not svrnty contacts: it leaves the Galaxy exactly as it was.
//
// Real browser, the user path. Each test starts from a fresh identity (an empty book), so "0 nodes before" is true by construction.

const PASS = 'e2e-passphrase-1234';

async function freshIdentity(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 15_000 });
}

/** A real key-bound contact, the shape the app's own contact-book export writes. */
async function makeBookContact(name: string) {
  const passphrase = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email: `${name}@t.test` }], passphrase, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return {
    name, email: `${name}@t.test`, fingerprint, public_key: publicKey,
    pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), trust_level: 'unverified',
  };
}

const nodes = (page: Page) => page.locator('[data-testid="trust-node"]');
const emptyState = (page: Page) => page.getByText('Grow your galaxy', { exact: true });

async function openGalaxy(page: Page) {
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
}

async function importBookJson(page: Page, text: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.getByRole('button', { name: /^more$/i }).click();
  await page.getByRole('menuitem', { name: /import contacts from json/i }).click();
  const dialog = page.getByRole('dialog', { name: /import contacts/i });
  await expect(dialog).toBeVisible();
  await dialog.getByPlaceholder('Paste contacts JSON here...').fill(text);
  await dialog.getByRole('button', { name: /^import$/i }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function importVcf(page: Page, vcf: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.locator('[data-testid="import-contacts-trigger"]').click();
  const dialog = page.locator('[data-testid="import-contacts-dialog"]');
  await expect(dialog).toBeVisible();
  await dialog.locator('input[type="file"]').setInputFiles({ name: 'phone.vcf', mimeType: 'text/vcard', buffer: Buffer.from(vcf) });
  await expect(dialog.locator('[data-testid="import-preview"]')).toBeVisible({ timeout: 20_000 });
  await dialog.locator('[data-testid="import-confirm"]').click();
  await expect(dialog.locator('[data-testid="import-done"]')).toBeVisible({ timeout: 20_000 });
  await page.keyboard.press('Escape');
}

const VCF = ['BEGIN:VCARD', 'VERSION:3.0', 'FN:Gray Person', 'TEL;TYPE=CELL:+15550100', 'EMAIL:gray@example.test', 'END:VCARD', ''].join('\r\n');

for (const view of [
  { label: 'desktop', size: { width: 1280, height: 800 } },
  { label: 'phone 390x844', size: { width: 390, height: 844 } },
]) {
  test.describe(`${view.label}`, () => {
    test.use({ viewport: view.size });
    test.describe.configure({ timeout: 150_000 });

    test('a pasted identity card shows in the Galaxy at once, with no "Check for updates"', async ({ page }) => {
      await freshIdentity(page, 'Galaxy Card Owner');
      await importCard(page, (await realCard('Card Star')).card);
      await openGalaxy(page);
      await expect(nodes(page)).toHaveCount(1, { timeout: 10_000 });
      await expect(emptyState(page)).toHaveCount(0);
    });

    test('a contact-book file (the app\'s own export) shows in the Galaxy at once', async ({ page }) => {
      await freshIdentity(page, 'Galaxy Book Owner');
      const [ann, bob] = [await makeBookContact('ann-galaxy'), await makeBookContact('bob-galaxy')];
      await importBookJson(page, JSON.stringify({ contacts: [ann, bob], exported_at: '2026-12-12T00:00:00.000Z' }));
      await openGalaxy(page);
      await expect(nodes(page)).toHaveCount(2, { timeout: 10_000 });
      await expect(emptyState(page)).toHaveCount(0);
    });

    test('NEG: a phone .vcf import adds a row to the book and leaves the Galaxy as it was', async ({ page }) => {
      await freshIdentity(page, 'Galaxy Vcf Owner');
      await importVcf(page, VCF);
      // CONTROL: the import really happened, so an empty Galaxy cannot be "the import failed".
      await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
      await expect(page.getByText('Gray Person', { exact: true }).first()).toBeVisible({ timeout: 10_000 });
      await openGalaxy(page);
      await page.waitForTimeout(3_000); // longer than any refresh a screen would trigger by itself
      await expect(nodes(page)).toHaveCount(0);
      await expect(emptyState(page)).toBeVisible();
    });
  });
}
