import { test, expect, type Page } from '@playwright/test';
import { confirmRecovery } from './fixtures/confirm-recovery';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { sealWithPassword } from '../src/lib/crypto/password-envelope';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';

/**
 * Cancel is Cancel. Closing one of these windows while its file is being made or opened used to hide the window only: the work went on, and the file was saved
 * (or the contacts were written) after all. Here the work is held at two moments, while the key is made and while the file is sealed with it, the window is
 * closed, what was held is let go, and nothing may come of it.
 */
const PW = 'unlock-e2e-pass-phrase';
const FILE_PW = 'export-e2e-pass-5678';
test.setTimeout(240_000);

type Hold = 'key' | 'seal' | 'open' | null; // the key's answer; the sealing after it; the opening after it
interface W { __hold: Hold; __sealing: boolean; __held: Array<() => void>; __ended: number }
const look = (page: Page) => page.evaluate(() => { const w = window as unknown as W; return { held: w.__held.length, ended: w.__ended }; });
const hold = (page: Page, at: Hold) => page.evaluate((h) => { const w = window as unknown as W; w.__hold = h; w.__sealing = false; w.__ended = 0; }, at);
/** Let everything go that is held, and hold nothing from here on. */
const release = (page: Page) => page.evaluate(() => { const w = window as unknown as W; w.__hold = null; w.__sealing = false; w.__held.splice(0).forEach((go) => go()); });
/** Let go only what is held now; the next one is held again. */
const releaseOne = (page: Page) => page.evaluate(() => { const w = window as unknown as W; w.__sealing = false; w.__held.splice(0).forEach((go) => go()); });

async function signUp(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as W & { Worker: typeof Worker };
    w.__hold = null; w.__sealing = false; w.__held = []; w.__ended = 0;
    const Real = w.Worker;
    class Held {
      onmessage: ((ev: MessageEvent) => void) | null = null; onerror: ((ev: unknown) => void) | null = null; onmessageerror: ((ev: unknown) => void) | null = null;
      real: Worker;
      constructor(url: string | URL, opts?: WorkerOptions) {
        this.real = new Real(url, opts);
        this.real.onerror = (e) => this.onerror?.(e);
        this.real.onmessage = (ev) => {
          const answer = !(ev.data as { ready?: boolean } | null)?.ready;
          const give = () => { if (answer && (w.__hold === 'seal' || w.__hold === 'open')) w.__sealing = true; this.onmessage?.(ev); };
          if (answer && w.__hold === 'key') w.__held.push(give); else give();
        };
      }
      postMessage(m: unknown, t: Transferable[] = []) { this.real.postMessage(m, t); }
      terminate() { w.__ended++; this.real.terminate(); }
    }
    w.Worker = Held as unknown as typeof Worker;
    const seal = crypto.subtle.encrypt.bind(crypto.subtle);
    crypto.subtle.encrypt = (async (...a: Parameters<typeof seal>) => { if (w.__sealing && w.__hold === 'seal') await new Promise<void>((go) => w.__held.push(go)); return seal(...a); }) as typeof seal;
    const unseal = crypto.subtle.decrypt.bind(crypto.subtle);
    crypto.subtle.decrypt = (async (...a: Parameters<typeof unseal>) => { if (w.__sealing && w.__hold === 'open') await new Promise<void>((go) => w.__held.push(go)); return unseal(...a); }) as typeof unseal;
  });
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Cancels');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
  await page.getByPlaceholder('Confirm passphrase').fill(PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('tab', { name: 'Identity' }).click();
}

const dialog = (page: Page) => page.getByRole('dialog');
const WINDOWS = [
  { name: 'Full Backup', entry: (p: Page) => p.getByTestId('full-backup-open'), busy: 'Encrypting…',
    fill: async (p: Page) => { await p.getByTestId('vault-export-passphrase').fill(FILE_PW); await p.getByTestId('vault-export-confirm').fill(FILE_PW); },
    go: (p: Page) => p.getByTestId('vault-export-download'), saves: true },
  { name: 'Download Keys', entry: (p: Page) => p.getByText('Download Keys', { exact: true }), busy: 'Encrypting...',
    fill: async (p: Page) => { await p.locator('#keyPassword').fill(FILE_PW); await p.locator('#confirmKeyPassword').fill(FILE_PW); },
    go: (p: Page) => p.getByRole('button', { name: /download encrypted key/i }), saves: true },
  { name: 'Export Contacts', entry: (p: Page) => p.getByText('Export Contacts', { exact: true }), busy: 'Exporting...',
    fill: async (p: Page) => { await dialog(p).getByLabel('Export password (required)', { exact: true }).fill(FILE_PW); },
    go: (p: Page) => dialog(p).getByRole('button', { name: /^export contacts$/i }), saves: false },
] as const;

for (const win of WINDOWS) {
  for (const at of ['key', 'seal'] as const) {
    test(`${win.name}: cancelled while ${at === 'key' ? 'the key is made' : 'the file is sealed'} -> no file, and the next opening starts anew`, async ({ page }) => {
      await signUp(page);
      let files = 0; page.on('download', () => { files++; });
      const open = async () => {
        if (!(await win.entry(page).isVisible())) await page.getByTestId('card-actions-toggle').click();
        await win.entry(page).click();
        await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
        await page.getByRole('button', { name: /^continue$/i }).click();
        await expect(win.go(page)).toBeVisible({ timeout: 30_000 });
      };
      await open();
      await win.fill(page);
      await hold(page, at);
      await win.go(page).click();
      await expect.poll(async () => (await look(page)).held, { timeout: 120_000 }).toBeGreaterThan(0);
      await expect(dialog(page)).toContainText(win.busy);
      await dialog(page).getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(dialog(page)).toHaveCount(0);
      if (at === 'key') expect((await look(page)).ended, 'the worker with the password is ended by Cancel').toBe(1);
      await release(page);
      await page.waitForTimeout(3_000);
      expect(files, 'no file after Cancel').toBe(0);

      await open(); // it asks for the unlock passphrase again
      await expect(win.go(page)).toBeDisabled(); // an empty form: neither done nor busy
      await expect(dialog(page)).not.toContainText(win.busy);
      await win.fill(page);
      const done = win.saves ? page.waitForEvent('download', { timeout: 120_000 }) : expect(dialog(page).locator('textarea[readonly]')).toBeVisible({ timeout: 120_000 });
      await win.go(page).click();
      await done; // the control: not cancelled, it does make the file
      expect(files).toBe(win.saves ? 1 : 0);
    });
  }
}

test('a cancelled backup that ends late leaves the next one alone: it still shows that it works, and makes one file', async ({ page }) => {
  await signUp(page);
  let files = 0; page.on('download', () => { files++; });
  const win = WINDOWS[0];
  const start = async () => {
    if (!(await win.entry(page).isVisible())) await page.getByTestId('card-actions-toggle').click();
    await win.entry(page).click();
    await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
    await page.getByRole('button', { name: /^continue$/i }).click();
    await win.fill(page);
  };
  await start();
  await hold(page, 'seal');
  await win.go(page).click();
  await expect.poll(async () => (await look(page)).held, { timeout: 120_000 }).toBeGreaterThan(0);
  await dialog(page).getByRole('button', { name: 'Cancel', exact: true }).click();
  const first = await page.evaluate(() => { const w = window as unknown as W & { __first: Array<() => void> }; w.__first = w.__held.splice(0); w.__sealing = false; w.__hold = null; return w.__first.length; });
  expect(first).toBeGreaterThan(0);
  await start();
  await hold(page, 'key');
  await win.go(page).click();
  await expect.poll(async () => (await look(page)).held, { timeout: 120_000 }).toBe(1);
  await page.evaluate(() => { (window as unknown as { __first: Array<() => void> }).__first.forEach((go) => go()); }); // the first one ends now
  await page.waitForTimeout(1_500);
  expect(files).toBe(0);
  await expect(dialog(page), 'the second one still works').toContainText(win.busy);
  await expect(win.go(page)).toBeDisabled();
  await releaseOne(page);
  await expect(dialog(page)).toContainText('Your encrypted vault downloaded', { timeout: 120_000 });
  expect(files).toBe(1);
});

/** A contact the book accepts: an ed25519 key, a post-quantum bundle, and the fingerprint over them. */
async function realContact(name: string) {
  const passphrase = `pw-${name}`;
  const email = `${name.toLowerCase().replace(/ /g, '.')}@t.test`; // a space makes it no address
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email }], passphrase, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { name, email, fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), trust_level: 'unverified' };
}

for (const at of ['key', 'open'] as const) {
  test(`a contacts file, cancelled while ${at === 'key' ? 'its key is made' : 'it is opened'} -> not one contact is written`, async ({ page }) => {
    const book = JSON.stringify({ contacts: [await realContact('Ann Import')], exported_at: '2026-11-15T00:00:00.000Z' });
    const sealed = JSON.stringify({ encrypted: true, ...(await sealWithPassword(new TextEncoder().encode(book), FILE_PW)) });
    await signUp(page);
    await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
    const open = async () => {
      await page.getByRole('button', { name: /^more$/i }).click();
      await page.getByRole('menuitem', { name: /import contacts from json/i }).click();
      await dialog(page).getByPlaceholder('Paste contacts JSON here...').fill(sealed);
      await dialog(page).getByTestId('contacts-import-password').fill(FILE_PW);
    };
    const ann = page.getByText('Ann Import', { exact: true });
    await open();
    await hold(page, at);
    await dialog(page).getByRole('button', { name: /^import$/i }).click();
    await expect.poll(async () => (await look(page)).held, { timeout: 120_000 }).toBeGreaterThan(0);
    await dialog(page).getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(dialog(page)).toHaveCount(0);
    if (at === 'key') expect((await look(page)).ended).toBe(1);
    await release(page);
    await page.waitForTimeout(3_000);
    await page.reload(); // the book as it is stored, not as the screen last drew it
    await page.getByPlaceholder(/passphrase/i).first().fill(PW);
    await page.keyboard.press('Enter');
    await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 60_000 });
    await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
    await expect(page.getByRole('button', { name: /^more$/i })).toBeVisible();
    await expect(ann).toHaveCount(0);
    await open();
    await dialog(page).getByRole('button', { name: /^import$/i }).click();
    await expect(ann.first(), 'the control: not cancelled, the same file brings the contact in').toBeVisible({ timeout: 120_000 });
  });
}

test('while the contacts are being written, Cancel is off and the window stays; it ends with the contact in the book', async ({ page }) => {
  const book = JSON.stringify({ contacts: [await realContact('Ann Import')], exported_at: '2026-11-15T00:00:00.000Z' });
  const sealed = JSON.stringify({ encrypted: true, ...(await sealWithPassword(new TextEncoder().encode(book), FILE_PW)) });
  await signUp(page);
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.getByRole('button', { name: /^more$/i }).click();
  await page.getByRole('menuitem', { name: /import contacts from json/i }).click();
  await dialog(page).getByPlaceholder('Paste contacts JSON here...').fill(sealed);
  await dialog(page).getByTestId('contacts-import-password').fill(FILE_PW);
  await hold(page, 'seal'); // the file is opened, and the contact's row is being sealed for the store
  await dialog(page).getByRole('button', { name: /^import$/i }).click();
  await expect.poll(async () => (await look(page)).held, { timeout: 120_000 }).toBeGreaterThan(0);
  await expect(dialog(page).getByRole('button', { name: 'Cancel', exact: true })).toBeDisabled();
  await page.keyboard.press('Escape');
  await page.waitForTimeout(500);
  await expect(dialog(page), 'Escape is no way around it').toBeVisible();
  await release(page);
  await expect(page.getByText('Ann Import', { exact: true }).first()).toBeVisible({ timeout: 120_000 });
});
