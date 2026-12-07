/**
 * Part B of the block-list carry. An OLD entry in the owner's block list that is not a person id (a row whose stored fingerprint carries a character the person-id rule does not strip, such as a comma, which the key binding does strip; or a leftover with no contact at all) used to leave
 * the WHOLE list out of the sealed backup. Real browser, real IndexedDB, real sealed rows, the real export dialog and the real restore screen:
 *  - the rest of the list is carried and the export screen shows no "left out" notice;
 *  - an old entry whose contact IS in the backup says nothing: the contact comes back with its own blocked flag, and the restored device's inbound gate still refuses it (by the flag alone);
 *  - an old entry with NO contact in the backup is named on the export screen (one block / n blocks), the export still completes, and nothing on the restored device blocks that entry.
 */
import { test, expect, type Browser, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { generateKey, readKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../src/lib/identity/identity-card-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { unpackVault } from '../src/lib/sync/vault';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

const PASS = 'e2e-passphrase-1234';
const EXPORT_PW = 'export-e2e-pass-5678';
const APP = 'http://localhost:3000/';
const NOTICE = 'suppression-left-out-notice';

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

async function realCard(name: string): Promise<{ card: string; fingerprint: string }> {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: 'block-latch@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  const card = await signIdentityCard({
    version: '1.1', type: 'identity-exchange', created_at: new Date().toISOString(),
    identity: {
      fingerprint, display_name: name, public_key: publicKey, email: '',
      pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), next_authority_commitment: '',
    },
  } as never, privateKey, pass);
  return { card: JSON.stringify(card), fingerprint };
}

async function importCard(page: Page, text: string): Promise<void> {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await page.getByPlaceholder('Paste the signed identity package here...').fill(text);
  await page.getByRole('button', { name: /Verify & Import/ }).click();
  const dlg = page.locator('[role="dialog"]').filter({ hasText: /Verify & Import|Import/ }).first();
  await expect(dlg.getByText(/added successfully/i).first()).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}

const rowOf = (page: Page, who: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: who });

async function openCardMenu(page: Page) {
  const card = page.locator('.contacts-book-pane [data-testid="contact-action-card"]');
  await expect(card).toBeVisible();
  const toggle = card.getByTestId('card-actions-toggle');
  await toggle.scrollIntoViewIfNeeded();
  await toggle.click({ timeout: 10_000 });
  const menu = card.getByTestId('card-actions-toggle-menu');
  await expect(menu).toBeVisible();
  return menu;
}

async function confirmAction(page: Page, kind: string) {
  const confirm = page.getByTestId('trust-action-confirm');
  await expect(confirm).toHaveAttribute('data-action-kind', kind);
  await confirm.getByTestId('trust-action-confirm-btn').click();
  await expect(confirm).toHaveCount(0);
}

async function blockViaUI(page: Page, who: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await rowOf(page, who).first().click();
  await (await openCardMenu(page)).getByRole('menuitem', { name: 'Block', exact: true }).click();
  await confirmAction(page, 'block');
  await expect(rowOf(page, who)).toHaveCount(0); // gone from the main book
}

async function removeViaUI(page: Page, who: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await expect(rowOf(page, who).first()).toBeVisible({ timeout: 15_000 });
  // The card left open by the Block above belongs to a row that is gone; a click on THIS row opens its own card (a click on the open row would close it, which is not the case here).
  await rowOf(page, who).first().click();
  await (await openCardMenu(page)).getByRole('menuitem', { name: 'Remove', exact: true }).click();
  await confirmAction(page, 'remove');
  await expect(rowOf(page, who)).toHaveCount(0);
}


async function toPassphraseStep(page: Page) {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('card-actions-toggle').click();
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(PASS);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await expect(page.getByTestId('vault-export-passphrase')).toBeVisible({ timeout: 15_000 });
}

async function finishExport(page: Page, dest: string) {
  await page.getByTestId('vault-export-passphrase').fill(EXPORT_PW);
  await page.getByTestId('vault-export-confirm').fill(EXPORT_PW);
  const downloadPromise = page.waitForEvent('download');
  await page.getByTestId('vault-export-download').click();
  await (await downloadPromise).saveAs(dest);
}

async function restoreOnNewDevice(browser: Browser, vaultPath: string) {
  const ctx = await browser.newContext({ bypassCSP: true });
  const p = await ctx.newPage();
  await p.goto(APP);
  await p.getByRole('button', { name: /restore your identity from a vault file/i }).click();
  await p.setInputFiles('[data-testid="restore-file-input"]', vaultPath);
  await p.getByPlaceholder('Encryption password from export').fill(EXPORT_PW);
  await p.getByRole('button', { name: /^restore identity$/i }).click();
  await expect(p.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await p.addScriptTag({ content: bundle('e2e/helpers/block-carry-harness.ts') });
  await p.evaluate((pw) => window.__bl.init(pw), EXPORT_PW); // a vault restore leaves the vault passphrase as the device passphrase
  return { ctx, p };
}


/**
 * A stored fingerprint the KEY BINDING accepts (it strips every non-hex character) but the person-id rule refuses (it strips only white space, colon, dash, underscore and dot): commas between the
 * pairs. addContact keeps the string it is given, so this is a keyed contact whose row, and the block-list entry an older Block wrote from it, are not a person id.
 */
const commaForm = (fp: string): string => fp.replace(/(..)/g, '$1,').slice(0, -1);

const NOTICE_ONE = "One block couldn't be added to this backup. It's for someone who is no longer in your contacts. If you restore from this backup, they won't be blocked on the restored device; if they contact you again, you can block them then.";
const NOTICE_TWO = "2 blocks couldn't be added to this backup. They're for people who are no longer in your contacts. If you restore from this backup, they won't be blocked on the restored device; if they contact you again, you can block them then.";
const REFUSED = 'refused-blocks-notice';

type Rows = Array<{ id: string; fingerprint: unknown; blocked: unknown; metaBlocked: unknown }>;
const blockedFlag = (r: { blocked: unknown; metaBlocked: unknown }): boolean => !!(r.blocked || r.metaBlocked);

/** Alice (a keyed contact, blocked by a REAL click) + the harness; returns the owner id. */
async function setUp(page: Page, ownerName: string, alice: { card: string }) {
  await genesis(page, ownerName);
  await importCard(page, alice.card);
  await page.addScriptTag({ content: bundle('e2e/helpers/block-carry-harness.ts') });
  await page.evaluate((p) => window.__bl.init(p), PASS);
  const owner = await page.evaluate(() => window.__bl.ownerFp());
  await page.evaluate((o) => window.__bl.initRecord(o), owner);
  await blockViaUI(page, 'Alice Keyed');
  return owner;
}

test('REAL UI: an old entry WITH its contact in the backup: the rest of the list is carried, no notice, and the contact comes back blocked and refused by the inbound gate', async ({ page, browser }, testInfo) => {
  test.setTimeout(420_000);
  const alice = await realCard('Alice Keyed');
  const carol = await realCard('Carol Comma');
  const bob = await realCard('Bob Removed');
  const owner = await setUp(page, 'Carry Rest Owner A', alice);
  await importCard(page, bob.card);
  await removeViaUI(page, 'Bob Removed'); // a REAL Remove: the removed list holds him, and he must stay refused on the restored device
  const carolId = await page.evaluate(([o, c, f]) => window.__ck.addKeyed(o, c, f), [owner, carol.card, commaForm(carol.fingerprint)] as const);
  await page.evaluate((id) => window.__bl.flagOnly(id, true), carolId); // blocked by its flag; the record entry below is what an older build wrote
  await page.evaluate(([o, p]) => window.__bl.plantRecord(o, p), [owner, [alice.fingerprint, commaForm(carol.fingerprint)]] as [string, string[]]);
  expect((await page.evaluate((o) => window.__bl.record(o), owner))?.persons, 'precondition: the record holds the canonical id and the old comma-form entry').toEqual([alice.fingerprint, commaForm(carol.fingerprint)]);
  expect(await page.evaluate((o) => window.__sup.status(o), owner), 'the export carries the record: the old entry no longer leaves it out').toBe('carried');

  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE), 'no "left out" notice').toHaveCount(0);
  await expect(page.getByTestId(REFUSED), 'the old entry has its contact in the backup: nothing to say').toHaveCount(0);
  const dest = testInfo.outputPath('rest-row.svrnty');
  await finishExport(page, dest);

  const { contents } = await unpackVault(readFileSync(dest).buffer.slice(0) as ArrayBuffer, EXPORT_PW);
  const graph = (contents as unknown as { trustGraph: { suppression?: { persons: string[]; removed?: string[] }; contacts: Array<{ fingerprint: string }> } }).trustGraph;
  expect(graph.suppression?.persons, 'the vault carries the canonical person and sets the old entry aside').toEqual([alice.fingerprint]);
  expect((graph.suppression as { removed?: string[] } | undefined)?.removed, 'and the removed list whole').toEqual([bob.fingerprint]);
  expect(graph.contacts.map((c) => c.fingerprint), 'the old entry\'s contact IS in the backup').toContain(commaForm(carol.fingerprint));

  const { ctx, p } = await restoreOnNewDevice(browser, dest);
  const owner2 = await p.evaluate(() => window.__bl.ownerFp());
  const rows = (await p.evaluate((o) => window.__bl.dump(o), owner2)) as Rows;
  const carolRow = rows.find((r) => r.fingerprint === commaForm(carol.fingerprint));
  expect(carolRow, '(i) the contact arrives on the new device').toBeTruthy();
  expect(blockedFlag(carolRow!), '(i) with its own blocked flag').toBe(true);
  expect(await p.evaluate((id) => window.__ck.admits(id), carolRow!.id), '(ii) the inbound gate refuses it by the flag alone').toBe(false);
  const after = await p.evaluate((o) => window.__sup.read(o), owner2);
  expect(after.record?.persons, 'restored: the record holds the canonical person').toEqual([alice.fingerprint]);
  expect((after.removed as { state: string; value?: string[] }).value, 'restored: the removed list is whole').toEqual([bob.fingerprint]);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, bob.fingerprint] as const), 'the removed person is still refused on the new device (latched), not only listed').toBe(true);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, alice.fingerprint] as const), 'and the blocked person is latched').toBe(true);
  await ctx.close();
});

test('REAL UI: an old entry with NO contact in the backup: the rest is carried, the export screen says so once, the export still completes, and nothing on the new device holds that entry', async ({ page, browser }, testInfo) => {
  test.setTimeout(420_000);
  const alice = await realCard('Alice Keyed');
  const ghost = 'ab'.repeat(20); // an old entry with no contact row anywhere
  const owner = await setUp(page, 'Carry Rest Owner B', alice);
  await page.evaluate(([o, p]) => window.__bl.plantRecord(o, p), [owner, [alice.fingerprint, ghost]] as [string, string[]]);
  expect(await page.evaluate((o) => window.__sup.status(o), owner)).toBe('carried');

  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE), 'the blocks are carried: no "left out" notice').toHaveCount(0);
  await expect(page.getByTestId(REFUSED)).toHaveText(NOTICE_ONE);
  const dest = testInfo.outputPath('rest-ghost.svrnty');
  await finishExport(page, dest); // the notice does not block the export

  const { contents } = await unpackVault(readFileSync(dest).buffer.slice(0) as ArrayBuffer, EXPORT_PW);
  expect((contents as unknown as { trustGraph: { suppression?: { persons: string[] } } }).trustGraph.suppression?.persons).toEqual([alice.fingerprint]);

  const { ctx, p } = await restoreOnNewDevice(browser, dest);
  const owner2 = await p.evaluate(() => window.__bl.ownerFp());
  expect((await p.evaluate((o) => window.__sup.read(o), owner2)).record?.persons, 'restored: only the canonical person; the old entry did not come back, as the notice said').toEqual([alice.fingerprint]);
  expect(((await p.evaluate((o) => window.__bl.dump(o), owner2)) as Rows).some((r) => r.fingerprint === ghost), 'and no row stands for it').toBe(false);
  await ctx.close();
});

test('REAL UI: two old entries with no contact and one with a contact: the notice counts two (plural wording), and a control with nothing set aside shows none', async ({ page }) => {
  test.setTimeout(300_000);
  const alice = await realCard('Alice Keyed');
  const carol = await realCard('Carol Comma');
  const owner = await setUp(page, 'Carry Rest Owner C', alice);
  const carolId = await page.evaluate(([o, c, f]) => window.__ck.addKeyed(o, c, f), [owner, carol.card, commaForm(carol.fingerprint)] as const);
  await page.evaluate((id) => window.__bl.flagOnly(id, true), carolId);

  // CONTROL first: the record the real Block left (the canonical person only): no refused notice.
  await toPassphraseStep(page);
  await expect(page.getByTestId(REFUSED), 'control: nothing set aside, nothing to say').toHaveCount(0);
  await page.keyboard.press('Escape');

  await page.evaluate(([o, p]) => window.__bl.plantRecord(o, p), [owner, [alice.fingerprint, commaForm(carol.fingerprint), 'cd'.repeat(20), 'ef'.repeat(20)]] as [string, string[]]);
  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE)).toHaveCount(0);
  await expect(page.getByTestId(REFUSED)).toHaveText(NOTICE_TWO);
});

test('REAL UI: a refused entry AND a removed list that cannot be read: the record is LEFT OUT whole, only the left-out notice shows, and the set-aside line does not', async ({ page }) => {
  test.setTimeout(300_000);
  const alice = await realCard('Alice Keyed');
  const bob = await realCard('Bob Removed');
  const owner = await setUp(page, 'Carry Rest Owner D', alice);
  await importCard(page, bob.card);
  await removeViaUI(page, 'Bob Removed');
  await page.evaluate(([o, p]) => window.__bl.plantRecord(o, p), [owner, [alice.fingerprint, 'ab'.repeat(20)]] as [string, string[]]);
  await page.evaluate((o) => window.__ck.corruptRemoved(o), owner);
  expect(await page.evaluate((o) => window.__sup.status(o), owner), 'the removed list cannot be read, so the whole record is left out').toBe('left-out');

  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE), 'the existing notice is the true one').toHaveCount(1);
  await expect(page.getByTestId(REFUSED), 'and the set-aside line must not contradict it').toHaveCount(0);
});
