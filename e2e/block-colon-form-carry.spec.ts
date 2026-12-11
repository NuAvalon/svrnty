import { test, expect, type Browser, type Page, type TestInfo } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../src/lib/identity/identity-card-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { unpackVault } from '../src/lib/sync/vault';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * A contact stored with its fingerprint in COLON form (capitals and colons, as an older import or a typed id leaves it), blocked by a REAL click on its card, and another contact removed by a
 * REAL click, travel through the real sealed backup and come back on a new device with the Block and the Remove both still holding. Real browser, real IndexedDB, real sealed rows, the real
 * export dialog and the real restore screen. Before the fix, the colon-form entry made the whole record (the removed list too) leave the backup: the owner was told, and the restored device
 * held nobody.
 *  - the record names the blocked person by the canonical id (not the colon form the row carries);
 *  - the export screen shows NO "left out" notice and the vault carries the record and the removed list;
 *  - after a restore on a new device: the record, the removed list, and the latch of BOTH the blocked and the removed person.
 */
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


/** Capitals and colons, the spelling an older import leaves a fingerprint in. */
const colonForm = (fp: string): string => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);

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
 * The shared flow: Alice is blocked by a real click, Bob is removed by a real click, the sealed backup carries both, a new device holds both.
 *  - 'added': Alice is ADDED with her fingerprint in colon form. The add now stores the canonical id (one person, one stored id), so her row is canonical from the start.
 *  - 'leftover': the one way a colon-form row exists after the sweep: the same person is held in TWO rows (a colon-form row and a canonical one, both left at rest by an older build), so the
 *    unlock sweep keeps BOTH untouched (it never merges or deletes). The colon-form row really IS in colon form while she is blocked, exported and restored: the regression this spec was
 *    written for. The state is reached the way a user's device reaches it: the rows are at rest, then an unlock heals and sweeps them.
 */
async function blockedAndRemovedSurviveTheBackup(page: Page, browser: Browser, testInfo: TestInfo, how: 'added' | 'leftover') {
  test.setTimeout(420_000);
  const alice = await realCard('Alice Colon');
  const bob = await realCard('Bob Removed');
  await genesis(page, 'Carry Owner');
  await page.addScriptTag({ content: bundle('e2e/helpers/block-carry-harness.ts') });
  await page.evaluate((p) => window.__bl.init(p), PASS);
  const owner = await page.evaluate(() => window.__bl.ownerFp());
  await page.evaluate((o) => window.__bl.initRecord(o), owner);
  let aliceId: string;
  let twinId = '';
  if (how === 'added') {
    await importCard(page, bob.card);
    aliceId = await page.evaluate(([o, c, f]) => window.__ck.addKeyed(o, c, f), [owner, alice.card, colonForm(alice.fingerprint)] as const);
  } else {
    // At rest, before any contact exists (so no book manifest yet): the colon-form row and a canonical row of the same person. Then an unlock: the heal seals both, the sweep keeps both.
    aliceId = await page.evaluate(([o, c, f]) => window.__ck.putPlainKeyed(o, c, f, 'Alice Colon'), [owner, alice.card, colonForm(alice.fingerprint)] as const);
    twinId = await page.evaluate(([o, c, f]) => window.__ck.putPlainKeyed(o, c, f, 'Alice Twin'), [owner, alice.card, alice.fingerprint] as const);
    await page.evaluate((p) => window.__bl.init(p), PASS);
    await importCard(page, bob.card);
  }
  const dump = await page.evaluate((o) => window.__bl.dump(o), owner);
  expect(dump.length).toBe(how === 'added' ? 2 : 3);
  expect(dump.find((d) => d.id === aliceId)?.fingerprint, how === 'added' ? 'precondition: the add stored the CANONICAL id although it was given the colon form' : 'precondition: the colon-form row SURVIVED the unlock sweep (its person is held twice)')
    .toBe(how === 'added' ? alice.fingerprint : colonForm(alice.fingerprint));
  if (how === 'leftover') expect(dump.find((d) => d.id === twinId)?.fingerprint, 'and the canonical row of the same person is untouched').toBe(alice.fingerprint);

  // The book list reads the store when its tab mounts: a row written straight into the store shows after the tab is left and entered again. Pin that the row IS on screen before the click, so a missing row fails here and not 7 minutes later.
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await expect(rowOf(page, 'Alice Colon').first(), 'precondition: the colon-form contact is a row in the book').toBeVisible({ timeout: 20_000 });

  await blockViaUI(page, 'Alice Colon');
  await removeViaUI(page, 'Bob Removed');
  expect((await page.evaluate((o) => window.__bl.record(o), owner))?.persons, 'the record names the blocked person by the canonical id, not the colon form on the row').toEqual([alice.fingerprint]);
  expect(await page.evaluate((o) => window.__bl.removedList(o), owner)).toEqual([bob.fingerprint]);

  expect(await page.evaluate((o) => window.__sup.status(o), owner), 'the export looks at the record and finds all of it carriable').toBe('carried');
  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE), 'no "left out" notice on the export screen').toHaveCount(0);
  const dest = testInfo.outputPath(`${how}.svrnty`);
  await finishExport(page, dest);

  const { contents } = await unpackVault(readFileSync(dest).buffer.slice(0) as ArrayBuffer, EXPORT_PW);
  const carried = (contents as unknown as { trustGraph: { suppression?: { persons: string[]; removed: string[] } } }).trustGraph.suppression;
  expect(carried?.persons, 'the vault carries the blocked person').toEqual([alice.fingerprint]);
  expect(carried?.removed, 'and the removed list').toEqual([bob.fingerprint]);

  const { ctx, p } = await restoreOnNewDevice(browser, dest);
  const owner2 = await p.evaluate(() => window.__bl.ownerFp());
  expect(owner2).toBe(owner);
  const after = await p.evaluate((o) => window.__sup.read(o), owner2);
  expect(after.record?.persons, 'restored: the blocked person is in the record').toEqual([alice.fingerprint]);
  expect((after.removed as { state: string; value?: string[] }).value, 'restored: the removed list').toEqual([bob.fingerprint]);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, alice.fingerprint] as const), 'the blocked person is latched on the new device').toBe(true);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, bob.fingerprint] as const), 'the removed person is latched on the new device').toBe(true);
  await ctx.close();
}

test('REAL UI: a contact ADDED with a colon-form fingerprint is stored canonical; blocked by a click, another removed by a click: the sealed backup carries both and a new device holds both', async ({ page, browser }, testInfo) => {
  await blockedAndRemovedSurviveTheBackup(page, browser, testInfo, 'added');
});

test('REAL UI: a colon-form row the unlock sweep LEAVES (its person is held twice), blocked by a click, another removed by a click: the sealed backup carries both and a new device holds both', async ({ page, browser }, testInfo) => {
  await blockedAndRemovedSurviveTheBackup(page, browser, testInfo, 'leftover');
});

// KNOWN GAP, MEASURED and pinned (not fixed here): the Block flag is written on the ONE row that is clicked, and the inbound gate (admitContact) reads only a row's OWN flag, so the other row of a
// person held in two rows is still admitted after the owner blocked that person. A pair like this exists only as an old leftover (the add can no longer make one; the unlock sweep keeps an
// existing pair untouched). Tracked on the team board. Turn this into a plain `test` when a Block covers every row of the person, or the inbound gate checks the person.
test.fixme('REAL UI: a person held in TWO rows (a colon-form row the unlock sweep left and its canonical twin): a Block clicked on one row refuses BOTH at the inbound gate', async ({ page }) => {
  test.setTimeout(240_000);
  const alice = await realCard('Alice Colon');
  await genesis(page, 'Twin Owner');
  await page.addScriptTag({ content: bundle('e2e/helpers/block-carry-harness.ts') });
  await page.evaluate((p) => window.__bl.init(p), PASS);
  const owner = await page.evaluate(() => window.__bl.ownerFp());
  await page.evaluate((o) => window.__bl.initRecord(o), owner);
  const colonId = await page.evaluate(([o, c, f]) => window.__ck.putPlainKeyed(o, c, f, 'Alice Colon'), [owner, alice.card, colonForm(alice.fingerprint)] as const);
  const twinId = await page.evaluate(([o, c, f]) => window.__ck.putPlainKeyed(o, c, f, 'Alice Twin'), [owner, alice.card, alice.fingerprint] as const);
  await page.evaluate((p) => window.__bl.init(p), PASS); // the unlock: the heal seals both rows, the sweep keeps both (one person, two rows)
  const dump = await page.evaluate((o) => window.__bl.dump(o), owner);
  expect(dump.find((d) => d.id === colonId)?.fingerprint, 'precondition: the colon-form row survived the sweep').toBe(colonForm(alice.fingerprint));
  expect(dump.find((d) => d.id === twinId)?.fingerprint, 'precondition: the canonical twin is untouched').toBe(alice.fingerprint);
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await expect(rowOf(page, 'Alice Colon').first(), 'precondition: the colon-form row is in the book').toBeVisible({ timeout: 20_000 });
  await blockViaUI(page, 'Alice Colon');
  expect(await page.evaluate((id) => window.__ck.admits(id), colonId), 'control: the row the owner clicked is refused by the inbound gate').toBe(false);
  expect(await page.evaluate((id) => window.__ck.admits(id), twinId), 'the other row of the same blocked person is refused by the inbound gate too').toBe(false);
});

test('REAL UI: an OLDER colon-form entry already stored in the record (written before the fix) is carried as its canonical id, with the removed list, and both are latched on the new device', async ({ page, browser }, testInfo) => {
  test.setTimeout(300_000);
  const personFp = 'ef56'.repeat(16);
  const removedFp = '0123'.repeat(16);
  await genesis(page, 'Carry Owner Old');
  await page.addScriptTag({ content: bundle('e2e/helpers/block-carry-harness.ts') });
  await page.evaluate((p) => window.__bl.init(p), PASS);
  const owner = await page.evaluate(() => window.__bl.ownerFp());
  // The record an earlier build wrote: the person named by the lower-case colon string the old Block stored (95 characters), exactly what the first measurement seeded.
  await page.evaluate(([o, ps, r]) => window.__sup.seed(o as string, { global: false, groups: [], persons: [ps as string] }).then(() => window.__sup.remove(o as string, r as string)), [owner, colonForm(personFp).toLowerCase(), removedFp] as const);
  expect(await page.evaluate((o) => window.__sup.status(o), owner), 'the export looks at the old record and can carry all of it').toBe('carried');
  await toPassphraseStep(page);
  await expect(page.getByTestId(NOTICE), 'no "left out" notice on the export screen').toHaveCount(0);
  const dest = testInfo.outputPath('old-colon.svrnty');
  await finishExport(page, dest);

  const { contents } = await unpackVault(readFileSync(dest).buffer.slice(0) as ArrayBuffer, EXPORT_PW);
  const carried = (contents as unknown as { trustGraph: { suppression?: { persons: string[]; removed: string[] } } }).trustGraph.suppression;
  expect(carried?.persons, 'the vault carries the old entry as the canonical id').toEqual([personFp]);
  expect(carried?.removed, 'and the removed list').toEqual([removedFp]);

  const { ctx, p } = await restoreOnNewDevice(browser, dest);
  const owner2 = await p.evaluate(() => window.__bl.ownerFp());
  const after = await p.evaluate((o) => window.__sup.read(o), owner2);
  expect(after.record?.persons, 'restored: the person is in the record').toEqual([personFp]);
  expect((after.removed as { state: string; value?: string[] }).value, 'restored: the removed list').toEqual([removedFp]);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, personFp] as const), 'the blocked person is latched on the new device').toBe(true);
  expect(await p.evaluate(([o, i]) => window.__lat.latched(o, i), [owner2, removedFp] as const), 'the removed person is latched on the new device').toBe(true);
  await ctx.close();
});
