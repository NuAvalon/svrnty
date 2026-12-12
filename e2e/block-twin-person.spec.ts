import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { makeE2EIdentity, depositNote, type E2EIdentity } from './fixtures/deposit-note';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

/**
 * #1177 M-1, END TO END in a real browser: a Block must hold for the PERSON, whatever row their data lands on and however they spell their id.
 *
 * Alice's book holds Bob in TWO rows: one with his canonical 64-hex id, one with the same id in colon form (capitals and colons, the spelling older builds left).
 * Alice blocks the CANONICAL row with a real click. Bob then sends a genuine signed + sealed note through the real relay, the real shell poll and the real
 * over-wire note seam, claiming his id spelled like the twin row (verifyNoteSender accepts any spelling of the key-derived id).
 *  - TWIN: the note must be HELD (stored, marked held) and shown nowhere. Before the fix it is admitted through the unflagged twin row and shown.
 *  - CONTROL: the same note claiming the canonical spelling is held. This proves the Block itself took effect, so a red TWIN is the twin row, not a Block that never ran.
 * Desktop Chromium only.
 */
const PASS = 'e2e-passphrase-1234';
const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

/** Capitals and colons, the spelling an older import leaves a fingerprint in. */
const colonForm = (fp: string): string => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);

async function genesisReceiver(page: Page, name: string) {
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

/** Seed Bob into Alice's book as TWO rows of one person (same keys): the canonical id and the colon-form twin. Raw IndexedDB, as seedAliceWithBob does. */
async function seedTwinRows(page: Page, bob: E2EIdentity): Promise<{ aliceFp: string; aliceArmoredPub: string }> {
  return page.evaluate(
    async ({ rows }) => {
      const db = await new Promise<IDBDatabase>((resolve, reject) => {
        const r = indexedDB.open('svrnty');
        r.onsuccess = () => resolve(r.result);
        r.onerror = () => reject(r.error);
      });
      const identities = await new Promise<Array<{ data?: { identity?: { fingerprint?: string; public_key?: string } } }>>((resolve, reject) => {
        const rq = db.transaction('identities', 'readonly').objectStore('identities').getAll();
        rq.onsuccess = () => resolve(rq.result);
        rq.onerror = () => reject(rq.error);
      });
      const rec = identities.find((r) => r?.data?.identity?.fingerprint && r?.data?.identity?.public_key);
      if (!rec) throw new Error('seedTwinRows: no genesis identity');
      const aliceFp = rec.data!.identity!.fingerprint!;
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction('contacts', 'readwrite');
        for (const row of rows) tx.objectStore('contacts').put({ ...row, owner_fingerprint: aliceFp, added_at: new Date().toISOString() });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
      db.close();
      return { aliceFp, aliceArmoredPub: rec.data!.identity!.public_key! };
    },
    {
      rows: [
        { id: 'e2e-bob-canon', fingerprint: bob.fingerprint, name: 'Bob Canon' },
        { id: 'e2e-bob-twin', fingerprint: colonForm(bob.fingerprint), name: 'Twin Spelling' },
      ].map((r) => ({
        ...r,
        email: 'bob@e2e.test',
        public_key: bob.publicKey,
        pq_kem_public_key: bob.kemPublicKeyB64,
        pq_sig_public_key: bob.sigPublicKeyB64,
        trust_level: 'verified',
        epoch: 0,
        version: 0,
      })),
    },
  );
}

const rowOf = (page: Page, who: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: who });

async function blockViaUI(page: Page, who: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await rowOf(page, who).first().click();
  const card = page.locator('.contacts-book-pane [data-testid="contact-action-card"]');
  await expect(card).toBeVisible();
  const toggle = card.getByTestId('card-actions-toggle');
  await toggle.scrollIntoViewIfNeeded();
  await toggle.click({ timeout: 10_000 });
  const menu = card.getByTestId('card-actions-toggle-menu');
  await expect(menu).toBeVisible();
  await menu.getByRole('menuitem', { name: 'Block', exact: true }).click();
  const confirm = page.getByTestId('trust-action-confirm');
  await expect(confirm).toHaveAttribute('data-action-kind', 'block');
  await confirm.getByTestId('trust-action-confirm-btn').click();
  await expect(confirm).toHaveCount(0);
  await expect(rowOf(page, who)).toHaveCount(0);
}

const heldIds = (page: Page, threadId: string) =>
  page.evaluate((t) => window.__fz.allNotes(t).then((rows) => rows.map((r) => `${r.note_id}${(r as { held?: boolean }).held ? ':held' : ''}`).sort()), threadId);

async function setup(page: Page) {
  await genesisReceiver(page, 'Alice Twin');
  const bob = await makeE2EIdentity('bob');
  const seeded = await seedTwinRows(page, bob);
  await page.addScriptTag({ content: bundle('e2e/helpers/freeze-store-harness.ts') });
  await page.evaluate(([o, p]) => window.__fz.initApp(o, p), [seeded.aliceFp, PASS]);
  // The book list reads the store when its tab mounts: leave and re-enter so the seeded rows show.
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await expect(rowOf(page, 'Bob Canon').first(), 'precondition: the canonical row is in the book').toBeVisible({ timeout: 20_000 });
  await expect(rowOf(page, 'Twin Spelling').first(), 'precondition: the colon-form twin row is in the book').toBeVisible();
  await blockViaUI(page, 'Bob Canon');
  // #1177 change 1: the book reads the PERSON, so the unflagged twin row of a blocked person leaves the main book too (it shows as blocked).
  await expect(rowOf(page, 'Twin Spelling'), 'the twin row of a blocked person is not shown as an open contact').toHaveCount(0);
  await page.getByTestId('tab-notes').click();
  await expect(page.getByTestId('notes-inbox')).toBeVisible();
  return { ...seeded, bob };
}

test('#1177 M-1 CONTROL canonical spelling: a note from a person whose canonical row is blocked is HELD and shown nowhere', async ({ page, request, baseURL }) => {
  test.setTimeout(240_000);
  const { aliceFp, aliceArmoredPub, bob } = await setup(page);
  const dep = await depositNote(request, { baseURL, sender: bob, recipientFingerprint: aliceFp, recipientPublicKeyArmored: aliceArmoredPub, fields: { body: 'm1 control' } });
  expect(dep.status).toBe(200);
  await expect.poll(() => heldIds(page, dep.thread_id), { timeout: 60_000, intervals: [1000] }).toEqual([`${dep.note_id}:held`]);
  await expect(page.getByTestId(`notes-thread-${dep.thread_id}`)).toHaveCount(0);
});

// A frozen person is held only under the canonical spelling (#1177: otherwise each spelling would get its own hold cap). The TWIN note (colon spelling) is
// deposited FIRST, then a canonical note: once the canonical one is held, the poll has processed the twin, which must be stored nowhere and shown nowhere.
test('#1177 M-1 TWIN colon spelling: the note is NOT admitted and NOT shown (dropped: only the canonical spelling is held)', async ({ page, request, baseURL }) => {
  test.setTimeout(240_000);
  const { aliceFp, aliceArmoredPub, bob } = await setup(page);
  const twin = await depositNote(request, { baseURL, sender: bob, recipientFingerprint: aliceFp, recipientPublicKeyArmored: aliceArmoredPub, fields: { body: 'm1 twin', claimedFrom: colonForm(bob.fingerprint) } });
  const after = await depositNote(request, { baseURL, sender: bob, recipientFingerprint: aliceFp, recipientPublicKeyArmored: aliceArmoredPub, fields: { body: 'm1 after' } });
  expect([twin.status, after.status]).toEqual([200, 200]);
  await expect.poll(() => heldIds(page, after.thread_id), { timeout: 60_000, intervals: [1000] }).toEqual([`${after.note_id}:held`]);
  await page.waitForTimeout(2000);
  const seen = await heldIds(page, twin.thread_id);
  console.log(`M1 TWIN: stored=${JSON.stringify(seen)} thread_shown=${await page.getByTestId(`notes-thread-${twin.thread_id}`).count()}`);
  expect(seen, 'the twin-spelled note is not stored as an ordinary (admitted) note, nor held').toEqual([]);
  await expect(page.getByTestId(`notes-thread-${twin.thread_id}`)).toHaveCount(0);
  await expect(page.getByTestId(`notes-bubble-${twin.note_id}`)).toHaveCount(0);
});
