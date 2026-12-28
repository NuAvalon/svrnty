import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { generateKey, readPrivateKey } from 'openpgp';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import type { KnowCostCard, KnowCostEvent } from './helpers/know-event-cost-harness';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });
test.describe.configure({ mode: 'serial' });

/**
 * A MEASUREMENT, started by hand, not a gate: what ONE Know filler event costs in a REAL browser (real IndexedDB, real AES-GCM, the real
 * contact store and the real Know fill; a carrier that keeps and sends nothing), at 10, 40, 80, 120 and 240 contacts who are all linked, shown and
 * hold a pair key. For each size it prints one line "KNOW-EVENT-COST {...}" with: the store transactions and the milliseconds of the
 * first event (every viewer gets a letter) and of the same event again (nothing changed), the reads the fill reports, and how many
 * transactions the page opens by itself in five idle seconds (the app's own, which the event's count includes), and the time and the
 * transactions of one read of the whole book alone, and of three smaller parts alone (the six compared rows, one contact's link and
 * latch, one contact's key sets). Each event also carries `parts`: its time by where it went (the harness says how the parts are cut). While an event runs, the page prints "KNOW-EVENT-PROGRESS {...}" every 30 seconds,
 * so a run that is stopped still says how far it came.
 * It asserts only that every contact was planned as a viewer. The numbers are for a person to read.
 * Skipped in the suite: 240 contacts takes minutes. To run it, take the skip line out in a commit that is never pushed.
 */
test.skip(true, 'a measurement started by hand; see the comment above');

const PASS = 'e2e-passphrase-for-this-run';
const SIZES = [10, 40, 80, 120, 240];

const bundle = (file: string): string =>
  execFileSync('node_modules/.bin/esbuild', [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

/** One contact's real keys and the fingerprint they give, made here in node. */
async function card(i: number): Promise<KnowCostCard> {
  // @ts-expect-error OpenPGP accepts this curve at runtime
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored' });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey });
  return { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey), pq_sig_public_key: uint8ToBase64(signing.publicKey), name: `P${i}` };
}

for (const n of SIZES) {
  test(`one Know event at ${n} contacts: store transactions and time, first and repeated`, async ({ page }) => {
    test.setTimeout(90 * 60_000);
    page.on('console', (m) => { if (m.text().startsWith('KNOW-EVENT-PROGRESS')) console.log(`n=${n} ${m.text()}`); });
    await genesis(page, 'Gina');
    await page.addScriptTag({ content: bundle('e2e/helpers/know-event-cost-harness.ts') });
    await page.evaluate((p) => window.__kc.init(p), PASS);

    const BATCH = 20;
    for (let from = 0; from < n; from += BATCH) {
      const cards: KnowCostCard[] = [];
      for (let i = from; i < Math.min(n, from + BATCH); i += 1) cards.push(await card(i));
      await page.evaluate(([c, f]) => window.__kc.seed(c as KnowCostCard[], f as number), [cards, from] as const);
    }

    const idle5s = await page.evaluate(() => window.__kc.idle(5_000));
    const book = await page.evaluate(() => window.__kc.book());
    const alone = await page.evaluate(() => window.__kc.alone(5));
    console.log(`KNOW-EVENT-BOOK ${JSON.stringify({ n, book, alone })}`);
    const first: KnowCostEvent = await page.evaluate(() => window.__kc.event(true));
    const again: KnowCostEvent = await page.evaluate(() => window.__kc.event(false));
    const line = `KNOW-EVENT-COST ${JSON.stringify({ n, idle5s, book, alone, first, again })}`;
    console.log(line);
    test.info().annotations.push({ type: 'know-event-cost', description: line });

    expect(first.viewers, 'every contact was planned as a viewer and handed a letter').toBe(n);
  });
}
