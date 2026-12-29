import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { seedAliceWithBob } from './fixtures/deposit-note';

// The harness is injected with addScriptTag, which the page's script policy refuses, as it should.
test.use({ bypassCSP: true });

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
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

/** Alice writes one note to Bob; the first relay answer is a definite 429, the answers after the row is terminal are 200. */
async function aliceWritingToBob(page: Page) {
  await genesis(page, 'Alice Send Again');
  const seeded = await seedAliceWithBob(page);
  await page.getByTestId('tab-notes').click();
  const panel = page.getByTestId('notes-inbox');
  await expect(panel).toBeVisible();
  await panel.getByTestId('notes-contact-picker').selectOption(seeded.bob.fingerprint);
  return { panel, ...seeded };
}

test('end to end: the inbox Send again tap goes through the real port and writes the real row', async ({ page }) => {
  test.setTimeout(300_000);
  const posts: string[] = [];
  await page.route('**/api/relay/envelope', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    posts.push(String(route.request().postDataJSON()?.blob ?? ''));
    return route.fulfill({ status: posts.length === 1 ? 429 : 200, contentType: 'application/json', body: '{}' });
  });

  const { panel, aliceFp } = await aliceWritingToBob(page);
  await panel.getByTestId('notes-compose').fill('the letter that waits and then goes once more');
  await panel.getByTestId('notes-send-btn').click();
  await expect.poll(() => posts.length, { timeout: 60_000 }).toBe(1);

  await page.addScriptTag({ content: bundle('e2e/helpers/freeze-store-harness.ts') });
  await page.evaluate(([owner, pass]) => window.__fz.initApp(owner, pass), [aliceFp, PASS]);

  const ids = await page.evaluate(async () => {
    const threads = await window.__fz.allThreads();
    for (const thread of threads) {
      const rows = await window.__fz.allNotes(thread.thread_id);
      const row = rows.find((n) => n.direction === 'outbound' && n.body === 'the letter that waits and then goes once more');
      if (!row) continue;
      const retry = row.retry;
      if (!retry?.sealed_blob || !retry.mailbox_id) throw new Error('the waiting row has no sealed retry bytes');
      const terminal = {
        ...row,
        relay: 'not-delivered' as const,
        send_again_sealed: {
          sealed_blob: retry.sealed_blob,
          mailbox_id: retry.mailbox_id,
          ...(retry.sealed_at ? { sealed_at: retry.sealed_at } : {}),
          ...(retry.peer_public_key_armored ? { peer_public_key_armored: retry.peer_public_key_armored } : {}),
          ...(retry.peer_pq_kem_public_key ? { peer_pq_kem_public_key: retry.peer_pq_kem_public_key } : {}),
          ...(retry.peer_pq_sig_public_key ? { peer_pq_sig_public_key: retry.peer_pq_sig_public_key } : {}),
          ...(retry.ratchet_dh_public_key ? { ratchet_dh_public_key: retry.ratchet_dh_public_key } : {}),
          ...(retry.ratchet_kem_public_key ? { ratchet_kem_public_key: retry.ratchet_kem_public_key } : {}),
        },
      };
      delete terminal.retry;
      await window.__fz.putNote(terminal);
      return { note_id: row.note_id, thread_id: row.thread_id };
    }
    throw new Error('the sent row was not found');
  });

  const bubble = panel.getByTestId(`notes-bubble-${ids.note_id}`);
  const button = bubble.getByTestId('notes-send-again');
  await expect(button).toBeVisible({ timeout: 30_000 });
  await button.click();

  await expect.poll(() => posts.length, { timeout: 60_000 }).toBe(2);
  expect(posts[1], 'the port reposts the bytes the terminal row kept').toBe(posts[0]);
  await expect(bubble.locator('button[aria-label="Sent to the relay"]')).toBeVisible({ timeout: 30_000 });

  await expect.poll(async () => page.evaluate(async (noteId) => {
    const row = await window.__fz.get(noteId);
    return {
      relay: row?.relay,
      used: row?.send_again_used === true,
      takenAt: typeof row?.send_again_taken_at === 'string',
      keptBytes: !!row?.send_again_sealed,
    };
  }, ids.note_id), { timeout: 15_000 }).toEqual({ relay: 'taken', used: true, takenAt: true, keptBytes: false });
});
