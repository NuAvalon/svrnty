import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';

/**
 * A changed email that the relay keeps refusing for one person: the tries slow down to about once a day, and then the Identity page asks once.
 *
 * Two real people, the real Revise dialog and the real queue. Only two things are staged: the relay's answer to the sender's deposits, and the
 * sender's clock, which jumps ahead so that thirteen waits don't take a day and a half.
 */
const UNLOCK_PW = 'e2e-passphrase-1234';

async function genesis(page: Page, name: string, email: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const e = page.getByPlaceholder('your@email.com');
  if (await e.count()) await e.fill(email);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(UNLOCK_PW);
  await page.getByPlaceholder('Confirm passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
}

async function copyPackage(page: Page): Promise<string> {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('share-identity-from-card').click();
  await page.getByRole('tab', { name: 'Copy' }).click();
  const pre = page.locator('[role="dialog"] pre').first();
  await expect(pre).toBeVisible();
  const text = (await pre.innerText()).trim();
  await page.keyboard.press('Escape');
  return text;
}

async function importPackage(page: Page, pkg: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  // two buttons say "Import Contact": the vCard one carries a test id, the signed-package one does not
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await page.getByPlaceholder('Paste the signed identity package here...').fill(pkg);
  await page.getByRole('button', { name: /Verify & Import/ }).click();
  await expect(page.locator('[role="dialog"]').getByText(/imported|added|verified|success/i).first()).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}

test('after tries have slowed to about once a day the sender is asked, and stopping ends them', async ({ browser }, testInfo) => {
  test.setTimeout(300_000);
  const A = await (await browser.newContext()).newPage();
  const B = await (await browser.newContext()).newPage();
  await A.addInitScript(() => {
    const Real = Date;
    let ahead = 0;
    class Shifted extends Real {
      constructor(...args: unknown[]) {
        if (args.length === 0) super(Real.now() + ahead);
        else super(...(args as [number]));
      }
      static now() { return Real.now() + ahead; }
    }
    window.Date = Shifted as DateConstructor;
    (window as unknown as { goAhead: (ms: number) => void }).goAhead = (ms) => { ahead += ms; };
  });
  const goAhead = (hours: number) => A.evaluate((ms) => (window as unknown as { goAhead: (ms: number) => void }).goAhead(ms), hours * 3_600_000);

  await genesis(A, 'Alice Sender', 'alice-0@example.test');
  await genesis(B, 'Bob Receiver', 'bob-recv@example.test');
  const pkgB = await copyPackage(B);
  await importPackage(A, pkgB);

  let tries = 0;
  let answer: 'refuse' | 'lose' = 'refuse';
  await A.route('**/api/relay/envelope', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback();
    tries += 1;
    return answer === 'refuse' ? route.fulfill({ status: 429, body: 'busy' }) : route.abort();
  });
  // The next wait is stored after the answer: a clock moved before that would only move the wait along.
  const settled = () => A.waitForTimeout(2_000);
  const nextTry = async () => {
    const before = tries;
    await goAhead(31); // farther than the longest wait
    await expect.poll(() => tries, { timeout: 30_000 }).toBeGreaterThan(before);
    await settled();
  };

  await A.getByRole('tab', { name: 'Identity' }).click();
  await A.getByTestId('identity-card-methods').getByRole('button', { name: /^Revise .*mail/i }).first().click();
  const dlg = A.locator('[role="dialog"]').filter({ hasText: /Revise/ });
  await dlg.locator('input[type="text"], input:not([type])').first().fill('alice-1@example.test');
  await dlg.getByText('Bob Receiver').first().click();
  await dlg.getByRole('button', { name: /Send update/ }).click();
  await expect.poll(() => tries, { timeout: 30_000 }).toBe(1);
  await settled();
  await A.keyboard.press('Escape');

  const question = A.getByTestId('owed-still-pending');
  await A.getByRole('tab', { name: 'Identity' }).click();
  for (let i = 0; i < 11; i += 1) await nextTry();
  await A.waitForTimeout(32_000); // one look of the question's own timer
  await expect(question, 'control: not asked one step before the slow pace').toHaveCount(0);
  await nextTry();
  await expect(question).toBeVisible({ timeout: 45_000 });
  await expect(question).toContainText("Your new email is still pending for 1 person. The app keeps trying while it's open.");
  await expect(question).not.toContainText('alice-1@example.test');
  await A.screenshot({ path: testInfo.outputPath('question-desktop.png') });
  await A.setViewportSize({ width: 390, height: 844 });
  await question.scrollIntoViewIfNeeded();
  await A.screenshot({ path: testInfo.outputPath('question-phone.png') });

  await question.getByTestId('owed-pending-stop').click();
  await expect(question.getByTestId('owed-pending-stop-line')).toHaveText('They keep your old email.');
  answer = 'lose';
  await nextTry(); // while the question stands open, a try gets no answer: from now on nobody can say that Bob doesn't have it
  await expect(question.getByTestId('owed-pending-stop-line')).toContainText('Some of them may already have your new email.', { timeout: 45_000 });
  await A.screenshot({ path: testInfo.outputPath('question-stopping-phone.png') });

  await question.getByTestId('owed-pending-stop').click();
  await expect(question).toHaveCount(0);
  const stopped = tries;
  await goAhead(31);
  await A.waitForTimeout(8_000);
  expect(tries, 'nothing is sent after stopping').toBe(stopped);
});
