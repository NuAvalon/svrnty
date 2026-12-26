import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page, type Route } from '@playwright/test';
import { seedAliceWithBob } from './fixtures/deposit-note';

/**
 * The end of a send belongs to the person it was sent to. The relay's answer is held, another chat is opened and written in, and then
 * the answer comes. The second chat keeps its text and shows nothing of the first; the first chat shows how its send ended.
 * S1 taken, S2 refused, S3 no clear answer, S4 taken but not saved here.
 * S5 the same person tapped again while it is out; S6 a newer text for the same person is never overwritten;
 * S7 locking forgets a text that waits; S8 surely not sent: the text comes back into the box.
 * An unclear end never goes back into the box: the relay may have it, and one tap would send it again.
 */
const TO_BOB = 'for Bob only';
const TO_CAROL = 'a new text for Carol';

async function twoPeople(page: Page) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Alice Switch');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
  const { bob } = await seedAliceWithBob(page);
  const { bob: carol } = await seedAliceWithBob(page);
  await page.evaluate(async (fp) => {
    const db = await new Promise<IDBDatabase>((ok, no) => { const o = indexedDB.open('svrnty'); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); });
    await new Promise<void>((ok, no) => {
      const tx = db.transaction('contacts', 'readwrite'); const store = tx.objectStore('contacts'); const all = store.getAll();
      all.onsuccess = () => { store.put({ ...all.result.find((r) => r.fingerprint === fp), name: 'Carol' }); };
      tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error);
    });
    db.close();
  }, carol.fingerprint);
  await page.getByTestId('tab-notes').click();
  const panel = page.getByTestId('notes-inbox');
  await expect(panel).toBeVisible();
  const open = (fp: string) => panel.getByTestId('notes-contact-picker').selectOption(fp);
  return { panel, open, bob: bob.fingerprint, carol: carol.fingerprint };
}

/** Holds the relay's answer to the first deposit until `answer()` is called. */
async function holdAnswer(page: Page, how: (route: Route) => Promise<void>) {
  let answer!: () => void; let reached!: () => void; let done!: () => void;
  const go = new Promise<void>((r) => { answer = r; });
  const asked = new Promise<void>((r) => { reached = r; });
  const answered = new Promise<void>((r) => { done = r; });
  await page.route('**/api/relay/envelope', async (route) => {
    if (route.request().method() !== 'POST') return route.fallback();
    reached(); await go; await how(route); done();
  });
  return { asked, answer: async () => { answer(); await answered; } };
}

/** Call before the page loads; from failSaves() on, this device can't save a message. */
async function savesCanFail(page: Page) {
  await page.addInitScript(() => {
    const original = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args: Parameters<IDBObjectStore['put']>) {
      if ((window as unknown as { __failNotesPut?: boolean }).__failNotesPut && this.name === 'notes') throw new Error('injected: notes put failed');
      return original.apply(this, args);
    };
  });
}
const failSaves = (page: Page) => page.evaluate(() => { (window as unknown as { __failNotesPut?: boolean }).__failNotesPut = true; });
/** With failSaves(): the relay refused it and there is no saved copy, so it is surely not sent and only the text is left. */
const refuse = (r: Route) => r.fulfill({ status: 429, contentType: 'application/json', body: '{"error":"Mailbox at capacity."}' });
const REFUSED = 'Not sent. The relay turned it down.';

async function sendToBobThenWriteToCarol(page: Page, how: (route: Route) => Promise<void>, waits: boolean, beforeSend?: () => Promise<void>) {
  const p = await twoPeople(page);
  const held = await holdAnswer(page, how);
  await beforeSend?.();
  await p.open(p.bob);
  await p.panel.getByTestId('notes-compose').fill(TO_BOB);
  await p.panel.getByTestId('notes-send-btn').click();
  await held.asked;
  await p.open(p.carol);
  await p.panel.getByTestId('notes-compose').fill(TO_CAROL);
  await held.answer();
  await expect(p.panel.getByTestId('notes-send-btn'), 'premise: the send to Bob has ended').not.toHaveAttribute('data-flash', 'busy', { timeout: 30_000 });
  await page.waitForTimeout(4_000); // longer than two rereads of the store
  // Carol's chat: her text is there, and nothing of Bob's.
  await expect.soft(p.panel.getByTestId('notes-compose'), 'the text begun for Carol is kept').toHaveValue(TO_CAROL);
  await expect.soft(p.panel.getByTestId('notes-send-status'), 'no result of the send to Bob').toHaveCount(0);
  await expect.soft(p.panel.getByTestId('notes-error'), 'no error of the send to Bob').toHaveCount(0);
  await expect.soft(p.panel.getByTestId('notes-unsaved'), 'no text of Bob without his name').toHaveCount(0);
  await expect.soft(p.panel.locator('[data-direction="outbound"]'), 'no message of Bob under her name').toHaveCount(0);
  await expect.soft(p.panel.getByTestId('notes-kept-on-row'), 'his row says whether something waits there').toHaveCount(waits ? 1 : 0);
  await p.open(p.bob);
  await expect.soft(p.panel.getByTestId('notes-kept-on-row'), 'not on the row of the open chat').toHaveCount(0);
  return p;
}

test.describe('another chat is opened while a message is being sent', () => {
  test.setTimeout(150_000);

  test('S1 the relay took it: it is in the chat it was written in', async ({ page }) => {
    const { panel } = await sendToBobThenWriteToCarol(page, (r) => r.continue(), false);
    await expect(panel.locator('[data-direction="outbound"]').filter({ hasText: TO_BOB })).toHaveCount(1);
    await expect(panel.getByTestId('notes-compose')).toHaveValue('');
  });

  test('S2 the relay refused it: the saved message says so in its own chat', async ({ page }) => {
    const { panel } = await sendToBobThenWriteToCarol(page, (r) => r.fulfill({ status: 429, contentType: 'application/json', body: '{"error":"Mailbox at capacity."}' }), false);
    await expect(panel.locator('[data-direction="outbound"]').filter({ hasText: TO_BOB })).toHaveCount(1);
  });

  test('S3 no clear answer: the text and its error wait in the chat it was written in', async ({ page }) => {
    const { panel } = await sendToBobThenWriteToCarol(page, (r) => r.fulfill({ status: 502, contentType: 'text/plain', body: 'bad gateway' }), true);
    await expect(panel.getByTestId('notes-unsaved-text'), 'his text is not lost').toHaveValue(TO_BOB);
    await expect(panel.getByTestId('notes-unsaved')).toContainText("Couldn't confirm it was sent. The relay may already have it, so sending it again could deliver it twice. Your message is below.");
    await expect(panel.getByTestId('notes-compose'), 'never where one tap sends it again').toHaveValue('');
    await expect(panel.getByText(/Not sent/)).toHaveCount(0);
  });

  test('S4 taken, but not saved here: the text is shown read-only in its own chat, never in the box', async ({ page }) => {
    await savesCanFail(page);
    const { panel } = await sendToBobThenWriteToCarol(page, (r) => r.continue(), true, () => failSaves(page));
    await expect(panel.getByTestId('notes-unsaved-text')).toHaveValue(TO_BOB);
    await expect(panel.getByTestId('notes-compose')).toHaveValue('');
  });

  const noClearAnswer = (r: Route) => r.fulfill({ status: 502, contentType: 'text/plain', body: 'bad gateway' });
  const ended = (panel: ReturnType<Page['getByTestId']>) => expect(panel.getByTestId('notes-send-btn')).not.toHaveAttribute('data-flash', 'busy', { timeout: 30_000 });

  test('S5 the same person tapped again while it is out: the text comes back with its line', async ({ page }) => {
    await savesCanFail(page);
    const { panel, bob } = await twoPeople(page);
    const held = await holdAnswer(page, refuse);
    await failSaves(page);
    const row = panel.getByTestId(`notes-person-${bob}`);
    await row.click();
    await panel.getByTestId('notes-compose').fill(TO_BOB);
    await panel.getByTestId('notes-send-btn').click();
    await held.asked;
    await row.click();
    await expect(panel.getByTestId('notes-compose'), 'premise: the tap empties the box').toHaveValue('');
    await held.answer();
    await ended(panel);
    await expect(panel.getByTestId('notes-compose')).toHaveValue(TO_BOB);
    await expect(panel.getByTestId('notes-error')).toHaveText(`${REFUSED} Your message is still in the box.`);
  });

  test('S6 a newer text for the same person stays in the box; the older one is shown below it until it is dismissed', async ({ page }) => {
    await savesCanFail(page);
    const { panel, open, bob, carol } = await twoPeople(page);
    const held = await holdAnswer(page, refuse);
    await failSaves(page);
    await open(bob);
    await panel.getByTestId('notes-compose').fill(TO_BOB);
    await panel.getByTestId('notes-send-btn').click();
    await held.asked;
    await open(carol);
    await open(bob);
    await panel.getByTestId('notes-compose').fill('newer, also for Bob');
    await held.answer();
    await ended(panel);
    await expect(panel.getByTestId('notes-unsaved-text')).toHaveValue(TO_BOB);
    await expect(panel.getByTestId('notes-unsaved')).toContainText(`${REFUSED} Your message is below, so you can copy it.`);
    await expect(panel.getByTestId('notes-compose')).toHaveValue('newer, also for Bob');
    await panel.getByTestId('notes-unsaved-dismiss').click();
    await expect(panel.getByTestId('notes-unsaved')).toHaveCount(0);
    await expect(panel.getByTestId('notes-compose')).toHaveValue('newer, also for Bob');
  });

  test('S7 locking forgets a text that waits', async ({ page }) => {
    const { panel, open, bob, carol } = await twoPeople(page);
    const held = await holdAnswer(page, noClearAnswer);
    await open(bob);
    await panel.getByTestId('notes-compose').fill(TO_BOB);
    await panel.getByTestId('notes-send-btn').click();
    await held.asked;
    await open(carol);
    await held.answer();
    await ended(panel);
    await expect(panel.getByTestId('notes-kept-on-row'), 'premise: it waits for him').toHaveCount(1);
    await page.getByTestId('lock-now-btn').click();
    await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
    await page.getByPlaceholder('Enter passphrase').fill('e2e-passphrase-1234');
    await page.getByRole('button', { name: /^UNLOCK$/i }).click();
    await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
    await page.getByTestId('tab-notes').click();
    await expect(panel.getByTestId('notes-contact-picker').locator(`option[value="${bob}"]`), 'premise: he can still be opened').toHaveCount(1, { timeout: 20_000 });
    await expect(panel.getByTestId('notes-kept-on-row')).toHaveCount(0);
    await open(bob);
    await expect(panel.getByTestId('notes-compose')).toHaveValue('');
    await expect(panel.getByTestId('notes-unsaved')).toHaveCount(0);
  });

  test('S8 surely not sent and no saved copy: the text comes back into the box in its own chat', async ({ page }) => {
    await savesCanFail(page);
    const { panel } = await sendToBobThenWriteToCarol(page, refuse, true, () => failSaves(page));
    await expect(panel.getByTestId('notes-compose'), 'his text is not lost').toHaveValue(TO_BOB);
    await expect(panel.getByTestId('notes-error')).toHaveText(`${REFUSED} Your message is still in the box.`);
    await expect(panel.getByTestId('notes-unsaved')).toHaveCount(0);
  });
});
