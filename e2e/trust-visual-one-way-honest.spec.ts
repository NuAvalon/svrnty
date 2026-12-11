import { test, expect, type Page } from '@playwright/test';
import { realCard, importCard } from './helpers/real-card';
import { genesis, keyedContactWithPasses, verifyThroughSheet } from './helpers/mutual-trust';

/**
 * Pins the HONEST post-#593 state: the galaxy has NO white/lit node and nothing says "Mutual trust", "Trust pending" or "Awaiting mutual". A trusted contact
 * reads exactly "Trusted" (own-trust, one-way), and a contact who is only Known is not trust-sent. Nothing in-app can make an edge mutual until PSI (#588).
 * When PSI re-grounds mutual, ADD a mutual fixture here; do not loosen these negatives.
 * The contacts are made on the user path: a keyed contact imported through the real dialog, the evidence the Trust tap reads, then Verify and Trust.
 */

test.use({ bypassCSP: true }); // the evidence harness is injected with addScriptTag, which the page's script policy refuses, as it should

/** A KEYED contact who has added the owner back, verified and trusted through the screens. Leaves the Galaxy tab open. */
async function trustedContact(page: Page, name: string) {
  const { node, fingerprint } = await keyedContactWithPasses(page, name, 'both', 'Trust Visual');
  await verifyThroughSheet(page, node, 'trust');
  await expect(page.getByTestId('trust-action-confirm'), 'Verify then Trust: the confirmation opens').toBeVisible({ timeout: 15_000 });
  await page.getByTestId('trust-action-confirm-btn').click();
  await expect(node, 'a mutual, verified contact is trusted').toHaveAttribute('data-bond-state', 'trust-sent', { timeout: 15_000 });
  return { node, fingerprint };
}

/** A second KEYED contact who is only Known (imported, never verified, never trusted). Leaves the Galaxy tab open. */
async function knownContact(page: Page, name: string) {
  const person = await realCard(name);
  await importCard(page, person.card);
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
  await page.getByRole('button', { name: 'Check for updates' }).click(); // the Galaxy re-reads the book here
  const node = page.locator(`[data-testid="trust-node"][data-fingerprint="${person.fingerprint}"]`);
  await expect(node, 'the imported contact is in the galaxy').toBeVisible({ timeout: 20_000 });
  return { node, fingerprint: person.fingerprint };
}

test('Galaxy: one-way trust is the only state; nothing is white-lit or mutual (#593)', async ({ page }) => {
  test.setTimeout(240_000);
  await page.setViewportSize({ width: 1280, height: 800 });
  const trusted = (await trustedContact(page, 'Trusted Tess')).node;
  const known = (await knownContact(page, 'Known Kim')).node;

  // The trusted contact is one-way: trust-sent, not white, not mutual.
  await expect(trusted).toHaveAttribute('data-bond-state', 'trust-sent');
  await expect(trusted).not.toHaveAttribute('data-light', 'white');
  await expect(trusted).toHaveAttribute('data-mutual', 'false');
  await expect(trusted).toHaveAttribute('data-shape', 'hex');
  await expect(trusted).toHaveAttribute('data-spoke-style', 'single');
  const fill = await trusted.getAttribute('fill');
  expect(fill).toBeTruthy();
  expect(fill).not.toBe('transparent');
  // No node anywhere in the galaxy is lit or mutual.
  await expect(page.locator('[data-testid="trust-node"][data-light="white"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="trust-node"][data-mutual="true"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="trust-node-light"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="trust-node-awaiting"]')).toHaveCount(0);
  await expect(page.locator('[data-testid="trust-node-inbound-half"]')).toHaveCount(0);

  // Known is its own state, separate from trust-sent.
  await expect(known).not.toHaveAttribute('data-bond-state', 'trust-sent');
  await expect(known).not.toHaveAttribute('data-light', 'white');
  await expect(known).toHaveAttribute('data-bond-state', 'known');

  await expect(page.getByTestId('trust-lifecycle-legend')).toContainText(/Known/i);
  await expect(page.getByTestId('trust-lifecycle-legend')).toContainText(/Trusted/i);
  await expect(page.getByTestId('trust-legend-glyph-known')).toBeVisible();
  await expect(page.getByTestId('trust-legend-glyph-trust-sent')).toBeVisible();
  await expect(page.getByTestId('trust-legend-glyph-known').locator('polygon')).toHaveCount(1);
  await expect(page.getByTestId('trust-legend-glyph-trust-sent').locator('circle')).toHaveCount(0);
  // The honest negatives: no CONTACT is described as mutual, pending trust, or awaiting one (node titles carry "<name> — <label>").
  // The legend is pinned separately, below.
  await expect(page.getByTestId('trust-lifecycle-legend')).not.toContainText(/outer|half|awaiting|unverified|Trust pending/i);
  const titles = await page.locator('[data-testid="trust-node"] title').allTextContents();
  expect(titles.length, 'node titles were read').toBeGreaterThan(0);
  for (const t of titles) expect(t, `node title: ${t}`).not.toMatch(/Mutual trust|Trust pending|Awaiting mutual/i);
  await expect(page.getByTestId('trust-map-consent-legend')).toContainText(/Every visible line consented — none inferred/);

  // Galaxy nodes animate (tm-ignite entrance + infinite tm-pulse), so Playwright's click actionability wait for a "stable" (non-moving) element flakes
  // under CI load: a latent timing flake, not a render regression (the structural attrs + legend above already proved the visual state with animations
  // live). Freeze animations for the interaction only, and dispatch the click directly: the node keeps moving by residual JS/layout motion the CSS
  // freeze cannot fully stop. Selecting a node reveals its honest bond-label, which is the intent under test. Not a render change.
  await page.addStyleTag({ content: '*, *::before, *::after { animation: none !important; transition: none !important; }' });
  await trusted.dispatchEvent('click');
  await expect(page.getByTestId('trust-node-bond-label')).toHaveText('Trusted');
});

test('Address book chips: a trusted contact reads exactly "Trusted"; no chip says mutual', async ({ page }) => {
  test.setTimeout(240_000);
  await trustedContact(page, 'Trusted Tess');
  await knownContact(page, 'Known Kim');
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();

  const tessRow = page.locator('[data-testid="contact-row"]').filter({ hasText: 'Trusted Tess' });
  await expect(tessRow.getByTestId('master-row-chip')).toHaveText('Trusted');
  await expect(tessRow.getByTestId('master-row-chip')).toHaveAttribute('data-bond-state', 'trust-sent');
  // No chip on the whole address book says mutual / pending / awaiting.
  await expect(page.getByTestId('master-row-chip').filter({ hasText: /Mutual trust|Trust pending|Awaiting mutual/i })).toHaveCount(0);
  await expect(page.locator('[data-testid="master-row-chip"][data-bond-state="mutual"]')).toHaveCount(0);
});

// The Galaxy legend lists only the keys a user can actually reach. Nothing in-app can produce a mutual edge (PSI #588 re-grounds it), so a "Mutual trust"
// key with a white-core glyph would say the state exists: the same dormant-overclaim shape as the removed "Trust is mutual" arm. When #588 lands, add the
// key back TOGETHER with a fixture that can reach it, and flip this test.
test('Galaxy legend does not list a "Mutual trust" key while no in-app path can produce one (#593)', async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1280, height: 800 });
  await genesis(page, 'Legend Honest');
  await importCard(page, (await realCard('Legend Star')).card);
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
  await page.getByRole('button', { name: 'Check for updates' }).click(); // the Galaxy re-reads the book here
  await expect(page.getByTestId('trust-node').first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByTestId('trust-lifecycle-legend')).not.toContainText(/Mutual trust/i);
  await expect(page.getByTestId('trust-legend-glyph-mutual')).toHaveCount(0);
});
