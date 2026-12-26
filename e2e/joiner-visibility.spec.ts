import { test, expect, type Page } from '@playwright/test';
import { build, type Plugin } from 'esbuild';
import { webcrypto } from 'node:crypto';
import { join } from 'node:path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../src/lib/identity/identity-card-sign';
import type { IdentityCard } from '../src/lib/format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import type { JoinerHarness, OwnerKeys } from './helpers/joiner-visibility-harness';

/**
 * The visibility switch on the joiner's screen, for somebody who opens a link while their own book is locked. Real: the screen, the unlock, the store, the keys, the
 * cards. The spec answers every request itself, so "nothing was sent" is a count. A second page in the same context is a real second tab: same store, its own session.
 * What it holds: nobody is added, and nothing is sent, with a choice the owner didn't see; and the wait before their tap can be as long as they like.
 */
const PASS_A = 'joiner-visibility-passphrase-a';
const PASS_B = 'joiner-visibility-passphrase-b';

type Identity = OwnerKeys & { card: string };

async function identity(name: string): Promise<Identity> {
  const keyPass = `key-${name}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email: `${name.toLowerCase()}@e2e.test` }], passphrase: keyPass, format: 'armored',
  });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase: keyPass });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  const card = {
    version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
    identity: {
      fingerprint, display_name: name, public_key: publicKey, email: `${name.toLowerCase()}@e2e.test`,
      pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), next_authority_commitment: '',
    },
  };
  return {
    fingerprint, name, privateKey, publicKey, keyPass,
    pq: {
      kemPublic: uint8ToBase64(pq.kem.publicKey), kemSecret: uint8ToBase64(pq.kem.secretKey),
      sigPublic: uint8ToBase64(pq.signing.publicKey), sigSecret: uint8ToBase64(pq.signing.secretKey),
    },
    card: JSON.stringify(await signIdentityCard(card as unknown as IdentityCard, privateKey, keyPass)),
  };
}

interface Link { code: string; fragment: string; encrypted: string }

async function linkFor(code: string, card: string): Promise<Link> {
  const { subtle } = webcrypto;
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(card)));
  const packed = new Uint8Array(12 + ct.length);
  packed.set(iv, 0);
  packed.set(ct, 12);
  return { code, fragment: Buffer.from(await subtle.exportKey('raw', key)).toString('base64url'), encrypted: Buffer.from(packed).toString('base64url') };
}

// Needs Node built-ins a browser bundle does not have, and nothing here calls it.
const withoutCircom: Plugin = {
  name: 'without-circom',
  setup(b) {
    b.onResolve({ filter: /^circomlibjs$/ }, () => ({ path: 'circomlibjs', namespace: 'empty' }));
    b.onLoad({ filter: /.*/, namespace: 'empty' }, () => ({ contents: 'module.exports = {};', loader: 'js' }));
  },
};

let bundle = '';
let ann: Identity;
let ben: Identity;
let cleo: Identity;
let dov: Identity;
let toCleo: Link;
let toDov: Link;

test.beforeAll(async () => {
  const out = await build({
    entryPoints: ['e2e/helpers/joiner-visibility-harness.tsx'],
    bundle: true, format: 'iife', platform: 'browser', write: false, logLevel: 'silent', jsx: 'automatic',
    alias: { '@': join(process.cwd(), 'src') },
    // The dev domain, as in a dev build: only there does the app talk to the server's list at all (isPSIDiscoveryLive).
    define: { 'process.env.NODE_ENV': '"development"', 'process.env.NEXT_PUBLIC_SVRNTY_DOMAIN': '"dev.svrnty.is"', 'process.env': '{}' },
    plugins: [withoutCircom],
  });
  bundle = out.outputFiles[0].text;
  [ann, ben, cleo, dov] = [await identity('Ann'), await identity('Ben'), await identity('Cleo'), await identity('Dov')];
  toCleo = await linkFor('code-cleo', cleo.card);
  toDov = await linkFor('code-dov', dov.card);
});

type W = { __join: JoinerHarness };

/**
 * One tab. `sent` lists everything it asked for; a link whose code is in `hold` is answered only when released. `allowed` is the server's list of who may see the owner:
 * hand the same one to two tabs and they talk to one server.
 */
async function openTab(page: Page, allowed = new Set<string>()) {
  const sent: string[] = [];
  const hold = new Map<string, Promise<void>>();
  await page.route('**/*', async (r) => {
    const url = new URL(r.request().url());
    if (url.pathname === '/__joiner_harness__') return r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>harness</title>' });
    sent.push(`${r.request().method()} ${url.pathname}`);
    const link = [toCleo, toDov].find((l) => url.pathname === `/api/relay/${l.code}` && r.request().method() === 'GET');
    if (link) {
      await hold.get(link.code);
      return r.fulfill({ json: { encrypted: link.encrypted } });
    }
    const list = /^\/api\/satellite\/allowed\/[0-9a-f]{64}(?:\/([0-9a-f]{64}))?$/.exec(url.pathname);
    if (list) {
      if (r.request().method() === 'POST') allowed.add((r.request().postDataJSON() as { sender_fingerprint: string }).sender_fingerprint);
      if (r.request().method() === 'DELETE') allowed.delete(list[1]);
      return r.fulfill({ json: { allowed: [...allowed] } });
    }
    return r.fulfill({ json: { ok: true } });
  });
  await page.goto('/__joiner_harness__');
  await page.addScriptTag({ content: bundle });
  return { page, sent, hold };
}

const open = (page: Page, l: Link) => page.evaluate(([c, k]) => (window as unknown as W).__join.openLink(c, k), [l.code, l.fragment] as const);
const save = (page: Page, who: Identity, visible: boolean) => page.evaluate(([p, v]) => (window as unknown as W).__join.save(p, v), [who, visible] as const);
const saved = (page: Page, who: Identity) => page.evaluate((p) => (window as unknown as W).__join.saved(p), who);
/** Is anything saved for this owner? Read off the device, so it answers while the book is locked too. */
const anythingSaved = (page: Page, owner: Identity) => page.evaluate((o) => (window as unknown as W).__join.anythingSaved(o), owner.fingerprint);
const saveRightAfterNextRead = (page: Page, owner: Identity) => page.evaluate((o) => (window as unknown as W).__join.saveRightAfterNextRead(o), owner.fingerprint);
const damageChoices = (page: Page, owner: Identity) => page.evaluate((o) => (window as unknown as W).__join.damageChoices(o), owner.fingerprint);
const saveCode = (page: Page, who: Identity, visible: boolean) => page.evaluate(([p, v]) => (window as unknown as W).__join.saveCode(p, v), [who, visible] as const);
const unreadable = (page: Page) => page.getByText("Choices saved on this device for people not yet in your contacts can't be read, so the switch above starts at private. Check it before you go on.");
const privateContact = (page: Page) => page.getByText('This person is already in your contacts, kept private. To change that, open them in Contacts.');
const atTheGate = (page: Page, owner: string, fp: string) => page.evaluate(([o, f]) => (window as unknown as W).__join.atTheGate(o, f), [owner, fp] as const);
const rawGateRow = (page: Page, owner: string) => page.evaluate((o) => (window as unknown as W).__join.rawGateRow(o), owner);
const unlock = (page: Page, pass: string) => page.evaluate((p) => (window as unknown as W).__join.unlock(p), pass);
const contactIs = (page: Page, owner: string, fp: string) => page.evaluate(([o, f]) => (window as unknown as W).__join.contactIs(o, f), [owner, fp] as const);
const notSaved = (page: Page) => page.getByText("Couldn't save. Try again.");
const breakIt = (page: Page, what: Partial<JoinerHarness['broken']>) => page.evaluate((w) => { Object.assign((window as unknown as W).__join.broken, w); }, what);

// ---- the joiner's sheet: it IS the joiner's Admit. Accept makes the giver a contact in ONE commit; nothing waits at the joiner's Gate, and no switch entry is saved for later.
const defaults = (page: Page) => page.getByTestId('join-sheet-defaults');
const change = (page: Page) => page.getByTestId('join-sheet-change');
const accept = (page: Page) => page.getByTestId('join-sheet-accept');
const keep = (page: Page) => page.getByTestId('join-sheet-keep');
const notNow = (page: Page) => page.getByTestId('join-sheet-not-now');
const lead = (page: Page) => page.getByTestId('join-sheet-lead');
const doneLine = (page: Page) => page.getByTestId('join-done-line').first();
const theSwitch = (page: Page) => page.getByRole('switch');
const failed = (page: Page) => page.getByText("Accepting didn't finish. Check your contacts before you try again.");
const isContact = (page: Page, owner: string, fp: string) => page.evaluate(([o, f]) => (window as unknown as W).__join.isContact(o, f), [owner, fp] as const);
const passphrase = (page: Page) => page.getByPlaceholder('Your passphrase');

async function unlockOnScreen(page: Page, pass: string) {
  await passphrase(page).fill(pass);
  await page.getByRole('button', { name: 'Unlock →' }).click();
}

/** Ann's device: her identity is there, her book is locked, and Cleo's link is open: the sheet asks for the passphrase first (a locked book can't say who Cleo is to her). */
async function annOpensCleosLink(page: Page) {
  const tab = await openTab(page);
  await page.evaluate(async ([o, p]) => {
    const h = (window as unknown as W).__join;
    await h.addOwner(o, p);
    await h.openAs(o.fingerprint);
  }, [ann, PASS_A] as const);
  await open(page, toCleo);
  await expect(passphrase(page)).toBeVisible();
  return tab;
}

/** ...and she has unlocked on the screen, so the sheet is drawn and waits for her tap. */
async function sheetIsUp(page: Page) {
  const tab = await annOpensCleosLink(page);
  await unlockOnScreen(page, PASS_A);
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 });
  return tab;
}

/** Nothing written, nothing sent: only the link was fetched, Cleo is no contact, nobody waits at the Gate, and no switch entry exists. */
async function nothingHappened(page: Page, sent: string[], lockedGateRow?: unknown) {
  expect(sent, 'only the link itself was fetched').toEqual(['GET /api/relay/code-cleo']);
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  if (lockedGateRow === undefined) expect(await atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  else expect(await rawGateRow(page, ann.fingerprint)).toEqual(lockedGateRow); // locked: the sealed bytes cannot be opened here, so compare that no write landed
}

test.describe.configure({ timeout: 120_000 });

test('J1 locked: only the passphrase box; after the unlock the sheet shows the default and waits, nothing stored or sent; Accept makes Cleo a contact and sends the answer once', async ({ page }) => {
  const { sent } = await annOpensCleosLink(page);
  await expect(theSwitch(page)).toHaveCount(0);
  await expect(defaults(page)).toHaveCount(0);
  await unlockOnScreen(page, PASS_A);
  await expect(lead(page)).toHaveText('Cleo has invited you to join them. Accepting lets Cleo in at your side too.', { timeout: 20_000 });
  await expect(theSwitch(page)).toBeChecked(); // a new identity's default is "on"
  await expect(theSwitch(page)).toBeDisabled(); // it moves only after "Change what they see"
  await nothingHappened(page, sent);
  expect(await anythingSaved(page, ann)).toBe(false);
  // CONTROL: the tap does write and send, and these counts see it.
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
  expect(await atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  expect(await anythingSaved(page, ann)).toBe(false);
  await expect.poll(() => sent.filter((s) => s.startsWith('POST ')).length).toBe(1);
});

test('J3 the book locks while the sheet waits: the sheet goes at once and the passphrase is asked again; nothing stored or sent', async ({ page }) => {
  const { sent } = await sheetIsUp(page);
  const gateBefore = await rawGateRow(page, ann.fingerprint);
  await page.evaluate(() => (window as unknown as W).__join.lock());
  await expect(defaults(page)).toHaveCount(0);
  await expect(theSwitch(page)).toHaveCount(0);
  await expect(passphrase(page)).toBeVisible();
  await nothingHappened(page, sent, gateBefore);
  await unlockOnScreen(page, PASS_A);
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 });
  await nothingHappened(page, sent);
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
});

test('J4 another identity is opened in another tab while the sheet waits: Accept writes and sends nothing for either, locks, and starts over for the one that is open', async ({ page, context }) => {
  const { sent } = await sheetIsUp(page);
  const other = (await openTab(await context.newPage())).page;
  await other.evaluate(async ([o, p]) => {
    const h = (window as unknown as W).__join;
    await h.addOwner(o, p);
    await h.openAs(o.fingerprint);
  }, [ben, PASS_B] as const);
  await defaults(page).click();
  // The link is fetched again: that is the start over, and the only thing sent.
  await expect.poll(() => sent).toEqual(['GET /api/relay/code-cleo', 'GET /api/relay/code-cleo']);
  await expect(passphrase(page)).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as W).__join.isUnlocked())).toBe(false);
  for (const owner of [ann, ben]) expect(await isContact(page, owner.fingerprint, cleo.fingerprint)).toBe(false);
  for (const owner of [ann, ben]) expect(await anythingSaved(page, owner)).toBe(false);
  // Ann's passphrase no longer opens this screen; Ben's does, and Cleo becomes Ben's contact only.
  await unlockOnScreen(page, PASS_A);
  await expect(page.getByText(/didn.t unlock|doesn.t|try again/i).first()).toBeVisible({ timeout: 20_000 });
  await unlockOnScreen(page, PASS_B);
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 });
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ben.fingerprint, cleo.fingerprint)).toBe(true);
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
});

test('J6 the link changes in place: the person before it is gone at once, and what was chosen for them is not carried over', async ({ page }) => {
  const { hold } = await sheetIsUp(page);
  await change(page).click();
  await theSwitch(page).click();
  await expect(theSwitch(page)).not.toBeChecked();
  let release = () => {};
  hold.set(toDov.code, new Promise<void>((go) => { release = go; }));
  await open(page, toDov);
  await expect(page.getByText('Cleo')).toHaveCount(0);
  await expect(accept(page)).toHaveCount(0);
  release();
  await expect(page.getByText('Dov').first()).toBeVisible();
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 }); // the book is still open: Dov's sheet is drawn at once
  await expect(theSwitch(page)).toBeChecked(); // Dov starts at the default, not at Cleo's "off"
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ann.fingerprint, dov.fingerprint)).toBe(true);
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
});

test('J7 "Change what they see", the switch to private, Accept: Cleo is a private contact', async ({ page }) => {
  await sheetIsUp(page);
  await change(page).click();
  await expect(theSwitch(page)).toBeEnabled();
  await theSwitch(page).click();
  await accept(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
});

interface Before { broken?: Partial<JoinerHarness['broken']>; allowed?: Set<string>; contact?: boolean }

/** Ann is inside the app with her book open, and opens the link there. Before that, Cleo can be in her book. */
async function annIsUnlocked(page: Page, before: Before = {}) {
  const tab = await openTab(page, before.allowed);
  await page.evaluate(async ([o, p]) => {
    const h = (window as unknown as W).__join;
    await h.addOwner(o, p);
    await h.openAs(o.fingerprint);
    await h.unlock(p);
  }, [ann, PASS_A] as const);
  if (before.contact !== undefined) await page.evaluate(([o, p, v]) => (window as unknown as W).__join.addContact(o, p, v), [ann.fingerprint, cleo, before.contact] as const);
  await breakIt(page, before.broken ?? {});
  await open(page, toCleo);
  return tab;
}

test('J10 the book is already open: the sheet is drawn at once with the default, and Accept adds Cleo', async ({ page }) => {
  await annIsUnlocked(page);
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 });
  await expect(theSwitch(page)).toBeChecked();
  await expect(passphrase(page)).toHaveCount(0);
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
});

test('J11 the book locks while the sheet\'s first read of the contacts is under way: the late answer does not draw the sheet', async ({ page }) => {
  const { sent } = await annIsUnlocked(page, { broken: { lockDuringNextRead: 'contacts' } });
  const gateBefore = await rawGateRow(page, ann.fingerprint);
  await expect.poll(() => page.evaluate(() => (window as unknown as W).__join.broken.lockDuringNextRead)).toBe('');
  await page.waitForTimeout(500);
  await expect(defaults(page)).toHaveCount(0);
  await expect(theSwitch(page)).toHaveCount(0);
  await expect(passphrase(page)).toBeVisible();
  await nothingHappened(page, sent, gateBefore);
});

test('J8 the contacts cannot be read at Accept: nothing written or sent, the line says so, the sheet stays; the fault passes and the next Accept adds Cleo', async ({ page }) => {
  const { sent } = await sheetIsUp(page);
  await breakIt(page, { contactReads: true });
  await defaults(page).click();
  await expect(failed(page)).toBeVisible();
  await expect(defaults(page)).toBeVisible(); // every Accept reads again, and redraws on any difference
  await breakIt(page, { contactReads: false }); // before the check: the check reads the contacts too
  await nothingHappened(page, sent);
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
});

test('J9 the contact cannot be written: nobody is added, nothing is sent, the choice stays on the sheet, and the next Accept writes that one', async ({ page }) => {
  const { sent } = await sheetIsUp(page);
  await change(page).click();
  await theSwitch(page).click();
  await breakIt(page, { contactWrites: true });
  await accept(page).click();
  await expect(failed(page)).toBeVisible();
  await expect(theSwitch(page)).toBeEnabled();
  await expect(theSwitch(page)).not.toBeChecked();
  await nothingHappened(page, sent);
  await breakIt(page, { contactWrites: false });
  await accept(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
});

test('J21 Not now: nothing is written, nothing is sent, and the done screen claims nothing', async ({ page }) => {
  const { sent } = await sheetIsUp(page);
  await notNow(page).click();
  await expect(defaults(page)).toHaveCount(0);
  await expect(page.getByTestId('join-done-line')).toHaveCount(0);
  await nothingHappened(page, sent);
  expect(await anythingSaved(page, ann)).toBe(false);
});

// ---- the Gate's Admit sheet: the same switch, but here the tap itself lets people see somebody --------------------------------------------------------------

const admit = (page: Page) => page.getByTestId('grow-gate-admit-confirm');
const admitted = (page: Page) => page.evaluate(() => (window as unknown as W).__join.admitted());
const admitCheck = (page: Page) => page.getByText("This person hasn't been admitted yet. Check the switch above, then tap Admit as Known.");
const admitChanged = (page: Page) => page.getByText('Meanwhile, a different choice for this person was saved. Check the switch above, then tap Admit as Known.');
const changedCard = (page: Page) => page.getByText(/^This card could not be verified .* This can mean it was changed after they signed it\.$/);
const arrival = (page: Page, name: string) => page.getByTestId('grow-gate-arrival').filter({ hasText: name });

/** Ann's book is open, and these people wait at her Gate. `before` runs while nothing is on the screen yet. */
async function annsGate(page: Page, waiting: Identity[], before: () => Promise<unknown> = async () => undefined, noDefault = false) {
  const tab = await openTab(page);
  await page.evaluate(async ([o, p, people, none]) => {
    const h = (window as unknown as W).__join;
    await h.addOwner(o, p, none);
    await h.openAs(o.fingerprint);
    await h.unlock(p);
    for (const who of people) await h.arrive(o.fingerprint, who);
  }, [ann, PASS_A, waiting, noDefault] as const);
  await before();
  await page.evaluate((o) => (window as unknown as W).__join.openGate(o), ann.fingerprint);
  await expect(arrival(page, waiting[0].name)).toBeVisible();
  return tab;
}
const lock = (page: Page) => page.evaluate(() => (window as unknown as W).__join.lock());

test('G1 CONTROL: the sheet shows the value, and one tap admits that person with that value', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  await expect(theSwitch(page)).toBeEnabled();
  expect(await admitted(page)).toEqual([]);
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('visible');
  expect(await atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  expect(await saved(page, cleo)).toBe('none');
  await expect(admit(page)).toHaveCount(0);
});

test('G1b CONTROL: no default was ever written: the sheet does not start at ON, nobody is admitted before a tap, and an untouched Admit admits them not as shown', async ({ page }) => {
  await annsGate(page, [cleo], async () => undefined, true);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).not.toBeChecked();
  // A pending start says so, and never "Private:" (nobody chose private).
  await expect(page.getByText('You haven\'t chosen yet, so "Cleo" can\'t show or introduce you until you do.')).toBeVisible();
  await expect(page.getByText('Private:', { exact: false })).toHaveCount(0);
  expect(await admitted(page)).toEqual([]);
  // The untouched tap: v16 admits them, and not as shown (fail-closed: no default, no showing).
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).not.toBe('visible');
});

test('G2 the first read fails, and "shown" is stored: the tap puts it on the sheet and admits nobody; the next tap does', async ({ page }) => {
  await annsGate(page, [cleo], () => save(page, cleo, true));
  await breakIt(page, { contactReads: true });
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeDisabled();
  await expect(theSwitch(page)).not.toBeChecked();
  await breakIt(page, { contactReads: false });
  await admit(page).click();
  await expect(admitCheck(page)).toBeVisible();
  await expect(theSwitch(page)).toBeChecked();
  expect(await admitted(page)).toEqual([]);
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
});

test('G3 both reads fail: "couldn\'t save" alone, nobody is admitted, and nothing is stored', async ({ page }) => {
  await annsGate(page, [cleo]);
  await breakIt(page, { contactReads: true });
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeDisabled();
  await admit(page).click();
  await expect(notSaved(page)).toBeVisible();
  await expect(theSwitch(page)).toBeDisabled();
  expect(await admitted(page)).toEqual([]);
  expect(await saved(page, cleo)).toBe('none');
});

test('G4 "private" is stored from another tab while the sheet shows ON: private stands, nobody is admitted, and the next tap admits them as private', async ({ page, context }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  const other = await context.newPage();
  await openTab(other);
  await unlock(other, PASS_A);
  await save(other, cleo, false);
  await admit(page).click();
  await expect(admitChanged(page)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
  expect(await admitted(page)).toEqual([]);
  expect(await saved(page, cleo)).toBe('off');
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
});

test('G5 Back is tapped while Admit still reads: nobody is admitted', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeEnabled();
  await breakIt(page, { clickDuringNextRead: ['Back'] });
  await admit(page).click();
  await expect(arrival(page, 'Cleo')).toBeVisible();
  await arrival(page, 'Cleo').click(); // the sheet opens again, and by the time its own read has answered, the old one has too
  await expect(theSwitch(page)).toBeEnabled();
  await expect(admit(page)).toBeEnabled();
  expect(await admitted(page)).toEqual([]);
  expect(await saved(page, cleo)).toBe('none');
});

test('G6 Back, and somebody else is opened, while Admit still reads: the late answer does not land on their switch', async ({ page, context }) => {
  await annsGate(page, [cleo, dov]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  const other = await context.newPage();
  await openTab(other);
  await unlock(other, PASS_A);
  await save(other, cleo, false); // Cleo's late answer is "private": on Dov's switch it would show as off, with a line
  await breakIt(page, { clickDuringNextRead: ['Back', 'Dov'] });
  await admit(page).click();
  await expect(page.getByRole('switch', { name: /Dov/ })).toBeEnabled();
  await expect(theSwitch(page)).toBeChecked();
  await expect(admitChanged(page)).toHaveCount(0);
  expect(await admitted(page)).toEqual([]);
});

test('G7 a lock closes the sheet; after the unlock it is read again, and an "off" from before is not saved as a choice', async ({ page, context }) => {
  await annsGate(page, [cleo], () => save(page, cleo, false));
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeEnabled();
  await expect(theSwitch(page)).not.toBeChecked();
  await lock(page);
  await expect(theSwitch(page)).toHaveCount(0);
  await expect(arrival(page, 'Cleo')).toHaveCount(0);
  await expect(page.getByText("Unlock to see who's waiting at your Gate.")).toBeVisible();
  await unlock(page, PASS_A);
  await expect(arrival(page, 'Cleo')).toBeVisible({ timeout: 20_000 });
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeEnabled();
  await expect(theSwitch(page)).not.toBeChecked();
  const other = await context.newPage();
  await openTab(other);
  await unlock(other, PASS_A);
  await save(other, cleo, true);
  await admit(page).click();
  await expect(admitCheck(page)).toBeVisible();
  await expect(theSwitch(page)).toBeChecked();
  expect(await saved(page, cleo)).toBe('on');
  expect(await admitted(page)).toEqual([]);
});

test('G8 another identity is opened in another tab: the tap admits nobody, writes in neither book, and this tab starts again', async ({ page, context }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeEnabled();
  const other = await context.newPage();
  await openTab(other);
  await other.evaluate(async ([o, p]) => {
    const h = (window as unknown as W).__join;
    await h.addOwner(o, p);
    await h.openAs(o.fingerprint);
  }, [ben, PASS_B] as const);
  const gateBefore = await rawGateRow(page, ann.fingerprint);
  expect(gateBefore?.value).toBeTruthy();
  const restarted = page.waitForEvent('load');
  await admit(page).click();
  await restarted;
  await expect(admit(page)).toHaveCount(0);
  for (const owner of [ann, ben]) expect(await anythingSaved(other, owner)).toBe(false);
  expect(await rawGateRow(other, ann.fingerprint)).toEqual(gateBefore);
  expect(await rawGateRow(other, ben.fingerprint)).toBeNull();
});

test('G9 a locked Gate shows nobody and has no tap; after the unlock, somebody stored as private is not shown as ON', async ({ page }) => {
  await annsGate(page, [cleo], () => page.evaluate(([o, p]) => (window as unknown as W).__join.addContact(o, p, false), [ann.fingerprint, cleo] as const));
  await lock(page);
  await expect(arrival(page, 'Cleo')).toHaveCount(0);
  await expect(admit(page)).toHaveCount(0);
  await expect(page.getByText("Unlock to see who's waiting at your Gate.")).toBeVisible();
  expect(await admitted(page)).toEqual([]);
  await unlock(page, PASS_A);
  await expect(arrival(page, 'Cleo')).toBeVisible({ timeout: 20_000 });
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeDisabled();
  await expect(theSwitch(page)).not.toBeChecked();
});

test('G10 the sheet shows ON, and the read at the tap fails: the sheet stops showing a value it cannot vouch for, and nobody is admitted', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  await breakIt(page, { contactReads: true });
  await admit(page).click();
  await expect(notSaved(page)).toBeVisible();
  await expect(theSwitch(page)).toBeDisabled();
  await expect(theSwitch(page)).not.toBeChecked();
  expect(await admitted(page)).toEqual([]);
});

test('G11 somebody who already is a private contact: the sheet shows OFF, it cannot be moved, a line says where, and they stay private', async ({ page }) => {
  await annsGate(page, [cleo, dov], () => page.evaluate(([o, p]) => (window as unknown as W).__join.addContact(o, p, false), [ann.fingerprint, cleo] as const));
  await arrival(page, 'Cleo').click();
  await expect(privateContact(page)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
  await expect(theSwitch(page)).toBeDisabled();
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
  // CONTROL: somebody who isn't a contact can be moved, and the line is gone.
  await arrival(page, 'Dov').click();
  await expect(theSwitch(page)).toBeEnabled();
  await expect(privateContact(page)).toHaveCount(0);
});

test('J17 somebody already in the book, private: the sheet draws NO switch (it moves the lens only), says they are in the contacts, and Keep leaves them private', async ({ page }) => {
  await annIsUnlocked(page, { contact: false });
  await expect(keep(page)).toBeVisible({ timeout: 20_000 });
  await expect(lead(page)).toContainText('Cleo is already in your contacts.');
  await expect(theSwitch(page)).toHaveCount(0);
  await keep(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
});

test('G12 "private" is saved in another tab between the read and the write of one tap: nobody is admitted as shown, and the sheet says the choice changed', async ({ page }) => {
  await annsGate(page, [cleo], () => save(page, cleo, false));
  await saveRightAfterNextRead(page, ann); // the sheet's own first read finds nothing, and "private" is there right after it
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  await saveRightAfterNextRead(page, ann); // and once more, for the read of the tap
  await admit(page).click();
  await expect(admitChanged(page)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
  await expect(notSaved(page)).toHaveCount(0);
  expect(await admitted(page)).toEqual([]);
  expect(await page.evaluate(() => (window as unknown as W).__join.broken.saveAfterNextRead), 'it was saved during the tap').toBeNull();
  await admit(page).click();
  await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
});

for (const shown of [false, true]) {
  test(`G13 the saved choices will not open: the sheet starts at private, says why, and admits as ${shown ? 'shown once the owner moved it' : 'private'}`, async ({ page }) => {
    await annsGate(page, [cleo], () => damageChoices(page, ann));
    await arrival(page, 'Cleo').click();
    await expect(unreadable(page)).toBeVisible();
    await expect(theSwitch(page)).toBeEnabled();
    await expect(theSwitch(page)).not.toBeChecked();
    if (shown) await theSwitch(page).click();
    await admit(page).click();
    await expect.poll(() => admitted(page)).toEqual([cleo.fingerprint]);
    expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe(shown ? 'visible' : 'hidden');
  });
}

test('G14 the saved choices stop opening while the sheet shows ON: that is said first, alone, and nobody is admitted by that tap', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  await theSwitch(page).click();
  await theSwitch(page).click();
  await damageChoices(page, ann);
  await admit(page).click();
  await expect(unreadable(page)).toBeVisible();
  await expect(theSwitch(page)).not.toBeChecked();
  for (const line of [admitCheck(page), admitChanged(page), notSaved(page)]) await expect(line).toHaveCount(0);
  expect(await admitted(page)).toEqual([]);
});

test('J19 the saved choices will not open: the joiner\'s sheet never reads them, so it shows the default with no line about them, and Accept still adds Cleo (the damaged record stays as it is)', async ({ page }) => {
  await annOpensCleosLink(page);
  await damageChoices(page, ann);
  await unlockOnScreen(page, PASS_A);
  await expect(defaults(page)).toBeVisible({ timeout: 20_000 });
  await expect(theSwitch(page)).toBeChecked();
  await expect(unreadable(page)).toHaveCount(0);
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
  expect(await anythingSaved(page, ann), 'the damaged record is not written over').toBe(true);
});

test('G15 a card whose keys are not its own: the refusal stands alone, the switch stays unavailable, and nobody is admitted', async ({ page }) => {
  await annsGate(page, [cleo], () => page.evaluate(([o, f, p]) => (window as unknown as W).__join.forgeArrival(o, f, p), [ann.fingerprint, cleo.fingerprint, dov] as const));
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeDisabled();
  await admit(page).click();
  await expect(changedCard(page)).toBeVisible();
  await expect(notSaved(page)).toHaveCount(0);
  await expect(theSwitch(page)).toBeDisabled();
  await expect(theSwitch(page)).not.toBeChecked();
  expect(await admitted(page)).toEqual([]);
  expect(await atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
});

const moveKeyEpoch = (page: Page) => page.evaluate(() => (window as unknown as W).__join.moveKeyEpoch());

test('G16 the keys on this device changed in another tab: the tap admits nobody, this tab locks and starts again, and after the next unlock it can save', async ({ page, context }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await expect(theSwitch(page)).toBeChecked();
  const other = await context.newPage();
  await openTab(other);
  await moveKeyEpoch(other);
  // CONTROL: this really is the case where every save in this tab is refused for its old keys.
  expect(await saveCode(page, dov, false)).toBe('key-epoch-moved');
  const gateBefore = await rawGateRow(page, ann.fingerprint);
  expect(gateBefore?.value).toBeTruthy();
  const restarted = page.waitForEvent('load');
  await admit(page).click();
  await restarted;
  await expect(admit(page)).toHaveCount(0);
  expect(await rawGateRow(other, ann.fingerprint)).toEqual(gateBefore);
  expect(await anythingSaved(other, ann)).toBe(false);
  await page.addScriptTag({ content: bundle });
  await unlock(page, PASS_A);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('unreadable'); // no such contact
  expect(await saveCode(page, dov, false)).toBeNull();
});

test('J22 Accept whose key check fails for another reason (the epoch row cannot be read): the Accept\'s own line, never "Couldn\'t save" under the switch; nothing written or sent; the next Accept adds', async ({ page }) => {
  const { sent } = await sheetIsUp(page);
  await breakIt(page, { epochReads: true });
  await defaults(page).click();
  await expect(failed(page)).toBeVisible();
  await expect(notSaved(page)).toHaveCount(0);
  await expect(defaults(page)).toBeVisible();
  await nothingHappened(page, sent);
  expect(await page.evaluate(() => (window as unknown as W).__join.isUnlocked())).toBe(true);
  await breakIt(page, { epochReads: false });
  await defaults(page).click();
  await expect(doneLine(page)).toBeVisible();
});

test('J20 the keys on this device changed in another tab: Accept locks and starts over, with nothing written and nothing sent', async ({ page, context }) => {
  const { sent } = await sheetIsUp(page);
  const gateBefore = await rawGateRow(page, ann.fingerprint);
  const other = (await openTab(await context.newPage())).page;
  await moveKeyEpoch(other);
  expect(await saveCode(page, dov, false)).toBe('key-epoch-moved');
  await defaults(page).click();
  await expect.poll(() => sent).toEqual(['GET /api/relay/code-cleo', 'GET /api/relay/code-cleo']);
  await expect(passphrase(page)).toBeVisible();
  expect(await page.evaluate(() => (window as unknown as W).__join.isUnlocked())).toBe(false);
  expect(await isContact(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  expect(await rawGateRow(page, ann.fingerprint)).toEqual(gateBefore);
});

// ---- Block at the Gate. It asks first; Cancel changes nothing; Block blocks, hides, and takes them off the Gate ------------------------------------------
const isBlocked = (page: Page, owner: string, fp: string) => page.evaluate(([o, f]) => (window as unknown as W).__join.isBlocked(o, f), [owner, fp] as const);
const blockConfirm = (page: Page) => page.getByTestId('grow-gate-block-confirm');

test('B1 Block asks first: the confirm says what a Block does, and Cancel changes nothing', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await page.getByTestId('grow-gate-block').click();
  await expect(blockConfirm(page)).toBeVisible();
  await expect(blockConfirm(page).getByText('Block "Cleo"?', { exact: true })).toBeVisible();
  await expect(admit(page)).toBeDisabled();
  await expect(page.getByTestId('grow-gate-dismiss')).toBeDisabled();
  await expect(blockConfirm(page).getByText("They'll be blocked and hidden. To undo it, open them in your contacts and choose Unblock.", { exact: true })).toBeVisible();
  await page.screenshot({ path: test.info().outputPath('b1-confirm-desktop.png'), fullPage: true });
  await page.getByTestId('grow-gate-block-cancel').click();
  await expect(blockConfirm(page)).toHaveCount(0);
  await expect(page.getByTestId('grow-gate-dismiss')).toBeEnabled();
  expect(await atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
  expect(await isBlocked(page, ann.fingerprint, cleo.fingerprint)).toBe(null);
});

test('B2 Block, then Block in the confirm: blocked, hidden, off the Gate; nobody admitted', async ({ page }) => {
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await page.getByTestId('grow-gate-block').click();
  await page.getByTestId('grow-gate-block-yes').click();
  await expect.poll(() => atTheGate(page, ann.fingerprint, cleo.fingerprint)).toBe(false);
  expect(await isBlocked(page, ann.fingerprint, cleo.fingerprint)).toBe(true);
  expect(await contactIs(page, ann.fingerprint, cleo.fingerprint)).toBe('hidden');
  expect(await admitted(page)).toEqual([]);
  await expect(arrival(page, 'Cleo')).toHaveCount(0);
});

test('B3 390x844: the confirm and both its buttons fit on the screen', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await annsGate(page, [cleo]);
  await arrival(page, 'Cleo').click();
  await page.getByTestId('grow-gate-block').click();
  await page.getByTestId('grow-gate-block-yes').scrollIntoViewIfNeeded();
  await expect(page.getByTestId('grow-gate-block-yes')).toBeInViewport();
  await expect(page.getByTestId('grow-gate-block-cancel')).toBeInViewport();
  await page.screenshot({ path: test.info().outputPath('b3-confirm-390x844.png'), fullPage: true });
});
