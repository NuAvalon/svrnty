// A real signed identity card (real OpenPGP key, real post-quantum keys, the canonical fingerprint) and the real Import Contact dialog that takes it in. Shared by the specs that need a KEYED contact
// with a canonical id, as the app's own import makes it.
import { expect, type Page } from '@playwright/test';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../../src/lib/identity/identity-card-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '../../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../../src/lib/identity/fingerprint';

export async function realCard(name: string): Promise<{ card: string; fingerprint: string }> {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: 'real-card@x.test' }], passphrase: pass, format: 'armored',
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

export async function importCard(page: Page, text: string): Promise<void> {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await page.getByPlaceholder('Paste the signed identity package here...').fill(text);
  await page.getByRole('button', { name: /Verify & Import/ }).click();
  const dlg = page.locator('[role="dialog"]').filter({ hasText: /Verify & Import|Import/ }).first();
  await expect(dlg.getByText(/added successfully/i).first()).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}


/** Import one real signed card per name through the real dialog; returns each person's name and canonical fingerprint. */
export async function importKeyedContacts(page: Page, names: string[]): Promise<Array<{ name: string; fingerprint: string }>> {
  const people: Array<{ name: string; fingerprint: string }> = [];
  for (const name of names) {
    const person = await realCard(name);
    await importCard(page, person.card);
    people.push({ name, fingerprint: person.fingerprint });
  }
  return people;
}
