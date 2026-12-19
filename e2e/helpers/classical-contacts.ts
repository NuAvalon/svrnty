// Classical (keyless) contacts by name, through the app's own vCard import: Contacts tab, "Import contacts", a .vcf, the confirm gate.
// Rows land as grays: no fingerprint, no key, not trusted, no verify stamp (the import writes none). Specs that need a KEYED contact use realCard.
import { expect, type Page } from '@playwright/test';

export async function importClassicalContacts(page: Page, names: string[]): Promise<void> {
  const vcf = names
    .map((name, i) => {
      const [first, ...rest] = name.split(' ');
      const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '.');
      return [
        'BEGIN:VCARD',
        'VERSION:3.0',
        `FN:${name}`,
        `N:${rest.join(' ')};${first};;;`,
        `TEL;TYPE=CELL:+1555010${String(i).padStart(4, '0')}`,
        `EMAIL;TYPE=INTERNET:${slug}@classical.example.test`,
        'END:VCARD',
      ].join('\r\n');
    })
    .join('\r\n') + '\r\n';
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.getByTestId('import-contacts-trigger').click();
  await page.getByTestId('vcf-input').setInputFiles({ name: 'classical.vcf', mimeType: 'text/vcard', buffer: Buffer.from(vcf, 'utf8') });
  await expect(page.getByTestId('fresh-count')).toHaveText(String(names.length), { timeout: 15_000 });
  await page.getByTestId('import-confirm').click();
  await expect(page.getByTestId('import-done')).toBeVisible({ timeout: 15_000 });
  await page.getByRole('button', { name: /^Done$/ }).click();
}
