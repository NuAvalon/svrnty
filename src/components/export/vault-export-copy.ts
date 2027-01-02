// src/components/export/vault-export-copy.ts
// The sentence the vault-export dialog shows when the export does not finish (copy ledger row 232h), and the helper that picks it.
//   - The dialog used to show whatever error text came back (a store or packing error, in the code's own words). It now shows ONE fixed sentence, and the real error is logged by class and code only.
//   - A blocked database upgrade (another tab holds the database) is an expected stop with its own sentence, so the helper asks for that first and does not log it as an unknown failure.
// Run: npx tsx --test src/components/export/vault-export-copy.test.ts
import { errorTag } from '@/lib/error-tag';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';
import { BlocksIncompleteError } from '@/lib/trust/block-latch';
import { BackupWithoutEnvelope } from '@/lib/crypto/recovery-envelope';
import { keyRefusalLine } from '@/lib/identity/key-epoch-copy';

export const VAULT_EXPORT_FAILED = "The vault export didn't finish. Try again.";

/**
 * Shown directly under the disabled "Encrypting..." button ONLY when the key derivation is still running VAULT_EXPORT_SLOW_AFTER_MS after Export was pressed, and removed the moment the
 * export finishes or fails (copy ledger rows 306, 306e and 308). Reviewed copy: do not reword. It states a possibility ("can take several minutes"), never an estimate, and there is no percentage, bar or
 * timer anywhere, because the derivation reports no progress.
 */
export const VAULT_EXPORT_SLOW = "Still encrypting your backup. On some devices this can take several minutes. Keep this page open; your backup file is saved only when it finishes.";
export const VAULT_EXPORT_SLOW_AFTER_MS = 5000;

/**
 * The sentence for a sealed export that REFUSED because the blocks could not be made whole first (BlocksIncomplete, thrown before any file is made). Reviewed copy: do not reword it here.
 * It says that NOTHING was exported and why, never the generic "didn't finish" (a refusal that hides a block).
 */
export const VAULT_EXPORT_BLOCKS_REFUSED = "We couldn't add your list of blocked and removed people to this backup, so no backup was made and nothing was exported. Lock the app, unlock it again, and try once more.";

/** Refused because the keys need what only the recovery envelope holds, and it is missing or damaged here (BackupWithoutEnvelope, before any file is made). Reviewed copy: do not reword it here. */
export const VAULT_EXPORT_NO_ENVELOPE = "No backup was made. The part your recovery words open is missing or damaged on this phone, and without it a backup couldn't bring this identity back with your words.";

/** The sentence for a failed vault export: the blocked-upgrade sentence for that coded stop, else the fixed one (the real error is logged by tag only). */
export function vaultExportFailureMessage(err: unknown): string {
  if (err instanceof BlocksIncompleteError) return VAULT_EXPORT_BLOCKS_REFUSED; // an expected, named refusal: not logged as an unknown failure
  if (err instanceof BackupWithoutEnvelope) return VAULT_EXPORT_NO_ENVELOPE;
  const refused = keyRefusalLine(err, 'export'); // refused before any file is made
  if (refused !== null) return refused;
  const blocked = dbUpgradeBlockedMessage(err);
  if (blocked !== null) return blocked;
  console.error('Vault export failed:', errorTag(err));
  return VAULT_EXPORT_FAILED;
}
