// src/lib/identity/restore-errors.ts
// What the restore screen tells the owner when a restore fails, decided by the error's TYPE and CODE, never by what its message happens to say.
//
// The screen used to test the message with /decrypt|passphrase|password|could not open vault/ and show "Incorrect encryption password" on any match. A message
// that merely mentions a passphrase (for instance "Set or enter your device passphrase before importing...", thrown AFTER the file had opened perfectly) was
// reported as a wrong password: the owner was told they typed it wrong when the real problem was elsewhere, and a real "your backup can't restore" fault hid
// behind it. Now only the errors that really mean a wrong password map to that message; every other failure has its own fixed sentence, and an error nobody
// classified shows one generic sentence that echoes nothing from the error. (Same rule as the #532 fix: an inconsistent record is never read as a wrong
// password.)

import { DEVICE_PASSWORD_MIN } from './device-password';
import { DB_UPGRADE_BLOCKED_MESSAGE, isDbUpgradeBlocked } from '../db-upgrade-blocked';

/** The restore screen could not recognise the file's shape at all. */
export class RestoreFormatUnrecognized extends Error {
  readonly code = 'restore-format-unrecognized' as const;
  constructor() { super("This app can't open this file. It isn't a backup it recognizes."); this.name = 'RestoreFormatUnrecognized'; }
}

/** A key file whose keys don't make the identity it names (or, with no post-quantum keys of its own, don't match this identity's keys already on the device). Thrown before
 *  any write: nothing from the file is saved. */
export class KeyFileDoesNotMatch extends Error {
  readonly code = 'key-file-does-not-match' as const;
  constructor() { super("This file doesn't match the identity it names."); this.name = 'KeyFileDoesNotMatch'; }
}

/** The key file matches its identity, but a post-quantum key row this device already holds for that identity doesn't. Thrown before any write; the row is kept as it is. */
export class KeyFileDeviceRowDoesNotMatch extends Error {
  readonly code = 'key-file-device-row-does-not-match' as const;
  constructor() { super("This device already holds keys for this identity that don't match it."); this.name = 'KeyFileDeviceRowDoesNotMatch'; }
}

/** A restore failed AFTER something was written (read back from the device, never guessed). The same file can be run again. */
export class RestoreStoppedPartway extends Error {
  readonly code = 'restore-stopped-partway' as const;
  constructor() { super('The restore stopped partway.'); this.name = 'RestoreStoppedPartway'; }
}

/** A restore failed and the device was compared with its state just before the first write: identical. Nothing of this owner was saved; the same file can be run again. */
export class RestoreStoppedNothingSaved extends Error {
  readonly code = 'restore-stopped-nothing-saved' as const;
  constructor() { super('The restore stopped before any of your data was saved.'); this.name = 'RestoreStoppedNothingSaved'; }
}

/** A restore failed and the comparison could not be read, so nothing may be claimed either way. */
export class RestoreMayHaveSaved extends Error {
  readonly code = 'restore-may-have-saved' as const;
  constructor() { super('The restore stopped; part of it may have been saved.'); this.name = 'RestoreMayHaveSaved'; }
}

export type RestoreFailureCode =
  | 'mailbox-generation-mismatch'
  | 'seed-backup-identity-mismatch'
  | 'invalid-mailbox-index'
  | 'wrong-password'
  | 'envelope-refused'
  | 'needs-device-passphrase'
  | 'unsupported-format'
  | 'unrecognized-format'
  | 'key-file-does-not-match'
  | 'key-file-device-row-does-not-match'
  | 'stopped-partway'
  | 'stopped-nothing-saved'
  | 'may-have-saved'
  | 'wrong-recovery-code'
  | 'malformed-recovery-code'
  | 'file-truncated'
  | 'backup-unreadable'
  | 'older-identity-format'
  | 'legacy-v2'
  | 'v3-no-recovery'
  | 'no-recovery-vault'
  | 'db-upgrade-blocked'
  | 'import-needs-unlock'
  | 'wrong-recovery-words'
  | 'malformed-recovery-words'
  | 'file-lock-refused'
  | 'older-file-for-this-identity'
  | 'argon2-start-timeout'
  | 'unknown';

export interface RestoreFailure { code: RestoreFailureCode; message: string }

const codeOf = (e: unknown): string | undefined => (e && typeof e === 'object' ? (e as { code?: unknown }).code as string | undefined : undefined);
const nameOf = (e: unknown): string | undefined => (e && typeof e === 'object' ? (e as { name?: unknown }).name as string | undefined : undefined);

/** The sentences (copy owner's wording, ledger row 174). Every sentence the restore screen shows for a failure is one of these constants, never an error's own text. */
export const RESTORE_MESSAGES = Object.freeze({
  wrongPasswordVaultV4: "That passphrase didn't open this vault. Try again, or use your recovery code below.",
  wrongPassword: "That password didn't open this file. Use the password you set when you exported it.",
  needsDevicePassphrase: 'This backup opened, but this device has no password yet, so nothing was saved.',
  importNeedsUnlock: 'Unlock svrnty first, then import this file again. Nothing was imported.',
  deviceUsesFilePassword: 'This device now unlocks with the same password as your backup file.',
  chooseDevicePasswordTitle: 'Choose a password for this device',
  chooseDevicePasswordWeakFile: "Your backup opened. Its password is shorter than 12 characters, so this device won't use it to unlock. Choose a new password of at least 12 characters. Your backup file keeps its old password.",
  chooseDevicePasswordNoFilePassword: `This backup file doesn't have its own password. Choose a password of at least ${DEVICE_PASSWORD_MIN} characters. It protects your keys on this device.`,
  nothingSavedYet: 'Nothing has been saved yet.',
  stoppedPartway: 'The restore stopped partway, and part of it was saved on this device. Run the restore again with the same file to finish it.',
  stoppedNothingSaved: 'The restore stopped before any of your data was saved. Run the restore again with the same file.',
  mayHaveBeenSaved: 'Part of it may have been saved on this device. Run the restore again with the same file.',
  keyOnlyRestored: "Your identity key is saved on this device. This file doesn't hold your profile or contacts. To bring those back, restore a full backup file.",
  // The file restored, but its recovery-pieces record was left out: not a usable set, or not of the recovery secret whose envelope this device holds (copy ledger row 262). Never a suggestion to give new pieces: a new set from the same key does not cancel the old one.
  piecesRecordNotRestored: "Your identity was restored, but this backup's record of your recovery pieces couldn't be used on this device and wasn't restored. This device doesn't know who holds your pieces. If you have another copy of the backup, restoring it may bring that record back.",
  unsupportedFormat: "This backup uses a format this version of the app can't read.",
  unrecognizedFormat: "This app can't open this file. It isn't a backup it recognizes.",
  // The key file's checks (copy ledger row 393). Both refusals come before any write.
  keyFileDoesNotMatch: "This file doesn't match the identity it names, so nothing was saved. If you have another backup, try that one.",
  keyFileDeviceRowDoesNotMatch: "This device already holds keys for this identity that don't match it, so nothing was saved. On a device that has never held this identity, this file can be restored.",
  // The recovery-code (seed) restore: decided by the thrower's code (coded-error.ts), copy rows 181-183.
  mailboxGenerationMismatch: "This phone already holds a different mailbox for this identity. Restore on a fresh browser profile, or use the backup file from that mailbox.",
  seedBackupIdentityMismatch: "These recovery words don't match this backup file. Check you have the file for this identity.",
  invalidMailboxIndex: "This backup file is damaged. Try an older copy.",
  wrongRecoveryCode: "That recovery code doesn't match this backup.",
  malformedRecoveryCode: "That recovery code isn't in the right form. Check it and enter it again.",
  malformedRecoveryWords: "Those recovery words aren't in the right form. Check each word and enter them again.",
  fileTruncated: "This file ends too early to be a complete backup, so it can't be restored. If you have another copy, try that one.",
  backupPartUnreadable: "Part of this backup can't be read, so it can't be restored. If you have another copy, try that one.",
  olderIdentityFormat: "This backup uses an older identity format that this version of the app can't restore.",
  legacyV2: 'This backup uses an old format this app no longer opens. If your identity is still open on another device, make a new backup there.',
  // These two name the buttons of the passphrase path (the v3 one: the button already on screen; the no-recovery-vault one: the step that brings it back); seed-restore-errors.test.ts pins both labels so they change together.
  v3NoRecovery: "This backup was made before recovery codes existed, so it can't be restored with a recovery code. Use its passphrase with Restore identity instead.",
  noRecoveryVault: "Recovery codes weren't set up for this backup, so it can't be restored with a recovery code. Press I have my passphrase, then Restore identity.",
  // A backup file without keys (vault-v5.ts). The first sentence is the first thing the screen says about such a file, not a failure.
  opensWithWords: "This backup opens with your recovery words, not with a password. Type your 24 words to bring your identity back on this phone.",
  wrongRecoveryWords: "Those recovery words don't match this backup.",
  fileLockRefused: "This backup file was changed after it was made, or it isn't this identity's file. Your words are right. Nothing was restored.",
  olderFileForThisIdentity: "This identity can't take in an older kind of backup file. Use a backup this app made for it; it opens with your recovery words.",
  // The worker that makes the key from the password never started, so the file was not opened and nothing was written.
  notStarted: "Nothing was restored. The part of the app that opens the file didn't start. Close the app, open it again, and try once more.",
  unknown: "Something went wrong and the restore didn't finish.",
});

/**
 * Classify a restore failure. `ctx.v4Vault`: the file is a v4 vault (its own wording offers the recovery code). Decided by identity only, and the message is ALWAYS
 * one of RESTORE_MESSAGES: no code path hands an error's own text to the screen.
 *  - the two TYPED wrong-password errors: EnvelopeWrongPassword (the file's own AES-GCM check, code 'wrong-password') and VaultCouldNotOpen. A BARE OperationError is
 *    not one: WebCrypto raises it from any failed decrypt, including steps after the file opened, and says nothing about the password the person typed;
 *  - EnvelopeRefused by its code: a method or settings this version will not run (unknown-kdf, unsafe-params) is an unsupported format; a file that is not an
 *    envelope or lacks a field (not-an-envelope, bad-field) is a file the app does not recognise;
 *  - the typed needs-device-passphrase, unsupported-format and unrecognized-format errors each have their own sentence;
 *  - the recovery-code restore's own codes (coded-error.ts) each have their own sentence (a platform SyntaxError is NOT classified here: the one place a header
 *    fails to parse, readVaultHeader, rethrows it as a coded error);
 *  - anything else is 'unknown': one generic sentence.
 */
export function classifyRestoreFailure(err: unknown, ctx: { v4Vault?: boolean } = {}): RestoreFailure {
  if (isDbUpgradeBlocked(err)) return { code: 'db-upgrade-blocked', message: DB_UPGRADE_BLOCKED_MESSAGE };   // another tab holds the database: a stop, not an unknown failure
  if (codeOf(err) === 'wrong-password' || codeOf(err) === 'vault-could-not-open') {
    return { code: 'wrong-password', message: ctx.v4Vault ? RESTORE_MESSAGES.wrongPasswordVaultV4 : RESTORE_MESSAGES.wrongPassword };
  }
  if (nameOf(err) === 'EnvelopeRefused') {
    const c = codeOf(err);
    return c === 'unknown-kdf' || c === 'unsafe-params'
      ? { code: 'envelope-refused', message: RESTORE_MESSAGES.unsupportedFormat }
      : { code: 'envelope-refused', message: RESTORE_MESSAGES.unrecognizedFormat };
  }
  if (codeOf(err) === 'restore-stopped-partway') return { code: 'stopped-partway', message: RESTORE_MESSAGES.stoppedPartway };
  if (codeOf(err) === 'restore-stopped-nothing-saved') return { code: 'stopped-nothing-saved', message: RESTORE_MESSAGES.stoppedNothingSaved };
  if (codeOf(err) === 'restore-may-have-saved') return { code: 'may-have-saved', message: RESTORE_MESSAGES.mayHaveBeenSaved };
  if (codeOf(err) === 'needs-device-password') return { code: 'needs-device-passphrase', message: RESTORE_MESSAGES.chooseDevicePasswordWeakFile };
  if (codeOf(err) === 'needs-device-passphrase') return { code: 'needs-device-passphrase', message: RESTORE_MESSAGES.needsDevicePassphrase };
  if (codeOf(err) === 'vault-unsupported') return { code: 'unsupported-format', message: RESTORE_MESSAGES.unsupportedFormat };
  if (codeOf(err) === 'restore-format-unrecognized') return { code: 'unrecognized-format', message: RESTORE_MESSAGES.unrecognizedFormat };
  if (codeOf(err) === 'key-file-does-not-match') return { code: 'key-file-does-not-match', message: RESTORE_MESSAGES.keyFileDoesNotMatch };
  if (codeOf(err) === 'key-file-device-row-does-not-match') return { code: 'key-file-device-row-does-not-match', message: RESTORE_MESSAGES.keyFileDeviceRowDoesNotMatch };
  const thrown = codeOf(err);
  if (thrown === 'argon2-start-timeout') return { code: thrown, message: RESTORE_MESSAGES.notStarted };
  if (thrown === 'recovery-words-malformed') return { code: 'malformed-recovery-words', message: RESTORE_MESSAGES.malformedRecoveryWords };
  if (thrown === 'recovery-words-wrong') return { code: 'wrong-recovery-words', message: RESTORE_MESSAGES.wrongRecoveryWords };
  if (thrown === 'file-lock-refused') return { code: thrown, message: RESTORE_MESSAGES.fileLockRefused };
  if (thrown === 'older-file-for-this-identity') return { code: thrown, message: RESTORE_MESSAGES.olderFileForThisIdentity };
  if (thrown === 'mailbox-generation-mismatch') return { code: thrown, message: RESTORE_MESSAGES.mailboxGenerationMismatch };
  if (thrown === 'seed-backup-identity-mismatch') return { code: thrown, message: RESTORE_MESSAGES.seedBackupIdentityMismatch };
  if (thrown === 'invalid-mailbox-index') return { code: thrown, message: RESTORE_MESSAGES.invalidMailboxIndex };
  if (thrown === 'recovery-code-wrong') return { code: 'wrong-recovery-code', message: RESTORE_MESSAGES.wrongRecoveryCode };
  if (thrown === 'recovery-code-malformed') return { code: 'malformed-recovery-code', message: RESTORE_MESSAGES.malformedRecoveryCode };
  if (thrown === 'vault-truncated') return { code: 'file-truncated', message: RESTORE_MESSAGES.fileTruncated };
  if (thrown === 'vault-recovery-unreadable') return { code: 'backup-unreadable', message: RESTORE_MESSAGES.backupPartUnreadable };
  if (thrown === 'vault-not-a-vault') return { code: 'unrecognized-format', message: RESTORE_MESSAGES.unrecognizedFormat };
  if (thrown === 'import-needs-unlock') return { code: thrown, message: RESTORE_MESSAGES.importNeedsUnlock };
  if (thrown === 'identity-older-format') return { code: 'older-identity-format', message: RESTORE_MESSAGES.olderIdentityFormat };
  if (thrown === 'vault-legacy-v2') return { code: 'legacy-v2', message: RESTORE_MESSAGES.legacyV2 };
  if (thrown === 'vault-v3-no-recovery') return { code: 'v3-no-recovery', message: RESTORE_MESSAGES.v3NoRecovery };
  if (thrown === 'vault-no-recovery') return { code: 'no-recovery-vault', message: RESTORE_MESSAGES.noRecoveryVault };
  return { code: 'unknown', message: RESTORE_MESSAGES.unknown };
}

/**
 * The two contact lines after a restore (copy row 173). Counts come from the importer's return value, never from the screen. A line appears only when its count
 * is above zero. A block set on somebody who was already here IS a change to them, so then the first line says so. One set on somebody this same restore brought
 * is not. Nothing here says merged, updated, synced or removed, names a blocked contact, or implies a block was lifted.
 */
export function contactsReportLines(report: { alreadyPresent?: number; blockTightened?: number; blockTightenedHere?: number; hiddenAgainHere?: number }): string[] {
  const present = report.alreadyPresent ?? 0;
  const tightened = report.blockTightened ?? 0;
  const hidden = report.hiddenAgainHere ?? 0;
  const lines: string[] = [];
  if (present > 0) {
    // A re-hide is a change to somebody who was here, as a block is: the tail names them together when there is one.
    const tail = hidden > 0 ? ', apart from the changes below' : (report.blockTightenedHere ?? 0) > 0 ? ', apart from the blocks below' : '';
    lines.push(present === 1
      ? `1 contact was already on this device and was kept as it is${tail}.`
      : `${present} contacts were already on this device and were kept as they are${tail}.`);
  }
  if (tightened > 0) {
    lines.push(tightened === 1
      ? '1 contact blocked in your backup is now blocked on this device too.'
      : `${tightened} contacts blocked in your backup are now blocked on this device too.`);
  }
  // "wasn't shown", not "private in your backup": a pending, unreadable or old-mark answer hides them too. No instruction: some cards have no switch.
  if (hidden > 0) {
    lines.push(hidden === 1
      ? "1 contact shown on this device wasn't shown in your backup, so they're private now."
      : `${hidden} contacts shown on this device weren't shown in your backup, so they're private now.`);
  }
  return lines;
}
