// src/lib/identity/mailbox-auth-mint.ts
// the follow-up slice 2A-2a (S57 step 2(a)): derive the mailbox AUTH root for generation 0 at MINT, while the master secret is still in hand, and hand it to a persist step.
//
// The helper NEVER throws and NEVER touches the master secret: the caller (browser-identity.ts, genesis) zeroes the master unconditionally, after this call. If the
// root cannot be persisted (a locked store, a quota error), the mint CONTINUES, but visibly: the result is the typed 'no-root', the failure is COUNTED, and one warning
// line is written with a fixed reason code and NOTHING from the error (no fingerprint, no key, no secret, no error text). An identity without a root stays on the
// v1 mailbox until a phrase entry gives it one (a generation of 1 or more, by the floor in mailbox-auth-seed.ts). The typed result, and the loader's null,
// ARE the "no mailbox root" state: it is deliberately NOT a field on the identity wrapper, which is exported in the backup and feeds the signed card.
// One attempt, one record: no retry, no second write, no partial record (the persist step is ONE create-if-absent write of root, generation and counter together).

import { mailboxRootFromMasterSecret } from '@/lib/crypto/mailbox-auth-seed';

/** The record that is persisted: the root, its generation and the counter. Nothing else is ever stored with it. */
export interface MailboxAuthRecord {
  generation: number;
  counter: number;
  root: Uint8Array;
}
export type MintMailboxAuthResult = 'rooted' | 'no-root';

let failures = 0;
/** Per-session count of mints whose root could not be persisted (a diagnostic; not stored, and nothing in it identifies anyone). */
export function mailboxAuthMintFailureCount(): number {
  return failures;
}
export function resetMailboxAuthMintFailureCount(): void {
  failures = 0;
}

/** 'no-root' when there is no record (the loader returned null), 'rooted' when there is one. */
export function mailboxRootState(record: MailboxAuthRecord | null): MintMailboxAuthResult {
  return record ? 'rooted' : 'no-root';
}

export async function mintMailboxAuth(
  masterSecret: Uint8Array,
  persist: (rec: MailboxAuthRecord) => Promise<'added' | 'exists'>,
): Promise<MintMailboxAuthResult> {
  let root: Uint8Array | null = null;
  try {
    root = mailboxRootFromMasterSecret(masterSecret, 0);
    await persist({ generation: 0, counter: 0, root }); // 'added' or 'exists': either way a root is held, and nothing was overwritten
    return 'rooted';
  } catch {
    failures += 1;
    console.warn(`[mailbox-auth] mint-root-not-persisted (this session: ${failures})`);
    return 'no-root';
  } finally {
    if (root) root.fill(0); // wipe OUR copy of the root, on success and on failure alike
  }
}
