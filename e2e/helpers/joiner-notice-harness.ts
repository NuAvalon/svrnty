// e2e/helpers/joiner-notice-harness.ts
// Bundled by esbuild and injected into the page by e2e/joiner-notice-inbox.spec.ts. It writes the failed-check notice state through the app's REAL issued-code store (recordIssuedGrowCode, recordJoinerReplays: the same functions the poll's flush calls)
// in the REAL browser's IndexedDB, and reads it back through the real readers. The poll itself is covered on the real poll in node (joiner-notice-flag.test.ts); what this proves is the SCREEN: the line, its exact words, its dismissal, and that a dismissal
// is stored and not in React state. The only test-only help is a clock shift around ONE write, to age a row past its window the way real time would.
import { initSessionKey, listIdentities, recordIssuedGrowCode, recordJoinerReplays, loadIssuedCodeMap, listPendingJoinerNotices, countExpiredJoinerNotices } from '@/lib/identity/client-store';
import { expiryTense, joinerNoticeForOneLink, joinerNoticeForOneLinkAgain, expiredOnlyNotice, formatNoticeDay } from '@/components/notes/joiner-reply-notice';

declare global {
  interface Window {
    __jn: {
      init(passphrase: string): Promise<void>;
      ownerFp(): Promise<string>;
      /** A link issued now, with `failed` failed-check replies counted against it by the store's own flush (the first one flags it). */
      seedFlagged(owner: string, code: string, failed: number): Promise<void>;
      /** More failed replies counted on an existing link (a re-arm after a dismissal). */
      failAgain(owner: string, code: string, n: number): Promise<void>;
      /** Any write to the issued-code row, run with the clock `days` ahead: the prune that real time would have done. */
      touchAtOffset(owner: string, code: string, days: number): Promise<void>;
      /** The stored row as the real reader returns it (or null). */
      row(owner: string, code: string): Promise<Record<string, unknown> | null>;
      expectedOne(owner: string): Promise<string>;
      expectedAgain(owner: string): Promise<string>;
      expectedExpiredOnly(n: number): string;
      expiredCount(owner: string): Promise<number>;
    };
  }
}

window.__jn = {
  init: (p) => initSessionKey(p) as unknown as Promise<void>,
  ownerFp: async () => (await listIdentities())[0]?.fingerprint ?? '',
  seedFlagged: async (owner, code, failed) => {
    await recordIssuedGrowCode(owner, code, 3, 'remote');
    await recordJoinerReplays(owner, { [code]: { failed } });
  },
  failAgain: (owner, code, n) => recordJoinerReplays(owner, { [code]: { failed: n } }),
  touchAtOffset: async (owner, code, days) => {
    const real = Date.now;
    Date.now = () => real() + days * 24 * 60 * 60 * 1000;
    try { await recordIssuedGrowCode(owner, code, 1, 'remote'); } finally { Date.now = real; }
  },
  row: async (owner, code) => ((await loadIssuedCodeMap(owner))[owner]?.[code] as unknown as Record<string, unknown> | undefined) ?? null,
  expectedOne: async (owner) => { const n = (await listPendingJoinerNotices(owner))[0]; return joinerNoticeForOneLink(formatNoticeDay(n.expiresAt), expiryTense(n.expiresAt, Date.now())); },
  expectedAgain: async (owner) => { const n = (await listPendingJoinerNotices(owner))[0]; return joinerNoticeForOneLinkAgain(formatNoticeDay(n.expiresAt), expiryTense(n.expiresAt, Date.now())); },
  expectedExpiredOnly: (n) => expiredOnlyNotice(n),
  expiredCount: (owner) => countExpiredJoinerNotices(owner),
};
