// Invite-preparation lifecycle helper: one in-flight creation, stale responses
// ignored after close/reopen, and no callback-identity-driven repeat creates.

export type InvitePrepareRunResult = 'success' | 'error' | 'cancelled';

export function shouldPrepareInviteOnOpenTransition(wasOpen: boolean, open: boolean): boolean {
  return !wasOpen && open;
}

export async function runSignedInvitePrepare(opts: {
  isCurrent: () => boolean;
  buildSignedCard: () => Promise<unknown>;
  createRelay: (packedSignedCard: string) => Promise<{ url: string }>;
  missingCardError: () => Error;
  errorMessage: (error: unknown) => string;
  onStart: () => void;
  onSuccess: (url: string) => void;
  onError: (message: string) => void;
  onSettle: () => void;
}): Promise<InvitePrepareRunResult> {
  opts.onStart();
  try {
    const signed = await opts.buildSignedCard();
    if (!signed) throw opts.missingCardError();
    const packed = JSON.stringify(signed);
    const result = await opts.createRelay(packed);
    if (!opts.isCurrent()) return 'cancelled';
    opts.onSuccess(result.url);
    return 'success';
  } catch (error) {
    if (!opts.isCurrent()) return 'cancelled';
    opts.onError(opts.errorMessage(error));
    return 'error';
  } finally {
    if (opts.isCurrent()) opts.onSettle();
  }
}
