'use client';
// The refusal of an add (or of an Accept on the invite screen) by the owner's block list, with Unblock right beside it. The card stays where it is: after the Unblock the owner taps Add or Accept again,
// and that asks the list again.
import { ADD_BLOCK_COPY } from '@/lib/trust/block-list-error';

/** `offer`: the list names them, so an Unblock is the way on. A list that can't be asked has no button. */
export interface BlockedAdd { person: string; line: string; offer: boolean }

export function BlockedAddNotice({ blocked, busy, onUnblock, color, accent }: { blocked: BlockedAdd; busy: boolean; onUnblock: () => void; color: string; accent: string }) {
  return (
    <div role="status" data-testid="add-blocked" style={{ margin: '8px 0 0', fontSize: 13, color, lineHeight: 1.5 }}>
      <p style={{ margin: 0 }}>{blocked.line}</p>
      {blocked.offer ? (
        <button type="button" onClick={onUnblock} disabled={busy} data-testid="add-blocked-unblock"
          style={{ marginTop: 8, minHeight: 44, padding: '0 16px', background: 'none', border: `1px solid ${accent}`, borderRadius: 8, color: accent, fontSize: 13, cursor: busy ? 'default' : 'pointer' }}>
          {ADD_BLOCK_COPY.unblock}
        </button>
      ) : null}
    </div>
  );
}
