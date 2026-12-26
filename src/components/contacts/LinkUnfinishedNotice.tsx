'use client';

/** "The link isn't finished yet" with "Send again", on a contact's own page. Shows itself only while this device's mark says the person has not answered; dark while the pass exchange is off.
 * For the person who accepted: the line that the other side is on another server, while their set waits; or that the invite ended because no answer came. */
import { useEffect, useState } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { cardVerbBtnStyle } from '@/components/ui/CardActionMenu';
import { linkIsUnfinished, sendSetAgain } from '@/lib/trust/giver-set-again';
import { linkIsElsewhere } from '@/lib/trust/link-elsewhere';
import { inviteEndedUnanswered } from '@/lib/trust/invite-ended';
import { inviteEndedLine, LINK_ELSEWHERE, LINK_SEND_AGAIN, LINK_SEND_FAILED, LINK_SENT, linkStaysLine, linkUnfinishedLine } from './link-unfinished-copy';

export function LinkUnfinishedNotice({ owner, peer, name }: { owner: string; peer: string; name: string }) {
  const [shown, setShown] = useState(false);
  const [elsewhere, setElsewhere] = useState(false);
  const [ended, setEnded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    void linkIsUnfinished(owner, peer).then((u) => { if (live) setShown(u); });
    void linkIsElsewhere(owner, peer).then((e) => { if (live) setElsewhere(e); });
    void inviteEndedUnanswered(owner, peer).then((e) => { if (live) setEnded(e); });
    return () => { live = false; };
  }, [owner, peer]);
  if (elsewhere || (ended && !shown)) {
    return (
      <p data-testid={elsewhere ? 'link-elsewhere' : 'invite-ended'} style={{ margin: '10px 16px 0', padding: 10, borderRadius: 12, border: `1px solid ${E.border}`, background: E.surface, fontFamily: E.fontSans, fontSize: 13, lineHeight: 1.45, color: E.text }}>
        {elsewhere ? LINK_ELSEWHERE : inviteEndedLine(name)}
      </p>
    );
  }
  if (!shown) return null;
  const onTap = async () => {
    setBusy(true);
    setSaid(null);
    const r = await sendSetAgain(owner, peer);
    setSaid(r === 'sent' ? LINK_SENT : r === 'failed' ? LINK_SEND_FAILED : null);
    setBusy(false);
  };
  return (
    <div
      data-testid="link-unfinished"
      style={{ margin: '10px 16px 0', padding: 10, borderRadius: 12, border: `1px solid ${E.border}`, background: E.surface, display: 'flex', flexDirection: 'column', gap: 8 }}
    >
      <p style={{ margin: 0, fontFamily: E.fontSans, fontSize: 13, lineHeight: 1.45, color: E.text }}>{linkUnfinishedLine(name)}</p>
      <button type="button" data-testid="link-send-again" disabled={busy} onClick={() => void onTap()} style={cardVerbBtnStyle()}>{LINK_SEND_AGAIN}</button>
      <p role="status" data-testid="link-send-said" style={{ margin: 0, fontFamily: E.fontSans, fontSize: 12, color: E.muted }}>{said === LINK_SENT ? `${LINK_SENT} ${linkStaysLine(name)}` : said}</p>
    </div>
  );
}
