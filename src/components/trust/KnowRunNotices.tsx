// src/components/trust/KnowRunNotices.tsx
// What Know's run has to tell the owner, on the three screens it belongs to. Each one draws nothing while there is nothing to say, so with Know off nothing changes.
import { useEffect, useState } from 'react';
import type { KnowReport } from '@/lib/trust/carrier-reports';
import { knowLinkAgain, knowReport, watchKnowReport } from '@/lib/trust/know-report-view';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { useKnowReadingSince } from '@/lib/trust/know-pairs-view';
import { KNOW_RUN_COPY, knowCardLines, knowMapLines, knowReadingIn, knowStatusLine } from './know-run-lines';

function useKnowReport(): KnowReport | null {
  const [report, setReport] = useState<KnowReport | null>(null);
  useEffect(() => {
    const read = () => setReport(knowReport());
    const stop = watchKnowReport(read); // first watch, then read: nothing falls in between
    read();
    return stop;
  }, []);
  return report;
}

/** Above the trust map. */
export function KnowMapNotices() {
  const lines = knowMapLines(useKnowReport());
  return <>{lines.map((line) => <p key={line} role="status" data-testid="know-map-notice" style={{ margin: '0 0 8px', fontSize: 13, lineHeight: 1.5 }}>{line}</p>)}</>;
}

/** Above the trust map, while the stored lists are read after an unlock. `withheld`: the map says already that it draws no lines. */
export function KnowReadingNotice({ withheld }: { withheld: boolean }) {
  const since = useKnowReadingSince();
  const report = useKnowReport();
  const [shown, setShown] = useState(false);
  useEffect(() => {
    const ms = knowReadingIn(since, Date.now(), report, withheld);
    if (ms === null) { setShown(false); return; }
    const t = setTimeout(() => setShown(true), ms);
    return () => clearTimeout(t);
  }, [since, report, withheld]);
  if (!shown || since === null || withheld || report?.bookUnreadable) return null;
  return <p role="status" data-testid="know-reading-notice" style={{ margin: '0 0 8px', fontSize: 13, lineHeight: 1.5 }}>{KNOW_RUN_COPY.READING}</p>;
}

/** At the top of the contact list. */
export function KnowStatusNotice() {
  const line = knowStatusLine(useKnowReport());
  if (!line) return null;
  return <p role="status" data-testid="know-status-notice" style={{ margin: 0, padding: '14px 20px', borderBottom: `1px solid ${E.border}`, color: E.text, fontSize: 13, lineHeight: 1.5 }}>{line}</p>;
}

/** On one person's card. The caller mounts it anew for another person. */
export function KnowCardNotices({ contactFp, name, choiceUnreadable }: { contactFp: string; name: string; choiceUnreadable: boolean }) {
  const report = useKnowReport();
  const [linkAgain, setLinkAgain] = useState(false);
  useEffect(() => {
    let turn = 0; // the newest question wins; after the card is gone none does
    const ask = () => { const mine = ++turn; void knowLinkAgain(contactFp.toLowerCase()).then((yes) => { if (mine === turn) setLinkAgain(yes); }); };
    const stop = watchKnowReport(ask);
    ask();
    return () => { turn = -1; stop(); };
  }, [contactFp]);
  const lines = knowCardLines(report, { contactFp, name, choiceUnreadable, linkAgain });
  return <>{lines.map((line) => <p key={line} role="status" data-testid="know-card-notice" style={{ margin: '6px 0 0', fontSize: 11, color: E.dim, lineHeight: 1.5 }}>{line}</p>)}</>;
}
