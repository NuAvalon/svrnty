// src/lib/trust/know-report-view.ts
// Where a screen asks what the owner should be told about Know's run (carrier-reports.ts). It holds nothing and starts nothing: the page's carrier (carrier-app.ts) is put in
// when it starts, whichever came first. No carrier (Know off, another tab has the run, a server render) = nothing to say. Kept apart so a card doesn't load the carrier.
import type { KnowReport } from './carrier-reports';

export interface KnowReportSource {
  report(): KnowReport | null;
  linkAgain(peer: string): Promise<boolean | null>;
  onReport(told: () => void): () => void;
}

let source: KnowReportSource | null = null;
let off: () => void = () => {};
const watchers = new Set<() => void>();
const tell = (): void => { for (const told of [...watchers]) { try { told(); } catch { /* the screen's own fault */ } } };

/** The page's carrier, or null when it ends. Everybody who watches is told, also those who came before it. */
export function setKnowReportSource(next: KnowReportSource | null): void {
  off();
  source = next;
  off = next ? next.onReport(tell) : () => {};
  tell();
}

export const knowReport = (): KnowReport | null => source?.report() ?? null;
/** Does only linking again help with this person? False when nobody can say: a sentence needs a yes. Never rejects. */
export async function knowLinkAgain(peer: string): Promise<boolean> {
  try { return (await source?.linkAgain(peer)) === true; } catch { return false; }
}
/** Told at every change, a run that starts or ends included. Returns the way to stop. */
export function watchKnowReport(told: () => void): () => void {
  watchers.add(told);
  return () => { watchers.delete(told); };
}
