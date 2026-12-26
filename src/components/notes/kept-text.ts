// What a send left behind for the person it was written to, when it ended without a saved message: the text, and the line that says what is known.
// MEMORY ONLY: it holds message text, so it ends with the page, and lock and identity switch clear it (kept-text-lock.ts).
// Held by owner AND person. Work that started before a clear keeps nothing afterwards: take keptEpoch() before the first await and hand it back.
import { NOTES_COPY } from './notes-copy';

export interface KeptText {
  id: number;
  owner: string;
  peer: string;
  text: string;
  line: string;
  /** True = the relay has it, or may have it. It never goes back into the box, where one tap could send it a second time. */
  relayMayHaveIt: boolean;
}

let epochNow = 0;
let nextId = 1;
let kept: readonly KeptText[] = [];
const listeners = new Set<() => void>();
const publish = (next: readonly KeptText[]) => {
  kept = next;
  for (const tell of [...listeners]) tell();
};

export function keptEpoch(): number {
  return epochNow;
}

/** Keeps a text for one person. False = the session was locked or the identity switched since `epoch`: nothing is kept. */
export function keepText(epoch: number, item: Omit<KeptText, 'id'>): boolean {
  if (epoch !== epochNow || !item.owner || !item.peer) return false;
  publish([...kept, { id: nextId++, owner: item.owner, peer: item.peer, text: item.text, line: item.line, relayMayHaveIt: item.relayMayHaveIt }]);
  return true;
}

export function forgetText(id: number): void {
  if (kept.some((k) => k.id === id)) publish(kept.filter((k) => k.id !== id));
}

/** The oldest text for this person that may go back into the box, taken out of the store; null = none. */
export function takeForBox(owner: string, peer: string): KeptText | null {
  const found = kept.find((k) => k.owner === owner && k.peer === peer && !k.relayMayHaveIt) ?? null;
  if (found) forgetText(found.id);
  return found;
}

/** The same array until something changes, so a screen can subscribe to it. */
export function allKept(): readonly KeptText[] {
  return kept;
}

export function subscribeKept(tell: () => void): () => void {
  listeners.add(tell);
  return () => { listeners.delete(tell); };
}

/** Forgets every text, for every owner. */
export function clearKeptTexts(): void {
  epochNow++;
  if (kept.length > 0) publish([]);
}

/** The line beside a text that is shown under the box, not in it. */
export function lineBesideText(line: string): string {
  if (line === NOTES_COPY.sendFailed) return NOTES_COPY.sendFailedBelow;
  if (line === NOTES_COPY.sendRefused) return NOTES_COPY.sendRefusedBelow;
  if (line === NOTES_COPY.sendBlocked) return NOTES_COPY.sendBlockedBelow;
  if (line === NOTES_COPY.sendUnconfirmed) return NOTES_COPY.sendUnconfirmedBelow;
  return line;
}
