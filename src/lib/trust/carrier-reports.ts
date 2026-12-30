// src/lib/trust/carrier-reports.ts
// What the owner should be told about Know's run in this tab: the standing facts, never a history. The host fills it from the Know fill and the carrier, a screen reads it
// and has the words. Kept in memory for one run and gone with it (a lock, a switch): it holds contact ids, which are never logged and never leave the phone.
// "Only linking again helps" is NOT kept here: the carrier tells it once and then keeps it as a standing flag, so a list in memory would forget it at the first lock. Whoever
// shows a person asks the host about that one person (linkAgain), and is told here only that some answer changed.
import type { ResetHeld } from '../carrier/update-carrier';

export interface KnowReport {
  /** The contact book, or the list of proved identities in it, can't be read: no Know letter goes to anybody, and a hide waits too. */
  bookUnreadable: boolean;
  /** The most contacts that any one person's table had no place for. 0 = everybody fits. */
  leftOut: number;
  /** Contacts whose "shown or private" can't be read. They count as private. */
  unclear: readonly string[];
  /** Some of the carrier's own rows can't be read and it doesn't repair them by itself: the reason's code. Stands until the run ends. */
  stuck: ResetHeld | null;
  /** Letters to several people have had no answer for days: the relay may be holding them back. */
  noAnswers: boolean;
}

/** While something stands that can end by itself, it is asked again this often; the look over all rows ("no answers") goes once an hour. */
export const REPORT_RECHECK_MS = 60_000;
export const REPORT_ALL_ROWS_MS = 60 * 60_000;

export interface ReportSources {
  book(): Promise<unknown>;
  noAnswers(now: number): Promise<boolean>;
  /** Does only linking again help with this person? Throws when it can't be read. */
  relink?(peer: string): Promise<boolean>;
  /** Does anybody's table still wait to be sent? The filler tries again by itself and says nothing when the book was the reason, so the book is asked. */
  waiting?(): boolean;
}

export function createRunReports(changed: () => void) {
  const cut = new Map<string, number>();
  const unclear = new Map<string, readonly string[]>();
  let bookUnreadable = false;
  let stuck: ResetHeld | null = null;
  let noAnswers = false;
  let doubt = false; // something failed that may have been the book: read it at the next check
  const said = new Set<string>(); // people a card was told "only linking again" about: asked again until it is over, for the carrier tells only the start
  let recheckAt = -Infinity;
  let saidAt = -Infinity;
  let allRowsAt = -Infinity;
  const read = (): KnowReport => ({
    bookUnreadable, leftOut: Math.max(0, ...cut.values()), unclear: [...new Set([...unclear.values()].flat())].sort(), stuck, noAnswers,
  });
  let last = JSON.stringify(read());
  /** Tells once per real change. A listener that throws stops nothing. */
  const tell = (): void => {
    const now = JSON.stringify(read());
    if (now === last) return;
    last = now;
    try { changed(); } catch { /* the screen's own fault */ }
  };
  return {
    read,
    onCut(viewer: string, left: readonly string[]) { if (left.length > 0) cut.set(viewer, left.length); else cut.delete(viewer); tell(); },
    onUnreadable(viewer: string, contacts: readonly string[]) { if (contacts.length > 0) unclear.set(viewer, contacts); else unclear.delete(viewer); tell(); },
    /** Some person's "link again" answer changed: told each time, the report itself stays as it is. */
    onLinkAgain() { try { changed(); } catch { /* the screen's own fault */ } },
    /** A card asked about this person and got this answer. */
    onLinkSaid(peer: string, yes: boolean) { if (yes) said.add(peer); else said.delete(peer); },
    onStuck(why: ResetHeld) { stuck = why; tell(); },
    onBook(readable: boolean) { bookUnreadable = !readable; tell(); },
    /** Something failed that may have been the book: the next check reads it. */
    doubtBook() { doubt = true; },
    /** After a look. Costs nothing while nothing stands, but for the look over all rows once an hour. Never throws: what can't be asked stays as it was. */
    async check(s: ReportSources, now: number): Promise<void> {
      if (now < recheckAt - REPORT_RECHECK_MS) recheckAt = -Infinity; // the clock went back
      if (now < allRowsAt - REPORT_ALL_ROWS_MS) allRowsAt = -Infinity;
      if (now < saidAt - REPORT_RECHECK_MS) saidAt = -Infinity;
      if (doubt || (now >= recheckAt && (bookUnreadable || s.waiting?.()))) {
        recheckAt = now + REPORT_RECHECK_MS;
        doubt = false;
        bookUnreadable = await s.book().then(() => false, () => true);
      }
      if (s.relink && said.size > 0 && now >= saidAt) {
        saidAt = now + REPORT_RECHECK_MS;
        let ended = false;
        for (const peer of [...said]) {
          try { if (!(await s.relink(peer))) { said.delete(peer); ended = true; } } catch { /* asked again in a minute */ }
        }
        if (ended) { try { changed(); } catch { /* the screen's own fault */ } }
      }
      if (now >= allRowsAt) {
        allRowsAt = now + REPORT_ALL_ROWS_MS;
        try { noAnswers = await s.noAnswers(now); } catch { /* asked again in an hour */ }
      }
      tell();
    },
  };
}
export type RunReports = ReturnType<typeof createRunReports>;
