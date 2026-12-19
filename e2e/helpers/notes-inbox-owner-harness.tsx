// e2e/helpers/notes-inbox-owner-harness.tsx
// Mounts the REAL NotesInbox in a bare page so a test can switch the identity, lock the notes store and hold reads open, and look at what is on screen on EVERY frame. The notes store is the real one (real IndexedDB, real owner);
// the three reads are controlled by globalThis.__octl (see bundle-notes-owner-harness.mjs). Each owner has its own marker: a notice about a link whose expiry day is Jan 5 (A) or Jan 9 (B), and 2 (A) or 5 (B) messages that could not be opened.
import { flushSync } from 'react-dom';
import { createRoot, type Root } from 'react-dom/client';
import { NotesInbox } from '@/components/notes/NotesInbox';
import { initNotesStore, lockNotesStore, notesStoreOwner } from '@/lib/messaging/store';
import { setCantOpenSDismissedAt as realSetCantOpenSDismissedAt } from '../../src/lib/messaging/dead-letter-store';
import { emitNoteArrival } from '@/lib/notes/note-events';
import { formatNoticeDay } from '@/components/notes/joiner-reply-notice';
import { CANT_OPEN_S } from '@/components/notes/cant-open-notice';
import type { JoinerNoticeRead } from '@/lib/identity/client-store';

const A = 'aa'.repeat(20);
const B = 'bb'.repeat(20);
const DAY: Record<string, number> = { [A]: Date.UTC(2026, 0, 5, 12), [B]: Date.UTC(2026, 0, 9, 12) };
const DEAD: Record<string, number> = { [A]: 2, [B]: 5 };

type Held = { kind: 'notice' | 'dead'; owner: string; release: () => void; fail: () => void };
const octl = {
  holdNotice: new Set<string>(),
  holdDead: new Set<string>(),
  held: [] as Held[],
  calls: { notice: [] as string[], dead: [] as string[] },
  dismissed: [] as string[],
  sWrites: [] as { iso: string; store: string | null }[],
  readNotices(owner: string) {
    this.calls.notice.push(owner);
    // typed as the app's own read result, so a change of its shape fails the type check here instead of showing as a notice that is silently dropped
    const value = (): JoinerNoticeRead => ({ pending: DAY[owner] ? [{ expiresAt: DAY[owner], kind: 'failed' }] : [], expired: 0, expiredSpent: 0, seen: { owner, failed: new Map<string, number>(), spent: new Set<string>(), expired: 0, spentExpired: 0 } });
    if (!this.holdNotice.has(owner)) return Promise.resolve(value());
    return new Promise((res, rej) => this.held.push({ kind: 'notice', owner, release: () => res(value()), fail: () => rej(new Error('store locked mid-read')) }));
  },
  dismiss(owner: string) { this.dismissed.push(owner); return Promise.resolve(0); },
  listDead() {
    const owner = notesStoreOwner() ?? ''; // a read of the OPEN store: whoever it was opened for when the read started
    this.calls.dead.push(owner);
    const rows = Array.from({ length: DEAD[owner] ?? 0 }, (_, i) => ({ envelope_id: `env-${owner.slice(0, 2)}-${i}`, first_seen: '2026-01-02T00:00:00.000Z', reason: 'decrypt-failed', blob_kind: 'note' }));
    if (owner === A) rows.push({ envelope_id: 'env-S-A', first_seen: new Date().toISOString(), reason: 'not-in-book', blob_kind: 'note' }); // the "people not in your contacts" line, which has a Dismiss of its own
    if (!this.holdDead.has(owner)) return Promise.resolve(rows);
    return new Promise((res, rej) => this.held.push({ kind: 'dead', owner, release: () => res(rows), fail: () => rej(new Error('store locked mid-read')) }));
  },
  /** The cant-open Dismiss write: recorded with the store that was open when it was made, then forwarded as the real one. */
  setS(iso: string) {
    this.sWrites.push({ iso, store: notesStoreOwner() });
    return realSetCantOpenSDismissedAt(iso);
  },
};
(globalThis as unknown as { __octl: typeof octl }).__octl = octl;

const el = document.getElementById('root') as HTMLElement;
const frames: string[] = [];
const sample = () => { frames.push(el.innerText); requestAnimationFrame(sample); };
requestAnimationFrame(sample);

const idOf = new Map<string, unknown>();
const identity = (fp: string) => { if (!idOf.has(fp)) idOf.set(fp, { identity: { fingerprint: fp, name: 'Owner', public_key: 'pk' } }); return idOf.get(fp) as never; };
let root: Root | null = null;
const render = (fp: string) => { root ??= createRoot(el); root.render(<NotesInbox identity={identity(fp)} />); };

const api = {
  A, B,
  mount: (fp: string) => render(fp),
  /** Synchronous: when this returns, the new identity is committed (layout effects run), so a frame sampled afterwards can only show what is on screen for it. */
  setIdentity: (fp: string) => flushSync(() => render(fp)),
  /** Open the notes store for `fp` as the app does after a switch. */
  openStoreFor: (fp: string) => initNotesStore('owner-pass-' + fp, fp),
  lock: () => lockNotesStore(),
  /** Both loaders re-read, as on a note arrival. */
  nudge: () => emitNoteArrival({} as never),
  holdFor: (kind: 'notice' | 'dead', fp: string) => (kind === 'notice' ? octl.holdNotice : octl.holdDead).add(fp),
  heldCount: () => octl.held.length,
  clearHolds: () => { octl.holdNotice.clear(); octl.holdDead.clear(); },
  /** Release only the reads that were started for one owner. */
  releaseFor: (fp: string) => { const mine = octl.held.filter((x) => x.owner === fp); octl.held = octl.held.filter((x) => x.owner !== fp); mine.forEach((x) => x.release()); return mine.length; },
  /** Make the reads that were started for one owner FAIL (a store that locked under them throws). */
  failFor: (fp: string) => { const mine = octl.held.filter((x) => x.owner === fp); octl.held = octl.held.filter((x) => x.owner !== fp); mine.forEach((x) => x.fail()); return mine.length; },
  releaseAll: () => { const h = octl.held.splice(0); h.forEach((x) => x.release()); return h.length; },
  /** What each owner's rows say on screen, from the app's own formatter. */
  dayLabel: (fp: string) => formatNoticeDay(DAY[fp]),
  sLabel: () => CANT_OPEN_S,
  sWrites: () => [...octl.sWrites],
  deadLabel: (fp: string) => `${DEAD[fp]} messages couldn't be opened`,
  text: () => el.innerText,
  mark: () => frames.length,
  framesSince: (i: number) => frames.slice(i),
  calls: () => ({ notice: [...octl.calls.notice], dead: [...octl.calls.dead] }),
  storeOwner: () => notesStoreOwner(),
  nextFrames: (n: number) => new Promise<void>((res) => { let k = 0; const f = () => (++k >= n ? res() : requestAnimationFrame(f)); requestAnimationFrame(f); }),
};
declare global { interface Window { __oh: typeof api } }
window.__oh = api;
