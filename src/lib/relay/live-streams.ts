// src/lib/relay/live-streams.ts
// The open connections to mailboxes: an unlocked app may hold one (POST /api/relay/live), and the relay tells it "look" some time after a
// letter was stored. A hint only: the app's poll stays, and no letter depends on a frame.
//
// What a frame may say: nothing. There are two fixed texts of one length. "stay" comes at once on opening and then on a random rhythm, so a dead
// line can be noticed; "look" means: poll now. No count, sender, size, type or id.
//
// The wait before "look" is not a detail. Somebody who sees both sides of the relay's line would otherwise see a letter go in and a packet to one
// address milliseconds later, which names the pair. So it is random, drawn anew for every "look" of every connection, and has NO default: without
// RELAY_LIVE_WAIT_MIN_MS and RELAY_LIVE_WAIT_MAX_MS, or with values that can't be meant (seconds written as milliseconds), all of this stays off,
// even with the switch on.
//
// Held in this process's memory only, by mailbox, with a count per network. A connection that ends is forgotten at once, but its place in that count
// comes back a few minutes later: "no room" is said before the proof, so a neighbour on the same network could otherwise see the second it ended.
// Nothing here writes a log line: not the opening, the end or the length.

import { randomInt } from 'node:crypto';
import { mailboxConfig } from './mailbox-config';
import { budgetKeyOf } from './client-ip';
import { isMailboxClaimed } from './claim-registry';

const enc = new TextEncoder();
const LOOK = enc.encode('data: look\n\n');
const STAY = enc.encode('data: stay\n\n');

/** Technical numbers nobody feels: the rhythm of "stay", the longest life, how many connections one mailbox and one address may hold. */
export const LIVE_BEAT_MS = [20_000, 30_000] as const;
export const LIVE_LIFE_MS = [10 * 60_000, 20 * 60_000] as const;
export const LIVE_PER_MAILBOX = 3;
export const LIVE_PER_ADDRESS = 64;
/** The place an ended connection held in its network's count comes back after this long. */
export const LIVE_PLACE_BACK_MS = [60_000, 5 * 60_000] as const;
/** What can be meant as a wait. Not the wait itself: that is chosen in the settings. */
export const LIVE_WAIT_BOUNDS_MS = [1_000, 10 * 60_000] as const;
/** The depositor's answer goes out first; the mailbox's connections are looked up this much later, whether there are any or not. */
export const LIVE_AFTER_DEPOSIT_MS = 300;

interface Live {
  mailboxId: string;
  address: string;
  ctl: ReadableStreamDefaultController<Uint8Array>;
  beat?: NodeJS.Timeout;
  life?: NodeJS.Timeout;
  look?: NodeJS.Timeout;
  ended: boolean;
}
interface LiveState { byMailbox: Map<string, Set<Live>>; byAddress: Map<string, number>; total: number; closing: boolean }

declare global {
  var __relayLive: LiveState | undefined;
}
const state = (): LiveState => (globalThis.__relayLive ??= { byMailbox: new Map(), byAddress: new Map(), total: 0, closing: false });
const between = ([min, max]: readonly [number, number]): number => randomInt(min, max + 1);

/** On only with the switch AND a wait somebody chose. */
export function liveOn(): boolean {
  const c = mailboxConfig();
  return c.liveEnabled && c.liveWaitMinMs >= LIVE_WAIT_BOUNDS_MS[0] && c.liveWaitMaxMs >= c.liveWaitMinMs && c.liveWaitMaxMs <= LIVE_WAIT_BOUNDS_MS[1];
}

/** About the requester and the relay only, never about a mailbox: asked before the mailbox id is read. */
export function liveHasRoom(ip: string): boolean {
  const s = state();
  return !s.closing && s.total < mailboxConfig().liveMax && (s.byAddress.get(budgetKeyOf(ip)) ?? 0) < LIVE_PER_ADDRESS;
}

function end(l: Live): void {
  if (l.ended) return;
  l.ended = true;
  clearTimeout(l.beat);
  clearTimeout(l.life);
  clearTimeout(l.look);
  const s = state();
  const set = s.byMailbox.get(l.mailboxId);
  set?.delete(l);
  if (set?.size === 0) s.byMailbox.delete(l.mailboxId);
  s.total--;
  setTimeout(() => {
    const n = (s.byAddress.get(l.address) ?? 1) - 1;
    if (n > 0) s.byAddress.set(l.address, n); else s.byAddress.delete(l.address);
  }, between(LIVE_PLACE_BACK_MS)).unref();
  try { l.ctl.close(); } catch { /* the reader has gone already */ }
}

/** One frame, or the end: a reader who hasn't taken the last one doesn't get a queue. */
function write(l: Live, frame: Uint8Array): void {
  if (l.ended) return;
  if ((l.ctl.desiredSize ?? 0) <= 0) return end(l);
  try { l.ctl.enqueue(frame); } catch { end(l); }
}

function beat(l: Live): void {
  l.beat = setTimeout(() => { write(l, STAY); if (!l.ended) beat(l); }, between(LIVE_BEAT_MS));
  l.beat.unref();
}

/** Open one for the PROVEN owner of this mailbox. Null = no room after all. */
export function openLive(mailboxId: string, ip: string): ReadableStream<Uint8Array> | null {
  if (!liveHasRoom(ip)) return null;
  const s = state();
  let mine: Live | undefined;
  return new ReadableStream<Uint8Array>({
    start(ctl) {
      const l: Live = (mine = { mailboxId, address: budgetKeyOf(ip), ctl, ended: false });
      const set = s.byMailbox.get(mailboxId) ?? new Set<Live>();
      // The newest wins: a phone that lost its network without saying so leaves old ones behind.
      while (set.size >= LIVE_PER_MAILBOX) end(set.values().next().value as Live);
      set.add(l);
      s.byMailbox.set(mailboxId, set);
      s.byAddress.set(l.address, (s.byAddress.get(l.address) ?? 0) + 1);
      s.total++;
      write(l, STAY);
      beat(l);
      l.life = setTimeout(() => end(l), between(LIVE_LIFE_MS));
      l.life.unref();
    },
    cancel() { if (mine) end(mine); },
  });
}

function wake(mailboxId: string): void {
  const c = mailboxConfig();
  const set = state().byMailbox.get(mailboxId);
  // An unclaimed mailbox reads as empty (queue/route.ts), so a "look" would say what the poll doesn't.
  if (!set || !liveOn() || (c.inviteRequired && !isMailboxClaimed(mailboxId))) return;
  for (const l of set) {
    if (l.look) continue; // letters that come during the wait share its one "look"
    l.look = setTimeout(() => { l.look = undefined; write(l, LOOK); }, between([c.liveWaitMinMs, c.liveWaitMaxMs]));
    l.look.unref();
  }
}

/** After an ACCEPTED deposit. Does the same for every mailbox before the answer goes out, so the sender can't tell whether anybody is there. */
export function liveAfterDeposit(mailboxId: string): void {
  if (!liveOn()) return;
  setTimeout(() => wake(mailboxId), LIVE_AFTER_DEPOSIT_MS).unref();
}

/** The owner's rights changed (a claim): its connections end, the app polls once and comes back. */
export function endLiveOf(mailboxId: string): void {
  for (const l of [...(state().byMailbox.get(mailboxId) ?? [])]) end(l);
}

/** The process is asked to stop: an open answer would hold it until it is killed. No new one after this. */
export function endAllLive(): void {
  const s = state();
  s.closing = true;
  for (const set of [...s.byMailbox.values()]) for (const l of [...set]) end(l);
}

/** Test seams. */
export function liveCount(): { total: number; mailboxes: number; addresses: number } {
  const s = state();
  return { total: s.total, mailboxes: s.byMailbox.size, addresses: s.byAddress.size };
}
export function resetLive(): void {
  endAllLive();
  globalThis.__relayLive = undefined;
}
