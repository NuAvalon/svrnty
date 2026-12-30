// src/lib/sync/inbox-queue.ts
// Letters that were fetched and checked but not yet processed, sealed on this device: the QUEUE between the mailbox and the app. This file is the store's pure half, over injected ports: no storage, no clock,
// no network. DARK: nothing outside tests calls it. The IndexedDB half is getInboxQueue in ../identity/client-store.ts.
//
// WHAT IT IS FOR. A letter may be deleted at the mailbox only when it is safe here. So one page of letters and the "seen" marks of exactly those letters (gate-claim-store.ts) are ONE commit: a mark without its
// letter would make the letter look like a repeat at the next round, get its receipt, and be lost; a letter without its mark could be taken in twice.
//
// THE COMMIT compares, in one transaction, everything the answer rests on, and writes nothing when one of them moved:
//   the salt row and the place of every mark   -> the marks are asked again (takePage)
//   the pass book the letters were checked with -> 'judge-again': a Block or a Remove takes the person's passes out of that row in its own commit, so a page checked before it can't land after it
//   the queue's own state row                   -> read again, with the new numbers and the new totals
//
// ROWS.  `inq_state:<owner>` = the next number, the rows there are, and how much each sender has waiting. `inq:<owner>:<number>` = one page of letters.
//   All are sealed, and the sealing names the owner, the number AND the kind of row, so a row moved to another place does not open. On a locked disk one can read the owner, how many rows there are, their numbers
//   and, from the padded length, a rough size; never a sender, how many senders, or a kind.
// A NUMBER IS NEVER USED TWICE, not after the queue has run empty either: "nothing up to number N" must stay true. So the state row stays, and rows without a state row are a fault, not an empty queue.

import type { GateClaimStore, PageAnswer, PageLetter, PageMark, ClaimSaltToken } from './gate-claim-store';

export const QUEUE_OWNER_PATTERN = /^[0-9a-f]{64}$/;
/** The lengths a page is filled up to, in bytes before sealing. The relay hands out at most 1 MiB of envelopes a page, and a letter's body in base64 is no longer than the envelope it came in. */
export const QUEUE_PAGE_SIZES: readonly number[] = [16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024, 1280 * 1024];
/** The same for the state row, which grows with the number of senders: some 200 of them fit into the first size. Above the last one it is filled up to whole multiples of that. */
export const QUEUE_STATE_SIZES: readonly number[] = [16 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024];
export const QUEUE_MAX_ATTEMPTS = 5;
const NUMBER_DIGITS = 16;
const ID_MAX_CHARS = 512;

export type QueueRowKind = 'page';

/** One letter as the outer check left it. */
export interface QueuedLetter {
  /** The applied-envelope id: relay, mailbox, relay envelope id, hash. */
  env: string;
  /** The person whose pass let it in, by the pass book. */
  who: string;
  /** The id of that pass: which set the letter came under is said when it is processed. */
  passId: string;
  /** When it was fetched, in ms by this device's clock. */
  at: number;
  /** What the check let through, without the gate's own frame. */
  body: Uint8Array;
}

/** A letter on its way in: with what its mark is made from. */
export interface ArrivingLetter extends QueuedLetter {
  nonce: Uint8Array;
  keepUntilEpoch: number;
}

/**
 * How much may wait: the whole queue (bytes = its pages before sealing, filled up) and one sender (bytes = their letters). No defaults on purpose: whoever calls must say the numbers.
 * WHATEVER THE NUMBERS ARE, neither can stop the mailbox for good: an EMPTY queue always takes one page, and a sender with NOTHING waiting always gets one letter in. A page is bounded by QUEUE_PAGE_SIZES.
 */
export interface QueueLimits {
  letters: number;
  bytes: number;
  shareLetters: number;
  shareBytes: number;
}

/** 'saved' and 'repeat' may be deleted at the mailbox. All others stay there: 'share' = this sender has their share waiting, 'no-room' = the row is full, the rest as in the mark store. */
export type LetterAnswer = 'saved' | 'repeat' | 'busy' | 'pass-full' | 'store-full' | 'share' | 'no-room';

export type AppendResult =
  | { end: 'done'; answers: LetterAnswer[]; number: number | null /* null = no letter was saved, so there is no row */ }
  /** No further page. Nothing was written and no letter may be deleted at the mailbox. */
  | { end: 'full'; why: 'ceiling' | 'disk' }
  /** The pass book moved after the letters were checked. Nothing was written: check them again. */
  | { end: 'judge-again' };

export interface QueueRowInfo {
  number: number;
  kind: QueueRowKind;
  letters: number;
  bytes: number;
}

export interface QueueState {
  next: number;
  rows: QueueRowInfo[];
  /** Sender, letters, bytes. A list, never an object: a sender's id is not a property name. */
  by: Array<[string, number, number]>;
}

/** The queue can't say what it holds: its state row is damaged, or it is gone while rows are there. Nothing is decided and nothing is deleted on it. */
export class InboxQueueUnreadable extends Error {
  constructor(message = 'the queue on this device is unreadable') {
    super(message);
    this.name = 'InboxQueueUnreadable';
  }
}

export interface QueueCommit {
  salt: ClaimSaltToken;
  marks: readonly PageMark[];
  /** The pass book row the letters were checked with, exactly as it was read (null = there was none). */
  book: unknown | null;
  state: { was: unknown | null; sealed: unknown };
  row: { key: string; sealed: unknown };
}

export interface QueuePorts {
  owner: string;
  /** The state row as stored (the compare token), and what it holds: null when it does not open. The whole answer is null when there is no row. THROWS when locked or on an engine fault. */
  readState(key: string): Promise<{ raw: unknown; value: unknown | null } | null>;
  readRow(key: string, sealedAs: string): Promise<{ raw: unknown; value: unknown | null } | null>;
  /** How many rows there are under the prefix. */
  count(prefix: string): Promise<number>;
  seal(key: string, sealedAs: string, value: unknown): Promise<unknown>;
  /** ONE transaction, on disk before it answers. 'disk-full' = there was no room, and nothing was written. A list = these places had moved, and nothing was written. */
  commit(c: QueueCommit): Promise<'ok' | 'disk-full' | ReadonlyArray<'salt' | 'mark' | 'book' | 'state' | 'row'>>;
}

export interface AppendArgs {
  letters: readonly ArrivingLetter[];
  nowEpoch: number;
  /** The pass book row, read BEFORE the letters were checked against it (passBookForPage). */
  book: unknown | null;
  limits: QueueLimits;
}

export interface InboxQueue {
  /** Save one page and mark its letters as seen, together or not at all. Throws on a fault (locked, unreadable, a stale salt): then nothing was written and no letter may be deleted at the mailbox. */
  append(a: AppendArgs): Promise<AppendResult>;
  /** What is there now. An empty queue that was never used answers next: 1. */
  state(): Promise<QueueState>;
  /** The letters of one page, or null when there is no such row. */
  page(number: number): Promise<QueuedLetter[] | null>;
}

const isWhole = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
const isCount = (n: unknown): n is number => isWhole(n) && n > 0;
const fields = (x: unknown, names: readonly string[]): Record<string, unknown> | null => {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  return Object.keys(r).length === names.length && names.every((n) => Object.hasOwn(r, n)) ? r : null;
};

function checkedOwner(owner: string): string {
  if (typeof owner !== 'string' || !QUEUE_OWNER_PATTERN.test(owner)) throw new Error('the queue owner must be a canonical 64-character lower-case hex fingerprint');
  return owner;
}
export const queueStateKey = (owner: string): string => `inq_state:${checkedOwner(owner)}`;
export const queueRowPrefix = (owner: string): string => `inq:${checkedOwner(owner)}:`;
export function queueRowKey(owner: string, number: number): string {
  if (!isCount(number)) throw new Error('a queue number is a whole number from 1');
  return `${queueRowPrefix(owner)}${String(number).padStart(NUMBER_DIGITS, '0')}`;
}
/** What a row is sealed as. The owner is bound beside it by the sealer. */
export const queueSealedAs = (kind: QueueRowKind | 'state', number: number): string => `inbox-queue:v1:${kind}:${number}`;

/** The strict reader of the state: exact fields, rows in rising order below `next`, each sender once, and totals that agree. Anything else is null. */
export function parseQueueState(x: unknown): QueueState | null {
  const r = fields(x, ['next', 'rows', 'by']);
  if (!r || !isCount(r.next) || !Array.isArray(r.rows) || !Array.isArray(r.by)) return null;
  const rows: QueueRowInfo[] = [];
  let last = 0;
  for (const e of r.rows as unknown[]) {
    const q = fields(e, ['number', 'kind', 'letters', 'bytes']);
    if (!q || !isCount(q.number) || q.number <= last || q.number >= r.next || q.kind !== 'page' || !isCount(q.letters) || !isCount(q.bytes)) return null;
    last = q.number;
    rows.push({ number: q.number, kind: q.kind, letters: q.letters, bytes: q.bytes });
  }
  const by: Array<[string, number, number]> = [];
  const seen = new Set<string>();
  for (const e of r.by as unknown[]) {
    if (!Array.isArray(e) || e.length !== 3 || typeof e[0] !== 'string' || !QUEUE_OWNER_PATTERN.test(e[0]) || seen.has(e[0]) || !isCount(e[1]) || !isWhole(e[2])) return null;
    seen.add(e[0]);
    by.push([e[0], e[1], e[2]]);
  }
  if (rows.reduce((n, q) => n + q.letters, 0) !== by.reduce((n, e) => n + e[1], 0)) return null;
  return { next: r.next, rows, by };
}

function toB64(b: Uint8Array): string {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
const fromB64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** The state as it is sealed: filled up, so that its length doesn't tell how many people wrote. */
export function filledState(state: QueueState): { state: QueueState; pad: string } {
  const plain = sizeOf({ state, pad: '' });
  const last = QUEUE_STATE_SIZES[QUEUE_STATE_SIZES.length - 1];
  const full = QUEUE_STATE_SIZES.find((n) => n >= plain) ?? Math.ceil(plain / last) * last;
  return { state, pad: 'x'.repeat(full - plain) };
}

type StoredLetter = { env: string; who: string; passId: string; at: number; body: string };
const utf8 = new TextEncoder();
const sizeOf = (x: unknown): number => utf8.encode(JSON.stringify(x)).length;
const EMPTY_PAGE = sizeOf({ letters: [], pad: '' });

function parsePage(x: unknown): QueuedLetter[] | null {
  const r = fields(x, ['letters', 'pad']);
  if (!r || !Array.isArray(r.letters) || r.letters.length === 0 || typeof r.pad !== 'string') return null;
  const out: QueuedLetter[] = [];
  for (const e of r.letters as unknown[]) {
    const l = fields(e, ['env', 'who', 'passId', 'at', 'body']);
    if (!l || typeof l.env !== 'string' || l.env.length === 0 || typeof l.who !== 'string' || !QUEUE_OWNER_PATTERN.test(l.who) || typeof l.passId !== 'string' || !/^[0-9a-f]{32}$/.test(l.passId) || !isWhole(l.at) || typeof l.body !== 'string') return null;
    try {
      out.push({ env: l.env, who: l.who, passId: l.passId, at: l.at, body: fromB64(l.body) });
    } catch {
      return null;
    }
  }
  return out;
}

const passBytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (x) => parseInt(x, 16));

function checkArgs(a: AppendArgs): void {
  if (!a || !Array.isArray(a.letters)) throw new Error('the queue needs the letters of a page');
  if (a.book === undefined) throw new Error('the queue needs the pass book row the letters were checked with');
  const l = a.limits;
  if (!l || ![l.letters, l.bytes, l.shareLetters, l.shareBytes].every(isCount)) throw new Error('the queue needs its four limits, each a whole number from 1');
  for (const x of a.letters) {
    if (typeof x.env !== 'string' || x.env.length === 0 || x.env.length > ID_MAX_CHARS) throw new Error('a letter needs the identity of its envelope');
    if (typeof x.who !== 'string' || !QUEUE_OWNER_PATTERN.test(x.who)) throw new Error('a letter needs its sender, as the pass book names them');
    if (typeof x.passId !== 'string' || !/^[0-9a-f]{32}$/.test(x.passId)) throw new Error('a letter needs the id of its pass');
    if (!isWhole(x.at)) throw new Error('a letter needs the time it was fetched');
    if (!(x.body instanceof Uint8Array)) throw new Error('a letter needs its body');
  }
}

export function createInboxQueue(ports: QueuePorts, claims: Pick<GateClaimStore, 'takePage'>): InboxQueue {
  const owner = checkedOwner(ports.owner);
  const stateKey = queueStateKey(owner);
  const prefix = queueRowPrefix(owner);

  async function readState(): Promise<{ raw: unknown | null; state: QueueState }> {
    const held = await ports.readState(stateKey);
    if (held) {
      const filled = fields(held.value, ['state', 'pad']);
      const state = filled && typeof filled.pad === 'string' ? parseQueueState(filled.state) : null;
      if (!state) throw new InboxQueueUnreadable();
      return { raw: held.raw, state };
    }
    // Rows without a state row: the numbers would start again below an end mark. (Another tab may have written its first page between the two reads: then the commit loses on the state row, and it is read again.)
    if ((await ports.count(prefix)) > 0 && (await ports.readState(stateKey)) === null) throw new InboxQueueUnreadable('the queue has rows and no state');
    return { raw: null, state: { next: 1, rows: [], by: [] } };
  }

  return {
    async append(a) {
      checkArgs(a);
      if (a.letters.length === 0) return { end: 'done', answers: [], number: null };
      const stored: StoredLetter[] = a.letters.map((l) => ({ env: l.env, who: l.who, passId: l.passId, at: l.at, body: toB64(l.body) }));
      const sizes = stored.map((l) => sizeOf(l) + 1); // and its comma
      const largest = QUEUE_PAGE_SIZES[QUEUE_PAGE_SIZES.length - 1];
      const stopped: { as: AppendResult | null } = { as: null };
      let number: number | null = null;
      const why = new Map<number, 'share' | 'no-room'>();

      const asked: PageLetter[] = a.letters.map((l) => ({ passId: passBytes(l.passId), nonce: l.nonce, env: l.env, keepUntilEpoch: l.keepUntilEpoch }));
      const answers = await claims.takePage({
        letters: asked,
        nowEpoch: a.nowEpoch,
        write: async (free, mark, salt) => {
          for (let attempt = 0; attempt < QUEUE_MAX_ATTEMPTS; attempt++) {
            const { raw, state } = await readState();
            // The share is asked BEFORE any mark is made: a letter that stays at the mailbox must never look like a repeat later.
            why.clear();
            const by = new Map(state.by.map(([who, letters, bytes]) => [who, { letters, bytes }]));
            const kept: number[] = [];
            let length = EMPTY_PAGE;
            for (const i of free) {
              const mine = by.get(stored[i].who) ?? { letters: 0, bytes: 0 };
              if (mine.letters > 0 && (mine.letters + 1 > a.limits.shareLetters || mine.bytes + sizes[i] > a.limits.shareBytes)) { why.set(i, 'share'); continue; }
              if (length + sizes[i] > largest) { why.set(i, 'no-room'); continue; }
              by.set(stored[i].who, { letters: mine.letters + 1, bytes: mine.bytes + sizes[i] });
              length += sizes[i];
              kept.push(i);
            }
            number = null;
            if (kept.length === 0) return { end: 'ok', kept };
            const page = { letters: kept.map((i) => stored[i]), pad: '' };
            const plain = sizeOf(page);
            const bytes = QUEUE_PAGE_SIZES.find((n) => n >= plain)!; // plain <= length <= largest
            const waiting = state.rows.reduce((n, r) => ({ letters: n.letters + r.letters, bytes: n.bytes + r.bytes }), { letters: 0, bytes: 0 });
            if (state.rows.length > 0 && (waiting.letters + kept.length > a.limits.letters || waiting.bytes + bytes > a.limits.bytes)) {
              stopped.as = { end: 'full', why: 'ceiling' };
              return { end: 'stop' };
            }
            page.pad = 'x'.repeat(bytes - plain);
            const n = state.next;
            const next: QueueState = { next: n + 1, rows: [...state.rows, { number: n, kind: 'page', letters: kept.length, bytes }], by: [...by].map(([who, v]) => [who, v.letters, v.bytes]) };
            const key = queueRowKey(owner, n);
            // Everything is sealed before the transaction opens: one that waited for a seal would commit by itself and split the check from the write.
            const [marks, sealedRow, sealedState] = await Promise.all([mark(kept), ports.seal(key, queueSealedAs('page', n), page), ports.seal(stateKey, queueSealedAs('state', 0), filledState(next))]);
            const done = await ports.commit({ salt, marks, book: a.book, state: { was: raw, sealed: sealedState }, row: { key, sealed: sealedRow } });
            if (done === 'ok') {
              number = n;
              return { end: 'ok', kept };
            }
            if (done === 'disk-full') {
              stopped.as = { end: 'full', why: 'disk' };
              return { end: 'stop' };
            }
            if (done.includes('book')) {
              stopped.as = { end: 'judge-again' };
              return { end: 'stop' };
            }
            if (done.includes('salt')) return { end: 'salt' };
            if (done.includes('mark')) return { end: 'mark' };
            if (done.includes('row') && !done.includes('state')) throw new InboxQueueUnreadable('a queue number is already taken');
          }
          throw new Error('the queue kept changing under the page');
        },
      });
      if (answers === null) return stopped.as!; // the only stops are the three above
      return { end: 'done', answers: answers.map((x: PageAnswer, i): LetterAnswer => (x === 'taken' ? 'saved' : x === 'left' ? why.get(i)! : x)), number };
    },

    async state() {
      return (await readState()).state;
    },

    async page(number) {
      const held = await ports.readRow(queueRowKey(owner, number), queueSealedAs('page', number));
      if (!held) return null;
      const letters = parsePage(held.value);
      if (!letters) throw new InboxQueueUnreadable('a queue row is unreadable');
      return letters;
    },
  };
}
