// Outbound only. The caller owns route planning and envelope sealing.
import { isMailboxIdV2 } from '../relay/mailbox-auth-v2';
import type { CarrierTransport } from './update-carrier';

type Cell = Parameters<CarrierTransport['depositBatch']>[0][number];
type Route = { route: 'v2' | 'v1' | 'hold' | 'blocked'; mailboxId?: string };
type Reply = Awaited<ReturnType<CarrierTransport['depositBatch']>>[number] & { deferred?: true; neverLeft?: true };
type Reason = 'v1' | 'hold' | 'blocked' | 'invalid-id' | 'route-error' | 'latched' | 'latch-error'
  | 'seal-error' | 'network' | 'timeout' | 'refused' | 'busy' | 'deferred' | 'budget' | 'dependency-error' | 'withdrawn' | 'too-large';
type Sent = Pick<Reply, 'mailboxAck' | 'holdUntil' | 'deferred'>;

/** A letter that was sealed and addressed while its contact still existed. The transport can only wrap it afresh and post it. */
export interface PreparedLetter {
  mailboxId: string;
  /**
   * The serialized mailbox envelope around the stored letter, made anew each time it is asked: once per call, as a cell is sealed. The
   * same text in two calls would tell the relay that this is a last letter, because an ordinary one never looks the same in two calls.
   */
  wrap(): Promise<string>;
  /** Whether the letter is still stored and may leave. Asked right before every request; only `true` lets it go. */
  isWaiting(): Promise<boolean>;
}

export interface CarrierTransportDeps {
  routeFor(peer: string): Route | Promise<Route>;
  isLatched(peer: string): Promise<boolean>;
  /** UTF-8 bytes of the serialized mailbox envelope, as returned in string form by the note sender. */
  sealForBox(cell: Cell, mailboxId: string): Uint8Array | Promise<Uint8Array>;
  fetch(url: string, options: RequestInit): Promise<{ status: number }>;
  relayBase: string;
  now(): number;
  count(reason: Reason): void;
  /** What the relay stores for a cell of this sealed length; handed to the carrier as the transport's storedSize. */
  storedSize(sealedLength: number): number;
  maxPerWindow: number;
  /** The largest sealed length that counts as SMALL (an update or a letter). A longer cell is bulk. */
  smallSealedMax: number;
  /** The largest request body a small cell can make, as posted. */
  smallBodyMaxBytes: number;
  /** How many small cells every window keeps room for: a bulk cell leaves only if that many requests and small bodies still fit after it. At least 1. No default. */
  smallReserveCells: number;
  /** The relay's second limit per window: the bytes of the request bodies as posted. A body larger than this is never sent ('too-large'). No default. */
  maxBytesPerWindow: number;
  windowMs: number;
  postTimeoutMs: number;
  callBudgetMs: number;
  /** How long a mailbox rests after a refusal, and the longest it rests after answers of "busy" (429). */
  restMs: number;
  holdMs: number;
}

// Only the head of each mailbox is eligible. Comparing all cells by size would
// let a short follow-up jump ahead of a longer cell to the same address.
// Boxes whose last answer was "busy" go last: two of them in a row stop the window, so in front they could keep everybody else waiting.
// `ranked`: then the caller's rank (lower first); a mailbox counts by the best rank still in its queue, since what lies before that cell must leave first.
// That order only picks WHO gets the room (depositBatch). Nothing leaves in it while room is left for all that were picked.
function* inOrder(queues: Map<string, number[]>, cells: Cell[], busy: Map<string, number>, ranked: boolean) {
  const heads = Array.from(queues, ([box, indices]) => {
    const best: number[] = [];
    for (let i = indices.length - 1; i >= 0; i--) best[i] = Math.min(cells[indices[i]].rank ?? 1, best[i + 1] ?? Infinity);
    return { box, indices, next: 0, best };
  });
  const size = (q: typeof heads[number]) => cells[q.indices[q.next]].sealed.length;
  while (heads.length) {
    let best = 0;
    for (let i = 1; i < heads.length; i++) {
      const a = heads[i], b = heads[best];
      const later = Number(busy.has(a.box)) - Number(busy.has(b.box)) || (ranked ? a.best[a.next] - b.best[b.next] : 0);
      if (later < 0 || (later === 0 && (size(a) < size(b) || (size(a) === size(b) && a.box < b.box)))) best = i;
    }
    const q = heads[best];
    yield { box: q.box, index: q.indices[q.next++] };
    if (q.next === q.indices.length) heads.splice(best, 1);
  }
}

/** What a posted body has on top of the stored size: the mailbox id, the JSON around it and the escaped quotes. Only for planning; send() counts the real body. */
const BODY_EXTRA_BYTES = 256;

/**
 * What was sent in the current minute. The relay counts per network address, not per transport: whoever builds a second transport in one page (a lock and an unlock,
 * another identity) hands the same window on, or the two together send more than the relay takes. Counts and a time only, no address. A reload starts a new one.
 */
export interface SendingWindow {
  windowEnd: number;
  used: number;
  usedBytes: number;
  /** Two mailboxes in a row answered "busy": nothing more in this window. */
  stopped: boolean;
}
export const newSendingWindow = (): SendingWindow => ({ windowEnd: -Infinity, used: 0, usedBytes: 0, stopped: false });

export function createCarrierTransport(deps: CarrierTransportDeps, w: SendingWindow = newSendingWindow()) {
  // A reserve that can't be kept would hold every bulk cell for ever, or none: refused here, at the start.
  const whole = (n: number, min: number) => Number.isInteger(n) && n >= min;
  if (!whole(deps.smallReserveCells, 1) || !whole(deps.smallBodyMaxBytes, 1) || !whole(deps.smallSealedMax, 0)) throw new Error('the small-cell reserve needs whole numbers');
  if (deps.maxPerWindow <= deps.smallReserveCells) throw new Error('the request limit cannot hold a bulk cell and the reserve');
  if (deps.maxBytesPerWindow <= deps.smallReserveCells * deps.smallBodyMaxBytes) throw new Error('the byte limit cannot hold a bulk cell and the reserve');
  const expired = Symbol();
  const resting = new Map<string, number>();
  /** How often in a row a mailbox answered "busy". */
  const busy = new Map<string, number>();
  let previous429: string | undefined;

  function full(now: number) {
    return now < w.windowEnd && (w.stopped || w.used >= deps.maxPerWindow);
  }

  // The one room question, asked by send() before each request and by depositBatch before a large cell is sealed:
  // no room now for a body of `size` bytes with room for `keepCells` small cells kept after it.
  function noRoom(now: number, size: number, keepCells: number) {
    return full(now) || (now < w.windowEnd && (w.used + 1 + keepCells > deps.maxPerWindow || w.usedBytes + size + keepCells * deps.smallBodyMaxBytes > deps.maxBytesPerWindow));
  }

  // The shortest large cell send() held for lack of room, and the window it was held in. Room only shrinks inside a window,
  // so while that window is the current one a large cell of that length or longer is put off unsealed. Tied to the window
  // itself, not to a time: a clock set back ends the window, and the memory with it.
  let heldLarge: { windowEnd: number; length: number } | undefined;
  function heldBefore(length: number) {
    return heldLarge !== undefined && heldLarge.windowEnd === w.windowEnd && length >= heldLarge.length;
  }

  function count(reason: Reason) {
    try {
      void Promise.resolve(deps.count(reason)).catch(() => {});
    } catch { /* Diagnostics cannot affect delivery. */ }
  }

  // A fetch implementation may ignore abort. Race both deadlines as well as
  // signalling cancellation, and leave late rejections handled by the race.
  async function post(body: string, remaining: number, budget: Promise<never>) {
    const controller = new AbortController();
    let timeout: ReturnType<typeof setTimeout> | undefined;
    try {
      const limit = new Promise<never>((_, reject) => {
        timeout = setTimeout(() => {
          controller.abort();
          reject(expired);
        }, Math.min(deps.postTimeoutMs, remaining));
      });
      const posted = deps.fetch(`${deps.relayBase}/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        signal: controller.signal,
      });
      return (await Promise.race([posted, limit, budget])).status;
    } catch (error) {
      if (controller.signal.aborted) return 'timeout' as const;
      if (error !== expired) return 'network' as const;
      controller.abort();
      throw error;
    } finally {
      clearTimeout(timeout);
    }
  }

  // One call: its time limit, and the clock repair every call starts with.
  function openCall() {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const start = deps.now();
    const deadline = start + deps.callBudgetMs;
    // No window or rest can end further ahead than its own length. One that does was set before the clock went back, and would hold everything for as long as the clock jumped.
    if (w.windowEnd > start + deps.windowMs) w.windowEnd = -Infinity;
    for (const [box, until] of resting) if (until <= start || until > start + deps.restMs) resting.delete(box);
    const budget = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(expired), deps.callBudgetMs);
    });
    return {
      deadline,
      budget,
      time() {
        const now = deps.now();
        if (now >= deadline) throw expired;
        return now;
      },
      close: () => clearTimeout(timer),
    };
  }
  type Call = ReturnType<typeof openCall>;

  // The one way a request leaves, for both doors: one window, one request shape, one reading of the answers.
  // `allowed` is asked right before each request. `charged` runs once a request is about to leave.
  // `small`: a small cell may use the whole window; a bulk cell leaves only if the reserve still fits after it.
  async function send(box: string, body: string, allowed: () => Promise<boolean>, call: Call, charged: () => void, small: boolean, sealedLength = 0): Promise<Sent> {
    for (const repeat of [false, true]) {
      if (!(await allowed())) break;
      // Check and charge synchronously with fetch, including on a retry.
      const at = call.time();
      const rest = resting.get(box) ?? at;
      const size = new TextEncoder().encode(body).length;
      const keepCells = small ? 0 : deps.smallReserveCells;
      const keepBytes = keepCells * deps.smallBodyMaxBytes;
      // Larger than a whole window (less the reserve, for bulk): putting it off would put it off for ever, so it is not sent, and said so.
      if (size + keepBytes > deps.maxBytesPerWindow) {
        count('too-large');
        return { mailboxAck: false };
      }
      const roomless = noRoom(at, size, keepCells);
      if (roomless || at < rest) {
        if (repeat) break;
        if (roomless && !small && !full(at)) {
          heldLarge = heldLarge?.windowEnd === w.windowEnd ? { windowEnd: w.windowEnd, length: Math.min(heldLarge.length, sealedLength) } : { windowEnd: w.windowEnd, length: sealedLength };
        }
        count('deferred');
        return { mailboxAck: false, deferred: true, holdUntil: roomless ? w.windowEnd : rest };
      }
      if (at >= w.windowEnd) {
        w.windowEnd = at + deps.windowMs;
        w.used = 0;
        w.usedBytes = 0;
        w.stopped = false;
        previous429 = undefined;
      }
      const chargedWindow = w.windowEnd;
      w.used++;
      w.usedBytes += size; // counted as it leaves: the relay counts a request that fails or times out too
      charged();
      const status = await post(body, call.deadline - at, call.budget);
      if (status === 'network' || status === 'timeout') {
        if (w.windowEnd === chargedWindow) previous429 = undefined;
        count(status);
        if (status === 'network' && !repeat && !full(call.time())) continue;
        break;
      }

      const answered = deps.now();
      if (w.windowEnd === chargedWindow) {
        if (status === 429 && previous429 && previous429 !== box) w.stopped = true;
        previous429 = status === 429 ? box : undefined;
      }
      if (status === 200) {
        busy.delete(box);
        return { mailboxAck: true, holdUntil: answered + deps.holdMs };
      }
      if (status === 429) {
        // Not a refusal of this cell: the relay counts requests per network, or the mailbox is full. Asked again after one window, then after twice as long each time.
        const times = (busy.get(box) ?? 0) + 1;
        busy.set(box, times);
        const holdUntil = answered + Math.min(deps.windowMs * 2 ** Math.min(times - 1, 10), deps.restMs);
        resting.set(box, holdUntil);
        count('busy');
        return { mailboxAck: false, deferred: true, holdUntil };
      }
      busy.delete(box);
      const holdUntil = answered + deps.restMs;
      resting.set(box, holdUntil);
      count('refused');
      return { mailboxAck: false, holdUntil };
    }
    return { mailboxAck: false };
  }

  async function depositBatch(cells: Cell[]): Promise<Reply[]> {
    const replies: Reply[] = cells.map(({ peer }) => ({ peer, mailboxAck: false }));
    const pending = new Set(cells.keys());
    const failed = new Set<string>();
    /** Cells for which a request went out in this call, whatever became of it. */
    const left = new Set<number>();
    let call: Call | undefined;

    function defer(index: number, holdUntil: number) {
      pending.delete(index);
      replies[index].deferred = true;
      replies[index].holdUntil = holdUntil;
      count('deferred');
    }

    try {
      call = openCall();
      const { time, budget } = call;
      const queues = new Map<string, number[]>();
      for (const [index, cell] of cells.entries()) {
        if (full(time())) {
          defer(index, w.windowEnd);
          continue;
        }
        try {
          const { route, mailboxId } = await Promise.race([deps.routeFor(cell.peer), budget]);
          if (route !== 'v2') {
            count(route === 'v1' || route === 'hold' || route === 'blocked' ? route : 'route-error');
          } else if (!isMailboxIdV2(mailboxId)) {
            count('invalid-id');
          } else {
            const queue = queues.get(mailboxId) ?? [];
            queue.push(index);
            queues.set(mailboxId, queue);
            continue;
          }
        } catch (error) {
          if (error === expired) throw error;
          count('route-error');
        }
        pending.delete(index);
      }

      async function allowed(peer: string) {
        try {
          if ((await Promise.race([deps.isLatched(peer), budget])) === false) return true;
          count('latched');
        } catch (error) {
          if (error === expired) throw error;
          count('latch-error');
        }
        return false;
      }

      // By rank: the cells that all fit into the room there is now, a large one only with the reserve after it, as send() asks.
      function chosen(open: Map<string, number[]>) {
        const fresh = time() >= w.windowEnd;
        let used = fresh ? 0 : w.used;
        let bytes = fresh ? 0 : w.usedBytes;
        let keep = 0;
        const fit = new Map<string, number[]>();
        for (const { box, index } of inOrder(open, cells, busy, true)) {
          const length = cells[index].sealed.length;
          if (length > deps.smallSealedMax) keep = deps.smallReserveCells;
          let size = length;
          try {
            size = Math.max(size, deps.storedSize(length) || 0);
          } catch { /* no size: its own length */ }
          used++;
          bytes += size + BODY_EXTRA_BYTES;
          if (used + keep > deps.maxPerWindow || bytes + keep * deps.smallBodyMaxBytes > deps.maxBytesPerWindow) break;
          fit.set(box, [...(fit.get(box) ?? []), index]);
        }
        return fit;
      }

      // The relay sees the order of the posts. So the rank only says who gets the room, and those leave in the order without ranks: nobody
      // can read from it which letter ends a contact or which are line letters. Chosen anew when the room isn't what was planned (a second
      // try took a place, or a new window began), and when the chosen ones are through.
      function* turns() {
        const open = new Map(Array.from(queues, ([box, indices]) => [box, [...indices]]));
        while (open.size > 0) {
          const fit = chosen(open);
          const end = w.windowEnd;
          let planned = w.used;
          for (const turn of inOrder(fit.size > 0 ? fit : open, cells, busy, fit.size === 0)) {
            const rest = open.get(turn.box)!.slice(1);
            if (rest.length > 0) open.set(turn.box, rest);
            else open.delete(turn.box);
            yield turn;
            planned++;
            if (fit.size === 0 || w.windowEnd !== end || w.used > planned) break;
          }
        }
      }

      for (const { box, index } of turns()) {
        const cell = cells[index];
        const reply = replies[index];
        const now = time();
        if (full(now)) {
          for (const i of pending) defer(i, w.windowEnd);
          break;
        }
        const until = resting.get(box);
        if (failed.has(box) || (until !== undefined && now < until)) {
          defer(index, until ?? now);
          continue;
        }
        // Unless accepted, the head prevents any later cell overtaking it.
        failed.add(box);
        if (!(await allowed(cell.peer))) {
          pending.delete(index);
          continue;
        }
        // A large cell that can't fit is put off before it is sealed: a seal costs the phone time. storedSize is a lower bound of
        // the posted body (which adds the mailbox id and the JSON) while a real seal is never shorter than its class, as today; if
        // one were shorter, a large cell could be put off although it would just have fitted. No answer from it, no early question.
        const large = cell.sealed.length > deps.smallSealedMax;
        if (large) {
          const at = time();
          let lower: number | undefined;
          try {
            const n = deps.storedSize(cell.sealed.length);
            if (Number.isInteger(n) && n >= 0) lower = n;
          } catch { /* no early answer */ }
          if (lower !== undefined && at < w.windowEnd && (heldBefore(cell.sealed.length) || noRoom(at, lower, deps.smallReserveCells))) {
            defer(index, w.windowEnd);
            continue;
          }
        }
        let body: string;
        try {
          const bytes = await Promise.race([deps.sealForBox(cell, box), budget]);
          const blob = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
          body = JSON.stringify({ mailbox_id: box, blob });
        } catch (error) {
          if (error === expired) throw error;
          pending.delete(index);
          count('seal-error');
          continue;
        }

        const sent = await send(box, body, () => allowed(cell.peer), call, () => { pending.delete(index); left.add(index); }, !large, cell.sealed.length);
        pending.delete(index);
        Object.assign(reply, sent);
        if (sent.mailboxAck) failed.delete(box);
      }
    } catch (error) {
      if (error === expired) {
        count('budget');
        for (const i of pending) defer(i, Math.max(w.windowEnd, call?.deadline ?? 0));
      } else count('dependency-error');
    } finally {
      call?.close();
    }
    replies.forEach((reply, index) => { if (!left.has(index)) reply.neverLeft = true; });
    return replies;
  }

  /**
   * The second door, for the last letter to somebody who was removed: that contact's keys and address are gone by then, so depositBatch
   * can't seal or address anything for them, and refuses them. This one takes letters that bring their own address and wrap. It has no way to
   * seal, plan or address.
   */
  async function depositPrepared(letters: PreparedLetter[]): Promise<Sent[]> {
    const replies = letters.map((): Sent => ({ mailboxAck: false }));
    const pending = new Set(letters.keys());
    let call: Call | undefined;

    function defer(index: number, holdUntil: number) {
      pending.delete(index);
      replies[index] = { mailboxAck: false, deferred: true, holdUntil };
      count('deferred');
    }

    try {
      call = openCall();
      const { time, budget } = call;
      const failed = new Set<string>();
      const last = (i: number) => Number(busy.has(letters[i].mailboxId));
      for (const index of Array.from(letters.keys()).sort((a, b) => last(a) - last(b))) {
        const box = letters[index].mailboxId;
        if (!isMailboxIdV2(box)) {
          pending.delete(index);
          count('invalid-id');
          continue;
        }
        const now = time();
        const until = resting.get(box);
        if (full(now) || failed.has(box) || (until !== undefined && now < until)) {
          defer(index, full(now) ? w.windowEnd : until ?? now);
          continue;
        }
        failed.add(box);
        const allowed = async () => {
          try {
            if ((await Promise.race([letters[index].isWaiting(), budget])) === true) return true;
          } catch (error) {
            if (error === expired) throw error;
          }
          count('withdrawn');
          return false;
        };
        if (!(await allowed())) {
          pending.delete(index);
          continue;
        }
        let body: string;
        try {
          const blob: unknown = await Promise.race([letters[index].wrap(), budget]);
          if (typeof blob !== 'string' || !blob) throw new Error('no envelope');
          body = JSON.stringify({ mailbox_id: box, blob });
        } catch (error) {
          if (error === expired) throw error;
          pending.delete(index);
          count('seal-error');
          continue;
        }
        const sent = await send(box, body, allowed, call, () => pending.delete(index), true); // a last letter counts as small
        pending.delete(index);
        replies[index] = sent;
        if (sent.mailboxAck) failed.delete(box);
      }
    } catch (error) {
      if (error === expired) {
        count('budget');
        for (const i of pending) defer(i, Math.max(w.windowEnd, call?.deadline ?? 0));
      } else count('dependency-error');
    } finally {
      call?.close();
    }
    return replies;
  }

  const carrier = { depositBatch, storedSize: (n: number) => deps.storedSize(n) } satisfies CarrierTransport;
  return { ...carrier, depositPrepared };
}
