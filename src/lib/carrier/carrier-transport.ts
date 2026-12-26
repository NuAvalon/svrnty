// Outbound only. The caller owns route planning and envelope sealing.
import { isMailboxIdV2 } from '../relay/mailbox-auth-v2';
import type { CarrierTransport } from './update-carrier';

type Cell = Parameters<CarrierTransport['depositBatch']>[0][number];
type Route = { route: 'v2' | 'v1' | 'hold' | 'blocked'; mailboxId?: string };
type Reply = Awaited<ReturnType<CarrierTransport['depositBatch']>>[number] & { deferred?: true };
type Reason = 'v1' | 'hold' | 'blocked' | 'invalid-id' | 'route-error' | 'latched' | 'latch-error'
  | 'seal-error' | 'network' | 'timeout' | 'refused' | 'busy' | 'deferred' | 'budget' | 'dependency-error';

export interface CarrierTransportDeps {
  routeFor(peer: string): Route | Promise<Route>;
  isLatched(peer: string): Promise<boolean>;
  /** UTF-8 bytes of the serialized mailbox envelope, as returned in string form by the note sender. */
  sealForBox(cell: Cell, mailboxId: string): Uint8Array | Promise<Uint8Array>;
  fetch(url: string, options: RequestInit): Promise<{ status: number }>;
  relayBase: string;
  now(): number;
  count(reason: Reason): void;
  maxPerWindow: number;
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
function* inOrder(queues: Map<string, number[]>, cells: Cell[], busy: Map<string, number>) {
  const heads = Array.from(queues, ([box, indices]) => ({ box, indices, next: 0 }));
  const size = (q: typeof heads[number]) => cells[q.indices[q.next]].sealed.length;
  while (heads.length) {
    let best = 0;
    for (let i = 1; i < heads.length; i++) {
      const a = heads[i], b = heads[best];
      const later = Number(busy.has(a.box)) - Number(busy.has(b.box));
      if (later < 0 || (later === 0 && (size(a) < size(b) || (size(a) === size(b) && a.box < b.box)))) best = i;
    }
    const q = heads[best];
    yield { box: q.box, index: q.indices[q.next++] };
    if (q.next === q.indices.length) heads.splice(best, 1);
  }
}

export function createCarrierTransport(deps: CarrierTransportDeps) {
  const expired = Symbol();
  const resting = new Map<string, number>();
  /** How often in a row a mailbox answered "busy". */
  const busy = new Map<string, number>();
  let windowEnd = -Infinity;
  let used = 0;
  let previous429: string | undefined;
  let stopped = false;

  function full(now: number) {
    return now < windowEnd && (stopped || used >= deps.maxPerWindow);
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

  async function depositBatch(cells: Cell[]): Promise<Reply[]> {
    const replies: Reply[] = cells.map(({ peer }) => ({ peer, mailboxAck: false }));
    const pending = new Set(cells.keys());
    const failed = new Set<string>();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let deadline = 0;

    function defer(index: number, holdUntil: number) {
      pending.delete(index);
      replies[index].deferred = true;
      replies[index].holdUntil = holdUntil;
      count('deferred');
    }

    try {
      deadline = deps.now() + deps.callBudgetMs;
      const budget = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(expired), deps.callBudgetMs);
      });
      function time() {
        const now = deps.now();
        if (now >= deadline) throw expired;
        return now;
      }

      const queues = new Map<string, number[]>();
      // No window or rest can end further ahead than its own length. One that does was set before the clock went back, and would hold everything for as long as the clock jumped.
      const start = time();
      if (windowEnd > start + deps.windowMs) windowEnd = -Infinity;
      for (const [box, until] of resting) if (until <= start || until > start + deps.restMs) resting.delete(box);
      for (const [index, cell] of cells.entries()) {
        if (full(time())) {
          defer(index, windowEnd);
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

      for (const { box, index } of inOrder(queues, cells, busy)) {
        const cell = cells[index];
        const reply = replies[index];
        const now = time();
        if (full(now)) {
          for (const i of pending) defer(i, windowEnd);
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

        for (const repeat of [false, true]) {
          if (!(await allowed(cell.peer))) {
            pending.delete(index);
            break;
          }
          // Check and charge synchronously with fetch, including on a retry.
          const at = time();
          const rest = resting.get(box) ?? at;
          if (full(at) || at < rest) {
            if (!repeat) defer(index, full(at) ? windowEnd : rest);
            break;
          }
          if (at >= windowEnd) {
            windowEnd = at + deps.windowMs;
            used = 0;
            stopped = false;
            previous429 = undefined;
          }
          const chargedWindow = windowEnd;
          used++;
          pending.delete(index);
          const status = await post(body, deadline - at, budget);
          if (status === 'network' || status === 'timeout') {
            if (windowEnd === chargedWindow) previous429 = undefined;
            count(status);
            if (status === 'network' && !repeat && !full(time())) continue;
            break;
          }

          const answered = deps.now();
          if (windowEnd === chargedWindow) {
            if (status === 429 && previous429 && previous429 !== box) stopped = true;
            previous429 = status === 429 ? box : undefined;
          }
          if (status === 200) {
            reply.mailboxAck = true;
            reply.holdUntil = answered + deps.holdMs;
            failed.delete(box);
            busy.delete(box);
          } else if (status === 429) {
            // Not a refusal of this cell: the relay counts requests per network, or the mailbox is full. Asked again after one window, then after twice as long each time.
            const times = (busy.get(box) ?? 0) + 1;
            busy.set(box, times);
            reply.deferred = true;
            reply.holdUntil = answered + Math.min(deps.windowMs * 2 ** Math.min(times - 1, 10), deps.restMs);
            resting.set(box, reply.holdUntil);
            count('busy');
          } else {
            busy.delete(box);
            reply.holdUntil = answered + deps.restMs;
            resting.set(box, reply.holdUntil);
            count('refused');
          }
          break;
        }
      }
    } catch (error) {
      if (error === expired) {
        count('budget');
        for (const i of pending) defer(i, Math.max(windowEnd, deadline));
      } else count('dependency-error');
    } finally {
      clearTimeout(timer);
    }
    return replies;
  }

  return { depositBatch } satisfies CarrierTransport;
}
