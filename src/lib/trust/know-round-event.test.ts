// The periodic check's round as one event of the fill's shared read: a shared read that fails ends the round without moving the
// stored time (and without going again at every look), and a lock and an unlock under the unlock repair stop the old repair.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createKnowFiller, KNOW_DIGEST_ROUND_GAP_MS, KnowSharedReadError } from './know-filler';

const B = 'b'.repeat(64); const C = 'c'.repeat(64);
function stubFiller(over: Record<string, unknown>) {
  return createKnowFiller({
    sender: { run: async () => ({ waiting: false }) as never, digestDue: async () => true },
    receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    unlocked: () => true, viewers: async () => [B, C], latched: async () => false, forgetRow: async () => {}, pause: async () => {},
    ...over,
  } as never);
}

test('E2 a shared read that fails ends the round: nobody after it is asked, the stored time does not move, and the next look within the gap does not go again', async () => {
  const now = 10 * KNOW_DIGEST_ROUND_GAP_MS; let stored: number | null = now - KNOW_DIGEST_ROUND_GAP_MS; const first = stored;
  const asked: string[] = []; let events = 0;
  const f = stubFiller({
    shared: { event: async <T,>(run: () => Promise<T>) => { events += 1; return run(); }, drop: () => {} },
    sender: { run: async () => ({ waiting: false }) as never, digestDue: async (v: string) => { asked.push(v); if (v === B) throw new KnowSharedReadError(new Error('book unreadable')); return true; } },
    digest: { clock: { read: async () => stored, write: async (t: number) => { stored = t; } }, now: () => now, session: () => 1 },
  });
  await f.look();
  assert.equal(events, 1, 'CONTROL: the round ran as one event');
  assert.deepEqual(asked, [B], 'nobody after the failed shared read was asked');
  assert.equal(stored, first, 'the stored time did not move');
  await f.look();
  assert.deepEqual(asked, [B], 'the next look within the gap does not go again');
});

test('E3 a lock and an unlock under the unlock repair: the old repair stops (the session check, not only "unlocked")', async () => {
  let session = 1; const ran: string[] = [];
  const f = stubFiller({
    receiver: { openKnowRow: async (v: string) => { if (v === B) session += 1; return 'open'; }, forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} },
    sender: { run: async (v: string) => { ran.push(v); return { waiting: false } as never; }, digestDue: async () => false },
    digest: { clock: { read: async () => 1, write: async () => {} }, now: () => 2, session: () => session },
  });
  await f.repair();
  assert.ok(!ran.includes(C), 'the repair did not go on to the next viewer after the session changed');
});
