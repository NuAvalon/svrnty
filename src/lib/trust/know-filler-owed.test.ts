// A run that failed owes B an answer to their ASK. Does the mark survive (1) a filler run that joined the same failing run, (2) the two-week check?
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { A, B, C } from '@/lib/carrier/update-carrier-test-kit';
import type { CarrierOutgoing } from '@/lib/carrier/update-carrier';
import { createKnowFiller } from './know-filler';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { clearKnowPending, type KnowViewerRow } from './know-viewer-plan';
import { createKnowSender } from './know-wiring';
import { entry, keyOf } from './know-probe-kit';
import { randomBytes, randomInt } from 'node:crypto';

const DAY = 86_400_000;
const settle = () => new Promise<void>((r) => { setTimeout(r, 20); });
/** The real sender and the real filler; B already holds a table, so only an ASK makes a whole table go again. */
async function rig(clock = false) {
  const t = { now: 1_800_000_000_000 };
  const rows = new Map<string, KnowViewerRow>(); const sent: CarrierOutgoing[] = [];
  let hold: Promise<void> | null = null; let fail = false;
  const sender = createKnowSender({
    me: A, carrier: { async send(o: CarrierOutgoing) { sent.push(o); return { seq: BigInt(sent.length) }; } } as never,
    book: async () => { if (hold) await hold; if (fail) { fail = false; throw new Error('the book could not be read'); } return [entry(B), entry(C)]; },
    keySets: async (p) => ({ current: { key: keyOf(A, p), passId: 'p' }, others: [] }),
    async sendRows(v, decide) { const n = await decide(rows.get(v) ?? null); if (n) rows.set(v, n); else rows.delete(v); return n; },
    readRow: async (v) => rows.get(v) ?? null,
    clear: async (v, id) => { const r = rows.get(v); if (r) rows.set(v, clearKnowPending(r, id)); },
    trustField: async () => ({ field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false }),
    random: { bytes: (n) => new Uint8Array(randomBytes(n)), index: (k) => randomInt(k) }, now: () => t.now,
  });
  const filler = createKnowFiller({
    sender: { run: sender.run, digestDue: async () => clock }, receiver: { openKnowRow: async () => 'open', forgetKnowPeer: async () => {}, askForEmptyKnowRows: async () => {} } as never,
    unlocked: () => true, viewers: async () => [B], latched: async () => false, forgetRow: async () => {}, pause: async () => {},
    ...(clock ? { digest: { clock: { read: async () => t.now - 15 * DAY, write: async () => {} }, now: () => t.now, session: () => 1 } } : {}),
  });
  await sender.run(B); // B has a table
  const fulls = () => sent.filter((o) => o.peer === B && o.kind === 'bulk').length;
  assert.equal(fulls(), 1, 'CONTROL: the first table went');
  await sender.run(B); assert.equal(fulls(), 1, 'CONTROL: a plain run sends no table');
  const askFails = async (between?: () => Promise<unknown>) => { // the wiring's own line for an ASK
    let open!: () => void; hold = new Promise<void>((r) => { open = r; }); fail = true;
    void sender.run(B, { ask: true }).catch(() => filler.owe(B, true));
    const other = between?.(); await settle(); hold = null; open(); await other; await settle();
    assert.deepEqual(filler.marked(), [B], 'CONTROL: the failed answer is marked');
  };
  return { filler, fulls, askFails, looks: async () => { for (let i = 0; i < 4; i++) { t.now += 61_000; await filler.look(); await settle(); } } };
}
test('CONTROL: a failed answer goes again at a look', async () => { const r = await rig(); await r.askFails(); await r.looks(); assert.equal(r.fulls(), 2); });
test('JOIN: the owner taps something while that run is under way; the answer still goes', async () => {
  const r = await rig(); await r.askFails(() => r.filler.nudge({ kind: 'shown' })); await r.looks(); assert.equal(r.fulls(), 2, 'B asked and got no table');
});
test('CHECK: the two-week check is due at the next look; the answer still goes', async () => { const r = await rig(true); await r.askFails(); await r.looks(); assert.equal(r.fulls(), 2, 'B asked and got no table'); });
