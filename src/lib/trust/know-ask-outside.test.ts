// An ASK from a contact starts that contact's run OUTSIDE the letter's handler: the handler returns at once, the run goes on after it.
// AQ1: a run whose own send hands the ASK over must not wait for itself (the carrier would hand over nothing more until restart).
// AQ2: an ASK that can't be answered must not be thrown back, which would hold the same contact's later letters behind it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { createUpdateCarrier, memoryCarrierStore, memoryDeviceStore } from '@/lib/carrier/update-carrier';
import { A, B, C, EPOCH, R, cur, PAIR } from '@/lib/carrier/update-carrier-test-kit';
import { holdGuardedDeliver } from './know-filler';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter } from './know-letter';
import { KNOW_FEATURE } from './know-wiring';
import { entry, forge, keepingCarrier, phone } from './know-probe-kit';
import type { CarrierOutgoing } from '@/lib/carrier/update-carrier';

const field = new Uint8Array(KNOW_LETTER_FIELD_BYTES);
const ASK = packKnowLetter({ kind: 2, field });

test('AQ1 an ASK from the person whose run is under way must not stop the carrier: the run ends and other contacts\' letters still arrive', { timeout: 30_000 }, async () => {
  const t = { now: 1_000_000 };
  const store = memoryCarrierStore();
  for (const p of [B, C]) {
    await store.putRow(R(p), { nextSeq: '1', myEpoch: bytesToHex(EPOCH), rowSecret: 'a5'.repeat(16), opened: true, recvEpoch: bytesToHex(EPOCH), takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
  }
  let open!: () => void;
  const gate = new Promise<void>((r) => { open = r; });
  let entered!: () => void;
  const uploading = new Promise<void>((r) => { entered = r; });
  let calls = 0;
  const raw = createUpdateCarrier({
    me: A, keys: async () => ({ current: cur(PAIR), others: [] }), store, device: memoryDeviceStore(), gOf: async () => 0, now: () => t.now,
    transport: {
      storedSize: (n) => n,
      async depositBatch(cells) {
        if (++calls === 1) { entered(); await gate; } // one slow upload: the tick's
        return cells.map((c) => ({ peer: c.peer, mailboxAck: true }));
      },
    },
  });
  let unsettled = true; // the identity hold has a record for B
  const carrier = {
    send: raw.send.bind(raw), onRowReset: raw.onRowReset.bind(raw), onPhoneAcked: raw.onPhoneAcked.bind(raw),
    onDeliver: (f: string, h: Parameters<typeof raw.onDeliver>[1]) => raw.onDeliver(f, holdGuardedDeliver(h, async (p) => p === B && unsettled)), // as know-fill.ts does
  };
  const x = phone(A, carrier, new Map([[B, entry(B)], [C, entry(C)]]));
  let other = 0;
  raw.onDeliver('probe', async () => { other += 1; });

  assert.equal(await raw.receive(B, await forge(B, A, { type: 'update', seq: 1, feature: KNOW_FEATURE, cls: 'letter', body: ASK }), t.now), 'delivered');
  assert.equal(raw.deliveryFaults().thrown, 1, 'CONTROL: the ASK stays in the row while the key is unsettled');
  t.now += 61_000;
  unsettled = false; // the owner settles it, and the filler plans everybody again
  const tick = raw.tick(t.now);
  await uploading;
  const run = x.sender.run(B).then(() => 'ended');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const said = await Promise.race([run, new Promise<string>((r) => { timer = setTimeout(() => r('stuck'), 3_000); })]);
  clearTimeout(timer);
  open();
  await tick;
  await raw.receive(C, await forge(C, A, { type: 'update', seq: 1, feature: 'probe', cls: 'update', body: new Uint8Array([1]) }), t.now);
  assert.deepEqual({ said, other }, { said: 'ended', other: 1 }, 'the run ends, and other contacts\' letters are still handed over');
});

test('AQ2 an ASK that cannot be answered must not hold the same person\'s later hide', async () => {
  const k = keepingCarrier(async () => { throw new Error('this pair can seal nothing more'); });
  phone(A, k.carrier, new Map([[B, entry(B)], [C, entry(C)]]));
  // A handler that throws keeps its letter and every later one of that contact and tag (update-carrier.ts handOverInbox).
  await assert.doesNotReject(k.deliver(B, KNOW_FEATURE, 1, ASK), 'the ASK is taken, so the hide numbered after it does not wait behind it');
});

test('AQ3 a row-reset report handed over inside the send of that contact\'s own run must not stop the carrier: the run ends and a whole table goes again', { timeout: 30_000 }, async () => {
  // The carrier reports a reset from settle(), at the end of a send, and awaits the listener (update-carrier settle()).
  let onReset: ((peer: string) => Promise<void>) | null = null;
  const sent: CarrierOutgoing[] = [];
  let reported = false;
  const carrier = {
    async send(out: CarrierOutgoing) {
      sent.push(out);
      if (!reported && out.peer === B) { reported = true; await onReset!(B); }
      return { seq: BigInt(sent.length) };
    },
    onDeliver() {},
    onRowReset(h: (peer: string) => Promise<void>) { onReset = h; },
    onPhoneAcked() {},
  };
  const x = phone(A, carrier as never, new Map([[B, entry(B)], [C, entry(C)]]));
  const run = x.sender.run(B).then(() => 'ended');
  let timer: ReturnType<typeof setTimeout> | undefined;
  const said = await Promise.race([run, new Promise<string>((r) => { timer = setTimeout(() => r('stuck'), 3_000); })]);
  clearTimeout(timer);
  assert.equal(reported, true, 'CONTROL: the reset was reported inside the send');
  assert.equal(said, 'ended', 'the run ends: the reset listener did not wait for the run whose send reported it');
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(sent.filter((o) => o.peer === B).length >= 2, 'after the reset, B is sent to again (the row was forgotten, so a whole table goes)');
});
