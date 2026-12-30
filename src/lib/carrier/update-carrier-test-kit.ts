// src/lib/carrier/update-carrier-test-kit.ts
// The carrier suites' shared rig: two or more phones wired through an in-memory relay, with every deposit recorded so a test can drop,
// reorder or replay it. Test-only: nothing shipped imports it.
import { bytesToHex } from '@noble/hashes/utils.js';
import { carrierRowId, createUpdateCarrier, memoryCarrierStore, memoryDeviceStore, type CarrierDeps, type UpdateCarrier } from './update-carrier';
import { ownerOf, sealedSide, serialized } from './carrier-store-test-fixture';
import { pairKeyId } from './update-seal';
import { testStoredSize } from './carrier-size-test-kit';

export const A = 'a'.repeat(64);
export const B = 'b'.repeat(64);
export const C = 'c'.repeat(64);
export const D = 'd'.repeat(64);
export const E = 'e'.repeat(64);
export const PAIR = new Uint8Array(32).fill(9);
export const EPOCH = new Uint8Array(16).fill(2);
export const HOUR = 3_600_000;
export const DAY = 24 * HOUR;
/** CARRIER_STORE=sealed runs this whole suite over the sealed store (carrier-store.ts) instead of the in-memory one. */
export const SEALED = process.env.CARRIER_STORE === 'sealed';
export const big = (n: number) => BigInt(n);
/** The carrier row of a contact under the shared test key. */
export const R = (peer: string, key: Uint8Array = PAIR) => carrierRowId(peer, pairKeyId(key));
/** A key set's pass id in the tests (any 32-hex label the pass exchange would hold). */
export const PID = (key: Uint8Array) => bytesToHex(key).slice(0, 32);
export const cur = (key: Uint8Array) => ({ key, passId: PID(key) });
/** Two or more phones wired through an in-memory relay; every deposit is recorded so tests can drop or replay. */
export function world(holdMs = 30 * DAY) {
  const boxes = new Map<string, Uint8Array[]>(); // recipient -> blobs waiting
  const deposits: { from: string; to: string; blob: Uint8Array }[] = [];
  let mailboxUp = true;
  const phones = new Map<string, UpdateCarrier>();
  const stores = new Map<string, ReturnType<typeof memoryCarrierStore>>();
  const devices = new Map<string, ReturnType<typeof memoryDeviceStore>>();
  const delivered = new Map<string, { peer: string; seq: bigint; body: string }[]>();
  /**
   * Per phone and contact ('me>peer'): the key sets that phone holds; unset = the shared PAIR key only; null = none. Setting one tells
   * that phone's carrier (keysChanged), as the pass exchange will: a carrier with a due index only visits a contact whose keys moved.
   */
  type KeySets = { current: { key: Uint8Array; passId: string } | null; others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }> } | null;
  const keySets = new (class extends Map<string, KeySets> {
    set(k: string, v: KeySets) {
      super.set(k, v);
      const [x, y] = k.split('>');
      void phones?.get(x)?.keysChanged(y);
      return this;
    }
  })();
  const proved: { me: string; peer: string; passId: string }[] = [];
  /** Phones whose key reads throw (the vault restore has not finished). */
  const keysLocked = new Set<string>();
  /** seeded = both directions already share EPOCH (no markers); unseeded = a phone meeting contacts for the first time. */
  function phone(me: string, now: () => number, g: () => number = () => 0, seeded = true, restart = false, diesWithSet?: string[]) {
    // restart = the same phone's stored state under a new carrier (an app restart)
    const sealed = !restart && SEALED ? sealedSide(ownerOf(me)) : null;
    const store = restart ? stores.get(me)! : sealed ? serialized(sealed.store) : memoryCarrierStore();
    const device = restart ? devices.get(me)! : sealed ? serialized(sealed.device) : memoryDeviceStore();
    if (seeded && !restart) {
      for (const p of [A, B, C, D, E].filter((x) => x !== me)) {
        // Linked already: each side holds the other's epoch (the same test value both ways; the keys differ by direction), as after a first contact.
        void store.putRow(R(p), { nextSeq: '1', myEpoch: bytesToHex(EPOCH), rowSecret: 'a5'.repeat(16), opened: true, recvEpoch: bytesToHex(EPOCH), takes: 1, era: 1, ackSeq: '0', peerAckSeq: '0', out: [], recvHighest: '0', held: [], ackOwedAt: null, ended: false });
      }
    }
    const deps: CarrierDeps = {
      me,
      keys: async (peer) => {
        if (keysLocked.has(me)) throw new Error('keys locked');
        return keySets.has(`${me}>${peer}`) ? keySets.get(`${me}>${peer}`)! : { current: cur(PAIR), others: [] };
      },
      device,
      transport: {
        storedSize: testStoredSize,
        async depositBatch(cells) {
          return cells.map((c) => {
            deposits.push({ from: me, to: c.peer, blob: c.sealed });
            if (!mailboxUp) return { peer: c.peer, mailboxAck: false };
            const q = boxes.get(c.peer) ?? [];
            q.push(c.sealed);
            boxes.set(c.peer, q);
            return { peer: c.peer, mailboxAck: true, holdUntil: now() + holdMs };
          });
        },
      },
      store,
      gOf: async () => g(),
      now,
      onSetProved: async (peer, passId) => {
        proved.push({ me, peer, passId });
      },
    };
    stores.set(me, store);
    devices.set(me, device);
    if (diesWithSet) deps.diesWithSet = diesWithSet; // tags that end with their key set, as the host passes for Know
    const c = createUpdateCarrier(deps);
    const log: { peer: string; seq: bigint; body: string }[] = [];
    delivered.set(me, log);
    c.onDeliver('line', async (m) => {
      log.push({ peer: m.peer, seq: m.seq, body: new TextDecoder().decode(m.body) });
    });
    phones.set(me, c);
    return c;
  }
  /** The phone fetches its box: every waiting blob is handed to receive(from). */
  async function fetch(me: string, from: string, at = 0) {
    const q = boxes.get(me) ?? [];
    boxes.set(me, []);
    const sender = deposits.filter((d) => d.to === me && d.from === from).map((d) => bytesToHex(d.blob));
    for (const b of q) if (sender.includes(bytesToHex(b))) await phones.get(me)!.receive(from, b, at);
    boxes.set(me, q.filter((b) => !sender.includes(bytesToHex(b))));
  }
  return {
    phone,
    fetch,
    stores,
    devices,
    deposits,
    delivered,
    boxes,
    keySets,
    keysLocked,
    proved,
    setMailbox(up: boolean) {
      mailboxUp = up;
    },
  };
}
export const send = (c: UpdateCarrier, peer: string, text: string, breakKind = false) =>
  c.send({ peer, kind: 'update', feature: 'line', breakKind, body: new TextEncoder().encode(text) });
export const cellsFrom = (w: ReturnType<typeof world>, from: string, to: string) =>
  w.deposits.filter((d) => d.from === from && d.to === to).map((d) => d.blob);
export const K2 = new Uint8Array(32).fill(7);
/** Both phones of a pair hold `current` (and optionally a leaving set) for each other. */
export function setKeys(w: ReturnType<typeof world>, x: string, y: string, current: Uint8Array, leaving: Uint8Array | null = null) {
  const others = leaving ? [{ key: leaving, state: 'leaving' as const, passId: PID(leaving) }] : [];
  w.keySets.set(`${x}>${y}`, { current: cur(current), others });
  w.keySets.set(`${y}>${x}`, { current: cur(current), others });
}