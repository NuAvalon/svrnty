// Test rig for the Know wiring probes (test only): a phone with the real Know wiring over a carrier that keeps or fails letters.
import { createHash, randomBytes, randomInt } from 'node:crypto';
import type { CarrierIncoming, CarrierOutgoing, UpdateCarrier } from '@/lib/carrier/update-carrier';
import { memoryDeviceStore } from '@/lib/carrier/update-carrier';
import { createSealCounter, deriveUpdateKey, encodeInner, sealCounted, SLOT_BYTES } from '@/lib/carrier/update-seal';
import { frameBody, type SizeClass } from '@/lib/carrier/body-frame';
import { EPOCH, PAIR } from '@/lib/carrier/update-carrier-test-kit';
import { KNOW_LETTER_FIELD_BYTES } from '@/lib/trust/know-letter';
import { createSealedKnowTableStore, type KnowTableStore } from '@/lib/trust/know-table-store';
import { createKnowTies } from '@/lib/trust/know-ties';
import { clearKnowPending, type KnowViewerRow } from '@/lib/trust/know-viewer-plan';
import { createKnowAskBudget, createKnowWiring, type KnowBookEntry } from '@/lib/trust/know-wiring';

export const entry = (peer: string, over: Partial<KnowBookEntry> = {}): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible', ...over });
/** The one pair key of two people, the same from both sides. */
export const keyOf = (a: string, b: string) => new Uint8Array(createHash('sha256').update([a, b].sort().join('|')).digest());

/** Received tables in memory; the "seal" is plain JSON (nothing here tests the seal). */
export function memoryTables(owner: string): KnowTableStore {
  const rows = new Map<string, string>();
  return createSealedKnowTableStore({
    owner,
    rowIdOf: async (c) => createHash('sha256').update(`row:${owner}:${c}`).digest('hex'),
    unlocked: () => true,
    kv: {
      async get(k) { return rows.get(k); },
      async swap(k, expected, next) {
        if (rows.get(k) !== expected) return false;
        if (next === undefined) rows.delete(k); else rows.set(k, next);
        return true;
      },
      async keys(prefix) { return [...rows.keys()].filter((k) => k.startsWith(prefix)); },
    },
    sealer: { async seal(_aad, v) { return JSON.stringify(v); }, async open(_aad, b) { return JSON.parse(b); } },
  });
}

type WiringCarrier = Pick<UpdateCarrier, 'onDeliver' | 'onRowReset' | 'send' | 'onPhoneAcked'>;

/** A carrier that keeps what it is handed. */
export function keepingCarrier(onSend?: (out: CarrierOutgoing) => Promise<void>) {
  const sent: CarrierOutgoing[] = [];
  const handlers = new Map<string, (m: CarrierIncoming) => Promise<void>>();
  const carrier: WiringCarrier = {
    async send(out) { await onSend?.(out); sent.push(out); return { seq: BigInt(sent.length) }; },
    onDeliver(f, h) { handlers.set(f, h); },
    onRowReset() {},
    onPhoneAcked() {},
  };
  const deliver = (peer: string, feature: string, seq: number, body: Uint8Array, era = 1) =>
    handlers.get(feature)!({ peer, era, seq: BigInt(seq), g: 0, cut: false, feature, body });
  return { carrier, sent, deliver };
}

/** One phone's Know wiring over `carrier`, its sender rows in a Map. `reads.book` counts whole-book reads. */
export function phone(me: string, carrier: WiringCarrier, book: Map<string, KnowBookEntry>, tables = memoryTables(me), onOwed?: (viewer: string, ask: boolean) => void) {
  const rows = new Map<string, KnowViewerRow>();
  const reads = { book: 0 };
  const ties = createKnowTies();
  let refs = 0;
  const wiring = createKnowWiring({
    me, carrier, tables, ties,
    latched: async (p) => book.get(p)?.latched ?? true,
    onTrustField: async () => {},
    budget: createKnowAskBudget(),
    now: () => 1_700_000_000_000,
    newRef: () => `ask-${++refs}`,
    book: async () => { reads.book += 1; return [...book.values()]; },
    keySets: async (p) => ({ current: { key: keyOf(me, p), passId: 'p' }, others: [] }),
    async sendRows(viewer, decide) {
      const next = await decide(rows.get(viewer) ?? null);
      if (next) rows.set(viewer, next); else rows.delete(viewer);
      return next;
    },
    readRow: async (viewer) => rows.get(viewer) ?? null,
    clear: async (viewer, id) => { const r = rows.get(viewer); if (r) rows.set(viewer, clearKnowPending(r, id)); },
    trustField: async () => ({ field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false }),
    random: { bytes: (n) => new Uint8Array(randomBytes(n)), index: (k) => randomInt(k) },
    forgetRow: async (viewer) => { rows.delete(viewer); },
    onOwed,
  });
  return { ...wiring, tables, ties, rows, reads };
}

/** A cell as a modified contact `from` would seal it for `to`, on the kit's seeded pair (key PAIR, epoch EPOCH both ways). */
export async function forge(from: string, to: string, x: { type: 'update' | 'ack'; seq: number; feature: string; body: Uint8Array; cls: SizeClass }): Promise<Uint8Array> {
  return sealCounted(createSealCounter(memoryDeviceStore()), deriveUpdateKey(PAIR, from, to, EPOCH), encodeInner({
    type: x.type, g: 0, seq: BigInt(x.seq), feature: x.feature, slot: new Uint8Array(SLOT_BYTES).fill(1), body: frameBody(x.body, x.cls),
  }));
}

/** An ack body: the acked epoch | the acker's counter | everything up to | how many missing | the missing numbers. */
export function ackBody(counter: number, upTo: number, missing: number[]): Uint8Array {
  const out = new Uint8Array(33 + 8 * missing.length);
  const v = new DataView(out.buffer);
  out.set(EPOCH);
  v.setBigUint64(16, BigInt(counter));
  v.setBigUint64(24, BigInt(upTo));
  out[32] = missing.length;
  missing.forEach((m, i) => v.setBigUint64(33 + 8 * i, BigInt(m)));
  return out;
}
