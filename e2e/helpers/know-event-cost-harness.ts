// e2e/helpers/know-event-cost-harness.ts
// Bundled by esbuild and injected into the page by e2e/know-event-cost.spec.ts. It runs the app's REAL contact store (IndexedDB, AES-GCM)
// and the REAL Know fill from inside the page, with a carrier that keeps what it is handed and sends nothing. It counts the store
// transactions the page opens (the app's own included) and the time one filler event takes. Nothing here stands in for the store.
import {
  initSessionKey, addContact, getContactByFingerprint, updateContact, issueGatePass, setOutboundGatePass, setPairKey, listIdentities,
  createCarrierKeyPorts, isPeerLatchedAnySource, knowSharedReadStamp, linkedOrThrow,
} from '@/lib/identity/client-store';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill } from '@/lib/trust/know-fill';

export interface KnowCostCard { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string; name: string }
/**
 * `parts`: the event's time by where it went, in ms, from the marks the fill already gives (its read hook, its key-set seam, the
 * carrier's send). book = from a book read's start to the next mark (the read, and once per read the compare before the next plan);
 * own = from "the viewer's own link" to that plan's first key-set read (the viewer's link, latch and hold, then the plan's work before
 * it asks for keys); sets = inside the key-set reads; plan = between and after a plan's key-set reads up to the send (the table, the
 * sealing, the viewer's stored row); send = inside the carrier's send; between = from a send's end to the next plan's own read (the
 * row cleared, the pause, the six rows compared). An event that sends nothing has no send mark: there `plan` runs to the next own read.
 */
export interface KnowCostEvent { ms: number; tx: number; sends: number; viewers: number; reads: Record<string, number>; parts: Record<string, number> }
/** One call of a part alone, the mean of `times` calls: its time and its store transactions. */
export interface KnowCostAlone { ms: number; tx: number }

declare global {
  interface Window {
    __kc: {
      init(passphrase: string): Promise<string>;
      /** Adds each card as a contact that is linked, shown and has a pair key: a viewer who is planned to the end. Returns how many. */
      seed(cards: KnowCostCard[], from: number): Promise<number>;
      /** One filler event ('shown') over everybody. `fresh` builds a new fill first; otherwise the one from the last call is used again. */
      event(fresh: boolean): Promise<KnowCostEvent>;
      /** One read of the whole book alone (every contact with link, latch and hold): its time and its store transactions. */
      book(): Promise<{ ms: number; tx: number; people: number }>;
      /** Three parts alone, each the mean of `times` calls for the first contact: the six compared rows read, that contact's link and latch, their key sets. */
      alone(times: number): Promise<{ stamp: KnowCostAlone; own: KnowCostAlone; sets: KnowCostAlone }>;
      /** Store transactions the page opens by itself in this many milliseconds, with no event running. */
      idle(ms: number): Promise<number>;
    };
  }
}

let TX = 0;
{
  const proto = IDBDatabase.prototype;
  const open = proto.transaction;
  proto.transaction = function (this: IDBDatabase, ...a: Parameters<IDBDatabase['transaction']>) { TX += 1; return open.apply(this, a); } as IDBDatabase['transaction'];
}

let owner = '';
const NOT_LATCHED = async () => false;
const hex2 = (i: number) => (i % 256).toString(16).padStart(2, '0');

type Fill = ReturnType<typeof createKnowFill>;
let fill: Fill | null = null;
let sends = 0;
let sent = new Set<string>();
let reads: Record<string, number> = {};
// Where the event's time goes: every mark closes the part that was running and opens the next.
let parts: Record<string, number> = {};
let part = 'pre';
let last = 0;
const mark = (next: string): void => {
  const t = performance.now();
  parts[part] = (parts[part] ?? 0) + (t - last);
  last = t;
  part = next;
};
let firstPeer = '';

window.__kc = {
  async init(passphrase) {
    await initSessionKey(passphrase);
    owner = (await listIdentities())[0]?.fingerprint ?? '';
    if (!owner) throw new Error('no identity in this page');
    return owner;
  },
  async seed(cards, from) {
    for (const [j, c] of cards.entries()) {
      const i = from + j + 1; // from 1: no all-zero id or key
      if (!firstPeer) firstPeer = c.fingerprint;
      await addContact(owner, { name: c.name, email: '', fingerprint: c.fingerprint, public_key: c.public_key, pq_kem_public_key: c.pq_kem_public_key, pq_sig_public_key: c.pq_sig_public_key, trust_level: 'unverified' } as never);
      await issueGatePass(owner, c.fingerprint);
      // Each pass id and mailbox id is its own: two bytes of the index, repeated.
      const id = hex2(i >> 8) + hex2(i);
      await setOutboundGatePass(owner, { peer: c.fingerprint, passId: id.repeat(8), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${id.repeat(16)}`, seq: 1 }, NOT_LATCHED);
      const row = await getContactByFingerprint(owner, c.fingerprint);
      if (!row) throw new Error('the contact just added is not in the book');
      await updateContact(row.id, { metadata: applyVisibility(row.metadata, true) } as never);
      const stored = await setPairKey(owner, c.fingerprint, (hex2(i >> 8) + hex2(i)).repeat(16));
      if (stored !== 'stored') throw new Error(`pair key: ${String(stored)}`);
    }
    return cards.length;
  },
  async event(fresh) {
    if (fresh || !fill) {
      const carrier = {
        async send(out: { peer: string }) { mark('send'); sends += 1; sent.add(out.peer); mark('between'); return { seq: BigInt(sends) }; },
        onDeliver() {}, onRowReset() {}, onPhoneAcked() {},
      };
      // The real key-set read, with a mark at its start and its end. The fill's own guard still stands in front of what it answers.
      const real = createCarrierKeys(createCarrierKeyPorts(owner));
      const rawKeySets = async (peer: string) => {
        mark('sets');
        try { return await real(peer); } finally { mark('plan'); }
      };
      const onRead = (kind: string) => {
        reads[kind] = (reads[kind] ?? 0) + 1;
        if (kind === 'book' || kind === 'own') mark(kind);
      };
      fill = createKnowFill(owner, carrier as never, { onRead, rawKeySets } as never);
    }
    sends = 0; sent = new Set(); reads = {};
    const tx0 = TX;
    const t0 = performance.now();
    parts = {}; part = 'pre'; last = t0;
    const rounded = (): Record<string, number> => {
      const out: Record<string, number> = {};
      for (const [k, v] of Object.entries(parts)) out[k] = Math.round(v);
      // The part still running, up to now.
      out[part] = Math.round((parts[part] ?? 0) + (performance.now() - last));
      return out;
    };
    const state = (): KnowCostEvent => ({ ms: Math.round(performance.now() - t0), tx: TX - tx0, sends, viewers: sent.size, reads: { ...reads }, parts: rounded() });
    // Every 30 s while the event runs, so a run that is stopped still says how far it came.
    const tick = setInterval(() => console.log(`KNOW-EVENT-PROGRESS ${JSON.stringify(state())}`), 30_000);
    try {
      await fill.filler.nudge({ kind: 'shown' } as never);
    } finally {
      clearInterval(tick);
    }
    return state();
  },
  async book() {
    const f = fill ?? createKnowFill(owner, { async send() { return { seq: BigInt(0) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} } as never, {} as never);
    const tx0 = TX;
    const t0 = performance.now();
    const people = (await f.book()).length;
    return { ms: Math.round(performance.now() - t0), tx: TX - tx0, people };
  },
  async alone(times) {
    const peer = firstPeer;
    if (!peer) throw new Error('no contact was seeded');
    const keys = createCarrierKeys(createCarrierKeyPorts(owner));
    const timed = async (run: () => Promise<unknown>): Promise<KnowCostAlone> => {
      const tx0 = TX;
      const t0 = performance.now();
      for (let i = 0; i < times; i += 1) await run();
      return { ms: Math.round(((performance.now() - t0) / times) * 10) / 10, tx: Math.round((TX - tx0) / times) };
    };
    const stamp = await timed(() => knowSharedReadStamp(owner));
    const own = await timed(async () => { await linkedOrThrow(owner, peer); await isPeerLatchedAnySource(owner, peer); });
    const sets = await timed(() => keys(peer));
    return { stamp, own, sets };
  },
  async idle(ms) {
    const tx0 = TX;
    await new Promise((r) => setTimeout(r, ms));
    return TX - tx0;
  },
};
