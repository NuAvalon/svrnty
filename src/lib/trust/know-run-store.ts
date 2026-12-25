// src/lib/trust/know-run-store.ts
// The sealed store behind the Know engine (KnowRunStore in know-engine.ts): one sealed row per peer. DARK: nothing ships that calls it.
//
// It follows know-session-store's rules over the same two INJECTED contracts (KnowKV, KnowSealer), as a separate row family:
//  - KEYS never name the peer: `know_run:<owner>:<rowId>`, rowId = hex(HMAC-SHA256(k, peer)) under the owner's own row-id key (the caller's rowIdOf).
//    BOUND: the NUMBER of rows (peers the engine has touched) is visible to whoever reads the settings table.
//  - AAD = `know-run:<owner>:<rowId>`: a row moved to another peer's key, another owner or another family does not open.
//  - FAIL-CLOSED: a row that cannot be opened (or is not a v1 row) makes get and swap THROW; it is never read as absent, because a write decided on
//    "absent" would replace it.
//  - Every change is ONE swap, compared against the exact stored blob that was read and matched.
//  - The row holds the run secret (key material): sealed here, never in a plaintext row, a log or a recorded event.
import type { KnowKV, KnowSealer } from './know-session-store';
import type { KnowRunRow, KnowRunStore } from './know-engine';

const PREFIX = 'know_run:';
const AAD_PREFIX = 'know-run:';
const CANONICAL = /^[0-9a-f]{64}$/;
const ROW_ID = /^[0-9a-f]{64}$/;

export interface SealedKnowRunStoreDeps {
  kv: KnowKV;
  sealer: KnowSealer;
  owner: string;
  rowIdOf: (peer: string) => Promise<string>;
}

function isRow(v: unknown): v is KnowRunRow {
  if (!v || typeof v !== 'object') return false;
  const r = v as Partial<KnowRunRow>;
  return r.v === 1 && 'out' in r && 'inbound' in r && Array.isArray(r.answered) && !!r.caps && Array.isArray(r.caps.points);
}

export function createSealedKnowRunStore(d: SealedKnowRunStoreDeps): KnowRunStore {
  if (typeof d.owner !== 'string' || !CANONICAL.test(d.owner)) throw new Error('know run store: the owner is not a canonical durable id');

  async function where(peer: string): Promise<{ key: string; aad: string }> {
    if (typeof peer !== 'string' || !CANONICAL.test(peer)) throw new Error('know run store: the peer is not a canonical durable id');
    const rowId = await d.rowIdOf(peer);
    if (!ROW_ID.test(rowId)) throw new Error('know run store: a malformed row id');
    return { key: `${PREFIX}${d.owner}:${rowId}`, aad: `${AAD_PREFIX}${d.owner}:${rowId}` };
  }

  async function read(peer: string): Promise<{ key: string; aad: string; blob: string | undefined; row: KnowRunRow | null }> {
    const w = await where(peer);
    const blob = await d.kv.get(w.key);
    if (blob === undefined) return { ...w, blob, row: null };
    const v = await d.sealer.open(w.aad, blob); // throws on any doubt
    if (!isRow(v)) throw new Error('know run store: not a v1 row');
    return { ...w, blob, row: v };
  }

  return {
    async get(peer) {
      return (await read(peer)).row;
    },
    async swap(peer, expected, next) {
      if (!isRow(next)) throw new Error('know run store: refusing to write a malformed row');
      const cur = await read(peer);
      if (JSON.stringify(cur.row) !== JSON.stringify(expected)) return false;
      const sealed = await d.sealer.seal(cur.aad, next);
      return d.kv.swap(cur.key, cur.blob, sealed);
    },
  };
}
