// Shared helpers for the identity-hold tests: real keys, real signed documents, and the fold over them.
import assert from 'node:assert/strict';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { encodeFirst, encodeChange, readFirst, readChange, type Answer } from './identity-chain';
import { holdView, compare, type HoldInput, type HoldView } from './identity-hold';

// Real documents, real signatures: each key set is made once and cached (signing is the cost).
export type Kit = { keys: Uint8Array; secret: { sign: Uint8Array; sig: Uint8Array } };
export const join = (...parts: Uint8Array[]) => Buffer.concat(parts);
export const hex = (b: Uint8Array) => bytesToHex(b);
export const kits = new Map<number, Kit>();
export function kit(n: number): Kit {
  const had = kits.get(n);
  if (had) return had;
  const sign = ed25519.keygen(Buffer.alloc(32, n));
  const enc = x25519.keygen(Buffer.alloc(32, n + 1));
  const kem = ml_kem1024.keygen(Buffer.alloc(64, n + 2));
  const sig = ml_dsa87.keygen(Buffer.alloc(32, n + 3));
  const made = { keys: join(sign.publicKey, enc.publicKey, kem.publicKey, sig.publicKey), secret: { sign: sign.secretKey, sig: sig.secretKey } };
  kits.set(n, made);
  return made;
}
export function value<T>(result: { ok: true; value: T } | { ok: false; reason: string }) {
  assert.ok(result.ok, result.ok ? '' : result.reason);
  return result.value;
}

export const AUTH = kit(200);
export const authorityPubs = join(AUTH.keys.subarray(0, 32), AUTH.keys.subarray(1632));
export const ROOT = kit(10), K0 = kit(20);
export const made = value(encodeFirst({ rootKeys: ROOT.keys, rootSecret: ROOT.secret, everydayKeys: K0.keys, everydaySecret: K0.secret, authorityPubs }));
export const FIRST = made.first, FIRST_KEYS = made.firstKeys;
export const first = value(readFirst(FIRST));
export const H0 = first.stateHash;
export const ZERO = new Uint8Array(32);

export function change(o: { kind?: 1 | 2; number: number; before: Uint8Array; beforeKit?: Kit; next: Kit; signer?: Kit; answers?: Answer[] }) {
  const kind = o.kind ?? 1;
  const cosigner = o.signer ?? o.beforeKit;
  return value(encodeChange({
    first, kind, number: o.number, before: o.before, newKeys: o.next.keys, authorityPubs, handover: first.authorityHash,
    answers: o.answers ?? [], beforeKeys: kind === 1 ? cosigner!.keys : null,
    authoritySecret: AUTH.secret, newSecret: o.next.secret, beforeSecret: kind === 1 ? cosigner!.secret : undefined,
  }));
}
export const hashOf = (bytes: Uint8Array) => value(readChange(bytes, { first, beforeKeys: null })).stateHash;

// The owner's real chain: 0 (first) -> 1 -> 2 -> 3, each a BOTH co-signed by the keys before it.
export const K1 = kit(30), K2 = kit(40), K3 = kit(50), THIEF = kit(60), OTHER = kit(70), WRONG = kit(80);
export const C1 = change({ number: 1, before: H0, beforeKit: K0, next: K1 });
export const H1 = hashOf(C1);
export const C2 = change({ number: 2, before: H1, beforeKit: K1, next: K2 });
export const H2 = hashOf(C2);
export const C3 = change({ number: 3, before: H2, beforeKit: K2, next: K3 });
export const H3 = () => hashOf(C3);
// A BOTH on 1 whose second signature is not 1's keys: forged (N1).
export const F1 = change({ number: 2, before: H1, signer: WRONG, next: OTHER });
// A real BOTH on 1 by whoever holds 1's keys (the thief has the phone): two real children = dispute.
export const T1 = change({ number: 2, before: H1, beforeKit: K1, next: THIEF });

export function start(more: Partial<HoldInput> = {}): HoldInput {
  return { first: FIRST, firstKeys: FIRST_KEYS, present: H0, entries: [], unchecked: [], root: H0, settled: [], over: [], mark: false, against: [], ...more };
}
// The store's fold between arrivals: signatures are gone, only what the view kept is written back.
export function arrive(input: HoldInput, doc: Uint8Array): { input: HoldInput; view: HoldView } {
  const next = { ...input, unchecked: [...input.unchecked, doc] };
  const view = holdView(next);
  const kept = view.unchecked.filter(b => !view.forget.some(f => equalBytes(f, b)));
  // The mark is stored only at a Verify (rule 4): an arrival never writes it.
  return { input: { ...next, present: view.present, entries: view.entries, unchecked: kept }, view };
}
export function fold(docs: Uint8Array[], from = start()) {
  let input = from, view = holdView(from);
  for (const d of docs) ({ input, view } = arrive(input, d));
  return { input, view };
}
// A fixed sample of n orders (always the first and the last): every fold re-checks each signature, so all 120 orders of
// five documents held the shared runner for minutes. The seed is fixed, so a red names the same orders every run.
export function pick<T>(xs: T[], n: number): T[] {
  if (xs.length <= n) return xs;
  const rest = xs.slice(1, -1);
  let seed = 0x5eed;
  for (let i = rest.length - 1; i > 0; i--) {
    seed = (seed * 1103515245 + 12345) >>> 0;
    const j = seed % (i + 1);
    [rest[i], rest[j]] = [rest[j], rest[i]];
  }
  return [xs[0], ...rest.slice(0, n - 2), xs[xs.length - 1]];
}

export function orders<T>(xs: T[]): T[][] {
  if (xs.length <= 1) return [xs];
  return xs.flatMap((x, i) => orders([...xs.slice(0, i), ...xs.slice(i + 1)]).map(rest => [x, ...rest]));
}
export const end = (v: HoldView) => ({
  current: v.current ? hex(v.current.hash) : null, wait: v.wait, why: v.why, mark: v.mark,
  stoppedAt: v.stoppedAt ? hex(v.stoppedAt) : null,
});

export const after = record;
export function record(input: HoldInput, r: ReturnType<typeof compare>): HoldInput {
  assert.ok(r.ok);
  return { ...input, root: r.root, present: r.present, settled: r.settled, over: r.over, against: r.against, entries: r.entries, unchecked: r.unchecked, mark: r.mark };
};
