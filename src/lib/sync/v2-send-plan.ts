// src/lib/sync/v2-send-plan.ts
// The v2 SEND PLANNER, DARK: nothing calls it yet and the client flag is false in every shipped app. Given a peer, a body, the clock and the gate config it decides a ROUTE, and for v2 builds
// the sealed plaintext (the 73-byte frame, then the body) and the address (the peer's v2 mailbox id). PURE: the store, the live latch and the nonce arrive through ports, the clock as
// an argument. It never returns or logs the pass, keeps nothing between sends (every call re-reads the store and the latch), and builds no frame for a person who is latched.
//
// The ROUTE is the type, so a v1 send cannot be taken by accident. ONLY 'v1-no-pass' (the outbound list was READ and holds no row for this person, and the person is not latched) may lead
// to v1. 'none-latched' sends nothing on either path (a block is a vanish; a v1 send to a blocked person tells them you are alive). 'hold' is a LOCAL fault (the latch cannot be read, the
// list is unreadable, the config is refused): retry later and re-plan from scratch, never v1. A LOCKED store THROWS (the port throws and it is not caught here). A peer that is not a
// canonical durable id is a caller bug and THROWS: it is never "no pass" and never canonicalized, so a typo of a latched person's id cannot slip past the latch to a v1 send. The OWNER is held to the
// same rule: a typo'd owner makes the store look under another key, read "absent", and route EVERY contact to v1.
//
// The ORDER is fixed: the peer's shape, the store, the LIVE latch (also for a person with no row, so the latch governs the v1 route too), the row, the config (a config problem cannot
// change who gets a v1 send), and only then the nonce and the frame. The epoch is the RECEIVE side's own epochOf over the injected clock, from the same required config (no default).
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { newMsgNonce } from '@/lib/crypto/gate-token';
import { epochOf, checkConfig, type V2GateConfig } from './mailbox-v2-transport';
import type { OutboundGatePass } from '@/lib/identity/client-store';

const CANONICAL_PEER = /^[0-9a-f]{64}$/;

/** A canonical durable id: 64 lower-case hex. A keyless or legacy contact has none; what such a contact does is the SITE's explicit decision, never the planner's. */
export function isCanonicalPeerId(x: unknown): x is string {
  return typeof x === 'string' && CANONICAL_PEER.test(x);
}

export type V2SendRoute =
  | { route: 'v2'; mailboxId: string; plaintext: Uint8Array }
  | { route: 'v1-no-pass' }
  | { route: 'none-latched' }
  | { route: 'hold'; reason: 'latch-unknown' | 'store-unreadable' | 'bad-config' };

export interface V2SendDeps {
  /** The owner's outbound list as the store reads it. A LOCKED store throws; an unreadable list is a state, never "absent". */
  readOutbound: (owner: string) => Promise<{ state: 'absent' } | { state: 'unreadable' } | { state: 'ok'; value: readonly OutboundGatePass[] }>;
  /** The LIVE latch for a canonical id: true = latched, false = not, null (or a throw) = unknown. No default exists that says "not latched". */
  isLatched: (peer: string) => Promise<boolean | null>;
  /** A fresh 16-byte nonce per message; the platform CSPRNG when omitted. */
  nonce?: () => Uint8Array;
}

const bytesOfHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));

type PlanArgs = { owner: string; peer: string; body: Uint8Array; now: number; config: V2GateConfig; deps: V2SendDeps };

export async function planV2Send(a: PlanArgs): Promise<V2SendRoute> {
  return planWith(a, buildGatedPlaintext);
}

/** TESTS ONLY: the planner with a chosen frame builder, so a test can watch the buffers it is handed. No shipped file references this; the public planner always passes the real builder. */
export async function _planV2SendWithFrameBuilderForTests(a: PlanArgs, build: typeof buildGatedPlaintext): Promise<V2SendRoute> {
  return planWith(a, build);
}

/** A9: the copies of a secret made for one send do not outlive it. */
const wipe = (...bufs: Uint8Array[]): void => {
  for (const b of bufs) b.fill(0);
};

async function planWith(a: PlanArgs, build: typeof buildGatedPlaintext): Promise<V2SendRoute> {
  const { owner, peer, body, now, config, deps } = a;
  if (!deps || typeof deps.readOutbound !== 'function' || typeof deps.isLatched !== 'function') throw new Error('the planner needs its store and latch ports: there is no default');
  if (!isCanonicalPeerId(owner)) throw new Error('the owner is not a canonical durable id (64 lower-case hex): a caller bug; the store would look under another key and answer "absent" for everyone');
  if (!isCanonicalPeerId(peer)) throw new Error('the peer is not a canonical durable id (64 lower-case hex): a caller bug, never "no pass"');
  if (!(body instanceof Uint8Array)) throw new TypeError('the body must be bytes');
  if (typeof now !== 'number' || !Number.isSafeInteger(now) || now < 0) throw new Error('the time must be a whole number of milliseconds, 0 or more');
  const read = await deps.readOutbound(owner);
  if (read.state === 'unreadable') return { route: 'hold', reason: 'store-unreadable' };
  let latched: boolean | null;
  try {
    latched = await deps.isLatched(peer);
  } catch {
    latched = null;
  }
  if (latched === true) return { route: 'none-latched' };
  if (latched !== false) return { route: 'hold', reason: 'latch-unknown' };
  const row = read.state === 'ok' ? read.value.find((e) => e.peer === peer) : undefined;
  if (!row) return { route: 'v1-no-pass' };
  let cfg: V2GateConfig;
  try {
    cfg = checkConfig(config);
  } catch {
    return { route: 'hold', reason: 'bad-config' };
  }
  const nonce = (deps.nonce ?? newMsgNonce)();
  const pass = bytesOfHex(row.pass);
  const passId = bytesOfHex(row.passId);
  let plaintext: Uint8Array;
  try {
    plaintext = build(pass, passId, row.peerMailboxId, epochOf(now, cfg.epochMs), nonce, body);
  } finally {
    wipe(pass, passId); // also when the frame builder throws
  }
  return { route: 'v2', mailboxId: row.peerMailboxId, plaintext };
}
