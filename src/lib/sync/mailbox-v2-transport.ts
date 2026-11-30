// src/lib/sync/mailbox-v2-transport.ts
// The v2 CLIENT TRANSPORT, DARK. The owner's v2 mailbox id and auth keypair come from the stored root; a poll and an ack are signed for it; and the GATE the client applies to every
// envelope it opens: the client is the authority, the relay only a filter. Nothing imports this yet, and the flag below is a constant false.
//
// The poll set is the CURRENT (generation, counter) id only (rotation, which must drain the old id before its secret is dropped, is a later slice). A v2 mailbox is hybrid-only: anything
// that is not a hybrid package is a policy drop, and a failed hybrid open never falls back to the classical leg (that would bypass the gate).
import { loadMailboxAuthRoot } from '@/lib/identity/client-store';
import { deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { deriveMailboxIdV2, isMailboxIdV2, signOwnerRequestV2, type MailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { decideGated, type GateBookEntry, type GateDedupeStore, type GateDropReason } from '@/lib/crypto/gate-frame';
import { asMailboxEnvelopePackage, type EnvelopeOpener } from './hybrid-dual-read';

/** The client flag. A constant false: turning v2 on is its own reviewed change, after the end-to-end gate (the relay's own flag stays off and untouched). */
export function isMailboxV2Live(): boolean {
  return false;
}

// ── the owner's v2 mailbox ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

export interface OwnMailboxV2 {
  readonly mailboxId: string;
  readonly generation: number;
  readonly counter: number;
  signPoll(now: number): Promise<Record<string, string>>;
  signAck(envelopeIds: string[], now: number): Promise<Record<string, string>>;
  /** Zero both secret keys. Idempotent. After it, signing throws. */
  drop(): void;
}

const SECRETS = new WeakMap<OwnMailboxV2, MailboxAuthKeypair>();

/** TESTS ONLY: the two secret buffers, so a test can see they are zero after the drop. No shipped file references this. */
export function _secretBuffersForTests(own: OwnMailboxV2): Uint8Array[] {
  const kp = SECRETS.get(own);
  if (!kp) throw new Error('not a mailbox of this module');
  return [kp.edSecretKey, kp.dsaSecretKey];
}

/**
 * The owner's v2 mailbox from the stored root, at the stored (generation, counter). Null only when NO root is stored. Locked or an unreadable record THROWS (loadMailboxAuthRoot): an
 * unreadable record is never "no mailbox". The caller MUST drop it (use withOwnMailboxV2, which does so in a finally).
 */
export async function deriveOwnMailboxV2(fingerprint: string): Promise<OwnMailboxV2 | null> {
  return deriveOwn(fingerprint, { deriveKeypair: deriveMailboxAuthKeypairV2, deriveId: deriveMailboxIdV2 });
}

interface DeriveFns {
  deriveKeypair: (root: Uint8Array, counter: number) => MailboxAuthKeypair;
  deriveId: (keypair: MailboxAuthKeypair) => string;
}

/** TESTS ONLY: the derivation with chosen derive functions, so a test can make one throw. No shipped file references this. */
export function _deriveOwnMailboxV2WithForTests(fingerprint: string, fns: DeriveFns): Promise<OwnMailboxV2 | null> {
  return deriveOwn(fingerprint, fns);
}

async function deriveOwn(fingerprint: string, fns: DeriveFns): Promise<OwnMailboxV2 | null> {
  const rec = await loadMailboxAuthRoot(fingerprint);
  if (rec === null) return null;
  let keypair: MailboxAuthKeypair;
  try {
    keypair = fns.deriveKeypair(rec.root, rec.counter);
  } finally {
    rec.root.fill(0); // the loaded copy of the root is not needed past the derive, and is zeroed also when the derive throws
  }
  let handedOut = false;
  try {
    const mailboxId = fns.deriveId(keypair);
    let dropped = false;
    const own: OwnMailboxV2 = {
      mailboxId,
      generation: rec.generation,
      counter: rec.counter,
      signPoll: async (now) => {
        if (dropped) throw new Error('this mailbox was dropped: its keys are zeroed');
        return signOwnerRequestV2({ keypair, op: 'poll', now }).headers;
      },
      signAck: async (envelopeIds, now) => {
        if (dropped) throw new Error('this mailbox was dropped: its keys are zeroed');
        return signOwnerRequestV2({ keypair, op: 'ack', now, envelopeIds }).headers;
      },
      drop() {
        dropped = true;
        keypair.edSecretKey.fill(0);
        keypair.dsaSecretKey.fill(0);
      },
    };
    SECRETS.set(own, keypair);
    handedOut = true;
    return own;
  } finally {
    if (!handedOut) {
      // the object was never returned, so nobody can drop it: the keypair is zeroed here
      keypair.edSecretKey.fill(0);
      keypair.dsaSecretKey.fill(0);
    }
  }
}

/** Derive, run one cycle, and ZERO the secrets in a finally, also when the cycle throws. Null (the cycle does not run) when no root is stored. */
export async function withOwnMailboxV2<T>(fingerprint: string, cycle: (own: OwnMailboxV2) => Promise<T>): Promise<T | null> {
  const own = await deriveOwnMailboxV2(fingerprint);
  if (own === null) return null;
  try {
    return await cycle(own);
  } finally {
    own.drop();
  }
}

// ── the gate ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

export const MIN_EPOCH_MS = 1000;
export const MAX_EPOCH_MS = 31 * 24 * 60 * 60 * 1000;
/** The relay's own default is 7 days (RELAY_ENVELOPE_TTL_MS); this is the stated ceiling the client will accept for it. */
export const MAX_ENVELOPE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

/** The gate's two lengths. REQUIRED, no defaults (the epoch length is the maintainer's pending choice): validated strictly when a session is made. */
export interface V2GateConfig {
  epochMs: number;
  envelopeTtlMs: number;
}

/** The ONE epoch function: whole epochs since the unix epoch. Senders must use this same function. */
export function epochOf(nowMs: number, epochMs: number): number {
  return Math.floor(nowMs / epochMs);
}

export function checkConfig(c: unknown): V2GateConfig {
  if (!c || typeof c !== 'object') throw new Error('the gate config is required: there are no defaults');
  const { epochMs, envelopeTtlMs } = c as Record<string, unknown>;
  if (typeof epochMs !== 'number' || !Number.isSafeInteger(epochMs) || epochMs < MIN_EPOCH_MS || epochMs > MAX_EPOCH_MS) throw new Error('epochMs must be a whole number of ms within the stated bounds');
  if (typeof envelopeTtlMs !== 'number' || !Number.isSafeInteger(envelopeTtlMs) || envelopeTtlMs < 1 || envelopeTtlMs > MAX_ENVELOPE_TTL_MS) throw new Error('envelopeTtlMs must be a whole number of ms within the stated bounds');
  return { epochMs, envelopeTtlMs };
}

/**
 * The replay records, in memory. A live record refuses a repeat (false: a REAL duplicate, safe to ack); an expired one is free again and is pruned; a store FULL of live records THROWS:
 * evicting a live record would reopen its replay, and answering false would read as "duplicate", be acked and lose a legitimate message. A throw is a FAULT: not acked, retried.
 * In memory means a reload forgets: the persisted, sealed store is a named precondition of turning v2 on, not a later nicety.
 */
export function createGateReplayStore(cap = 100_000): GateDedupeStore {
  if (!Number.isSafeInteger(cap) || cap < 1) throw new Error('the replay store needs a positive whole capacity');
  const live = new Map<string, number>();
  return {
    claim(key: string, nowEpoch: number, keepUntilEpoch: number): boolean {
      const held = live.get(key);
      if (held !== undefined) {
        if (held > nowEpoch) return false;
        live.delete(key);
      }
      if (live.size >= cap) {
        for (const [k, until] of live) if (until <= nowEpoch) live.delete(k);
        if (live.size >= cap) throw new Error('the replay store is full of live records');
      }
      live.set(key, keepUntilEpoch);
      return true;
    },
  };
}

export type GateReason = GateDropReason | 'not-hybrid' | 'not-opened';
/** POLICY: the envelope is refused for what it is (ack it, count it, keep no record). FAULT: this device could not decide (do NOT ack; the next cycle retries). */
export type GateVerdict = { kind: 'policy'; reason: GateReason } | { kind: 'fault'; cause: 'book' | 'dedupe' | 'opener' | 'gate' | 'clock' };

/** What the session says about a blob it has decided: the verdict, or {kind:'accepted'} when the gate CLEARED it. null (from verdictOf) means the session never decided it. */
export type GateAnswer = GateVerdict | { kind: 'accepted' };

export interface GateSession {
  /** An opener that opens with `open`, applies the gate, and returns the BODY (frame stripped) or null. One decision per envelope, however many seams open it. */
  wrap(open: EnvelopeOpener): EnvelopeOpener;
  /** What this session decided about one blob: {kind:'accepted'} = the gate cleared it (a body is held); a verdict = refused (policy) or undecidable here (fault); null = the session NEVER decided this blob (unseen). A non-package blob is a policy drop ('not-hybrid'). Policy drops are counted when asked. */
  verdictOf(blob: string): GateAnswer | null;
  /** Policy drops by reason since the last call (numbers only), then cleared. */
  takeCounts(): Record<string, number>;
}

interface SessionArgs {
  mailboxId: string;
  config: V2GateConfig;
  book: () => Promise<readonly GateBookEntry[]>;
  dedupe: GateDedupeStore;
}

type Decision = { body: Uint8Array } | { verdict: GateVerdict };
/** A clock fault decided nothing about the envelope, so the session decides it again on the next ask. */
const isClockFault = (d: Decision): boolean => 'verdict' in d && d.verdict.kind === 'fault' && d.verdict.cause === 'clock';

function makeSession(a: SessionArgs, now: () => number): GateSession {
  if (!a || !isMailboxIdV2(a.mailboxId)) throw new Error('the gate needs a v2 mailbox id');
  const config = checkConfig(a.config);
  if (typeof a.book !== 'function') throw new Error('the gate needs the book of passes');
  if (!a.dedupe || typeof a.dedupe.claim !== 'function') throw new Error('the gate needs a replay store');
  const memo = new Map<string, Decision>();
  let counts: Record<string, number> = {};
  const keyOf = (pkg: { epk: string; nonce: string }): string => `${pkg.epk}.${pkg.nonce}`;

  async function decide(pkg: Parameters<EnvelopeOpener>[0], open: EnvelopeOpener): Promise<Decision> {
    // The device clock is read ONCE, before anything is opened. A clock that gives no whole epoch is a LOCAL fault: it is never held against an envelope.
    let nowEpoch: number;
    try {
      nowEpoch = epochOf(now(), config.epochMs);
    } catch {
      return { verdict: { kind: 'fault', cause: 'clock' } }; // a clock that THROWS is as local a fault as one that gives no whole epoch
    }
    if (!Number.isSafeInteger(nowEpoch) || nowEpoch < 0) return { verdict: { kind: 'fault', cause: 'clock' } };
    let bytes: Uint8Array | null;
    try {
      bytes = await open(pkg);
    } catch {
      return { verdict: { kind: 'fault', cause: 'opener' } };
    }
    if (bytes === null) return { verdict: { kind: 'policy', reason: 'not-opened' } };
    let book: readonly GateBookEntry[];
    try {
      book = await a.book();
      if (!Array.isArray(book)) throw new Error('the book is not a list');
    } catch {
      return { verdict: { kind: 'fault', cause: 'book' } };
    }
    let claimFailed = false;
    const dedupe: GateDedupeStore = {
      claim: (k, n, u) => {
        try {
          return a.dedupe.claim(k, n, u);
        } catch (e) {
          claimFailed = true;
          throw e;
        }
      },
    };
    try {
      const r = decideGated({ plaintext: bytes, mailboxId: a.mailboxId, nowEpoch, epochMs: config.epochMs, envelopeTtlMs: config.envelopeTtlMs, book, dedupe });
      return r.accept ? { body: r.body } : { verdict: { kind: 'policy', reason: r.reason } };
    } catch {
      return { verdict: { kind: 'fault', cause: claimFailed ? 'dedupe' : 'gate' } };
    }
  }

  return {
    wrap(open) {
      return async (pkg) => {
        const key = keyOf(pkg);
        let d = memo.get(key);
        if (!d || isClockFault(d)) {
          d = await decide(pkg, open);
          memo.set(key, d);
        }
        return 'body' in d ? d.body : null;
      };
    },
    verdictOf(blob) {
      const pkg = asMailboxEnvelopePackage(blob);
      if (!pkg) {
        counts['not-hybrid'] = (counts['not-hybrid'] ?? 0) + 1;
        return { kind: 'policy', reason: 'not-hybrid' };
      }
      const d = memo.get(keyOf(pkg));
      if (!d) return null;
      if ('body' in d) return { kind: 'accepted' };
      if (d.verdict.kind === 'policy') counts[d.verdict.reason] = (counts[d.verdict.reason] ?? 0) + 1;
      return d.verdict;
    },
    takeCounts() {
      const out = counts;
      counts = {};
      return out;
    },
  };
}

/** A gate session reading the real clock. */
export function createGateSession(a: SessionArgs): GateSession {
  return makeSession(a, () => Date.now());
}

/** TESTS ONLY: a gate session at a chosen clock (ms). No shipped file references this. */
export function _createGateSessionWithClockForTests(a: SessionArgs, now: () => number): GateSession {
  return makeSession(a, now);
}
