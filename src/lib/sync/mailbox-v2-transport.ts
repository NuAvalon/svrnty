// src/lib/sync/mailbox-v2-transport.ts
// The v2 CLIENT TRANSPORT, DARK. The owner's v2 mailbox id and auth keypair come from the stored root; a poll and an ack are signed for it; and the GATE the client applies to every
// envelope it opens: the client is the authority, the relay only a filter. Nothing imports this yet, and the flag below is false in every shipped app.
//
// The poll set is the CURRENT (generation, counter) id only (rotation, which must drain the old id before its secret is dropped, is a later slice). A v2 mailbox is hybrid-only: anything
// that is not a hybrid package is a policy drop, and a failed hybrid open never falls back to the classical leg (that would bypass the gate).
import { loadMailboxAuthRoot } from '@/lib/identity/client-store';
import { deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { deriveMailboxIdV2, isMailboxIdV2, signOwnerRequestV2, type MailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { decideGated, type GateBookEntry, type GateDedupeStore, type GateDropReason } from '@/lib/crypto/gate-frame';
import { asGatedEnvelopePackage, type GatedEnvelopePackage } from './hybrid-dual-read';
import { isKnowLive } from '@/lib/trust/know-live';

/** The client flag: Know's one switch (trust/know-live.ts), false in every shipped app. The relay has its own flag, off and untouched. */
export function isMailboxV2Live(): boolean {
  return isKnowLive();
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
/** The relay's own default is RELAY_ENVELOPE_HOLD_MS (relay-hold.ts, 30 days; RELAY_ENVELOPE_TTL_MS overrides it); this is the stated ceiling the client will accept for it. */
export const MAX_ENVELOPE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

/** The gate's two lengths. REQUIRED, no defaults: validated strictly when a session is made. */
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

export type GateReason = GateDropReason | 'not-hybrid' | 'not-opened' | 'pass-full' /* the sealed replay store is under pressure and this pass holds its share of it */;
/** POLICY: the envelope is refused for what it is (ack it, count it, keep no record). FAULT: this device could not decide (do NOT ack; the next cycle retries). */
export type GateVerdict = { kind: 'policy'; reason: GateReason; passId?: string /* only with 'epoch-window' and 'pass-full': whose letter it is, for the bound per pass; never logged or stored */ } | { kind: 'fault'; cause: 'book' | 'dedupe' | 'opener' | 'gate' | 'clock' }
  /** LEFT: the gate would take it, but this tab can't apply its type now (SessionArgs.takes). Nothing was claimed and nothing is held against anybody: it stays for the tab that can. */
  | { kind: 'left' };

/** What the session says about a blob it has decided: the verdict, or {kind:'accepted'} when the gate CLEARED it. null (from verdictOf) means the session never decided it. */
export type GateAnswer = GateVerdict | { kind: 'accepted' };

export interface GateSession {
  /** An opener that opens with `open`, applies the gate, and returns the BODY (frame stripped) or null. One decision per envelope, however many seams open it. */
  wrap<P extends GatedEnvelopePackage>(open: (pkg: P) => Promise<Uint8Array | null>): (pkg: P) => Promise<Uint8Array | null>;
  /** What this session decided about one blob: {kind:'accepted'} = the gate cleared it (a body is held); a verdict = refused (policy) or undecidable here (fault); null = the session NEVER decided this blob (unseen). A non-package blob is a policy drop ('not-hybrid'). Policy drops are counted when asked. */
  verdictOf(blob: string): GateAnswer | null;
  /** The id of the pass that CLEARED this blob (32 lower-case hex), or null when the gate did not clear it. Counts nothing. */
  passOf(blob: string): string | null;
  /** Policy drops by reason since the last call (numbers only), then cleared. */
  takeCounts(): Record<string, number>;
  /** The consume side tells the session which APPLIED-ENVELOPE id (relay, mailbox, relay envelope id, blob hash) a blob has: the persisted claim's env. With the in-memory store this is a no-op. */
  bind(blob: string, env: string): void;
  /** After the envelope's apply is DURABLE and before its ack: settle the persisted claim this session made for the blob (pending -> done). A blob this session did not claim is a no-op; a failure REJECTS (the caller must not ack). */
  settle(blob: string): Promise<void>;
  /** True when this tab can take letters of a type it was given a question for (SessionArgs.takes), now: the same questions that decide 'left', so the two can't say different things. */
  takesLeft(): boolean;
}

/**
 * The persisted replay store, by SHAPE (the owner's real persisted store satisfies it; this module imports nothing of it). claim answers 'won' (this envelope owns the row now), 'duplicate' (a record holds it: ack,
 * never apply), 'busy' (another envelope's lease is live: not acked, retried) or 'pass-full' (this contact holds its share of a store under pressure: waits, under the bound per pass) and THROWS on a fault (a stale salt, a locked store, a full one); settle turns a pending row into done.
 */
export interface PersistedReplay {
  claim(a: { passId: Uint8Array; nonce: Uint8Array; env: string; nowEpoch: number; keepUntilEpoch: number }): Promise<'won' | 'duplicate' | 'busy' | 'pass-full'>;
  settle(a: { passId: Uint8Array; nonce: Uint8Array; env: string; nowEpoch: number }): Promise<void>;
}

interface SessionArgs {
  mailboxId: string;
  config: V2GateConfig;
  book: () => Promise<readonly GateBookEntry[]>;
  /** EXACTLY ONE of the two replay stores: the in-memory one (every existing caller) or the persisted one. */
  dedupe?: GateDedupeStore;
  persisted?: PersistedReplay;
  /**
   * "Can THIS TAB apply a letter of this type now?", for the types that only one tab at a time may apply. Asked after the gate accepted and BEFORE the replay claim: a letter claimed by a tab that
   * can't apply it would look busy to the tab that can, for minutes. The question gets no argument: nothing in a letter decides which tab takes it. Anything but `true`, a throw too, is "no".
   * It is a hint: whoever applies asks again under its own lock. ONE lock for all types in here: with two, a yes for one would bring a full round per poll for the letters of the other. Only with the persisted store: the in-memory one has claimed by then. A type that is not in here is never asked about.
   */
  takes?: ReadonlyMap<string, () => boolean>;
}

const hexBytes = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
/** The key the gate hands its replay store is `<pass id hex>.<nonce hex>`, 16 bytes each. The persisted claim is made under the BYTES of those two parts, so a key of any other shape is never claimed (null): hexBytes alone turns non-hex into 0 without a word. */
const KEY_PART = /^(?:[0-9a-f]{2}){16}$/;
function parseRecordedKey(key: string): { passId: Uint8Array; nonce: Uint8Array } | null {
  const parts = key.split('.');
  if (parts.length !== 2 || !KEY_PART.test(parts[0]) || !KEY_PART.test(parts[1])) return null;
  return { passId: hexBytes(parts[0]), nonce: hexBytes(parts[1]) };
}

type Decision = { body: Uint8Array; passId: string } | { verdict: GateVerdict };
/** The `type` of an accepted body, or null when it is not a JSON object with one. */
function typeOfBody(body: Uint8Array): string | null {
  try {
    const wire = JSON.parse(new TextDecoder().decode(body)) as { type?: unknown } | null;
    return wire && typeof wire === 'object' && typeof wire.type === 'string' ? wire.type : null;
  } catch {
    return null;
  }
}
/** Only exactly `true` is a yes. */
function saysYes(ask: () => boolean): boolean {
  try {
    return ask() === true;
  } catch {
    return false;
  }
}
/** False for a type somebody registered whose question does not answer yes. */
function takenHere(takes: ReadonlyMap<string, () => boolean>, body: Uint8Array): boolean {
  const type = typeOfBody(body);
  const ask = type === null ? undefined : takes.get(type);
  return !ask || saysYes(ask);
}

/** A clock fault decided nothing about the envelope, so the session decides it again on the next ask. */
const isClockFault = (d: Decision): boolean => 'verdict' in d && d.verdict.kind === 'fault' && d.verdict.cause === 'clock';

function makeSession(a: SessionArgs, now: () => number, gate: typeof decideGated = decideGated): GateSession {
  if (!a || !isMailboxIdV2(a.mailboxId)) throw new Error('the gate needs a v2 mailbox id');
  const config = checkConfig(a.config);
  if (typeof a.book !== 'function') throw new Error('the gate needs the book of passes');
  const persisted = a.persisted;
  if (persisted !== undefined) {
    if (a.dedupe !== undefined) throw new Error('the gate takes ONE replay store: the in-memory one or the persisted one, not both');
    if (!persisted || typeof persisted.claim !== 'function' || typeof persisted.settle !== 'function') throw new Error('the gate needs a replay store with claim and settle');
  } else if (!a.dedupe || typeof a.dedupe.claim !== 'function') throw new Error('the gate needs a replay store');
  const takes = a.takes && a.takes.size > 0 ? a.takes : null;
  if (takes && !persisted) throw new Error('a letter can only be left for another tab with the persisted replay store');
  const memo = new Map<string, Decision>();
  const envs = new Map<string, string>(); // the applied-envelope id the consume side bound per blob (persisted mode)
  const claimed = new Map<string, { passId: Uint8Array; nonce: Uint8Array; env: string; nowEpoch: number; settled: boolean }>();
  let counts: Record<string, number> = {};
  const keyOf = (pkg: { epk: string; nonce: string }): string => `${pkg.epk}.${pkg.nonce}`;

  async function decide<P extends GatedEnvelopePackage>(pkg: P, open: (pkg: P) => Promise<Uint8Array | null>): Promise<Decision> {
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
    // ONE per envelope, created here and never shared: in persisted mode it is a tentative YES that remembers the key (the replay claim is the gate's LAST check, so a yes means every other check passed).
    let recorded: { key: string; n: number; u: number } | null = null;
    const dedupe: GateDedupeStore = persisted
      ? { claim: (k, n, u) => { recorded = { key: k, n, u }; return true; } }
      : {
          claim: (k, n, u) => {
            try {
              return a.dedupe!.claim(k, n, u);
            } catch (e) {
              claimFailed = true;
              throw e;
            }
          },
        };
    try {
      const r = gate({ plaintext: bytes, mailboxId: a.mailboxId, nowEpoch, epochMs: config.epochMs, envelopeTtlMs: config.envelopeTtlMs, book, dedupe });
      if (!r.accept) return { verdict: r.reason === 'epoch-window' ? { kind: 'policy', reason: r.reason, passId: r.passId } : { kind: 'policy', reason: r.reason } };
      if (!persisted) return { body: r.body, passId: r.passId };
      // Persisted: ONLY NOW (the gate accepted) is the persisted claim asked. No env bound = fail CLOSED, the claim is never asked.
      const env = envs.get(keyOf(pkg));
      const rec = recorded as { key: string; n: number; u: number } | null;
      if (!env || !rec) return { verdict: { kind: 'fault', cause: 'gate' } };
      const parsed = parseRecordedKey(rec.key);
      if (!parsed) return { verdict: { kind: 'fault', cause: 'gate' } }; // the gate's key format moved: held, never claimed under garbage bytes
      if (takes && !takenHere(takes, r.body)) return { verdict: { kind: 'left' } };
      const { passId, nonce } = parsed;
      let answer: 'won' | 'duplicate' | 'busy' | 'pass-full';
      try {
        answer = await persisted.claim({ passId, nonce, env, nowEpoch: rec.n, keepUntilEpoch: rec.u });
      } catch {
        return { verdict: { kind: 'fault', cause: 'dedupe' } }; // a stale salt, a locked store, a full one: held, retried, NOT acked
      }
      if (answer === 'duplicate') return { verdict: { kind: 'policy', reason: 'duplicate' } };
      if (answer === 'pass-full') return { verdict: { kind: 'policy', reason: 'pass-full', passId: r.passId } };
      if (answer !== 'won') return { verdict: { kind: 'fault', cause: 'dedupe' } }; // busy, or anything we do not know: not acked, retried
      claimed.set(keyOf(pkg), { passId, nonce, env, nowEpoch: rec.n, settled: false });
      return { body: r.body, passId: r.passId };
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
    bind(blob, env) {
      const p = asGatedEnvelopePackage(blob);
      if (p && typeof env === 'string' && env.length > 0) envs.set(keyOf(p), env);
    },
    async settle(blob) {
      if (!persisted) return;
      const p = asGatedEnvelopePackage(blob);
      const c = p ? claimed.get(keyOf(p)) : undefined;
      if (!c || c.settled) return;
      await persisted.settle({ passId: c.passId, nonce: c.nonce, env: c.env, nowEpoch: c.nowEpoch });
      c.settled = true;
    },
    verdictOf(blob) {
      const pkg = asGatedEnvelopePackage(blob);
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
    passOf(blob) {
      const pkg = asGatedEnvelopePackage(blob);
      const d = pkg ? memo.get(keyOf(pkg)) : undefined;
      return d && 'body' in d ? d.passId : null;
    },
    takesLeft: () => takes !== null && [...takes.values()].some(saysYes),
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
export function _createGateSessionWithClockForTests(a: SessionArgs, now: () => number, gate?: typeof decideGated): GateSession {
  return makeSession(a, now, gate);
}
