// src/lib/sync/send-contact-update.ts
// The SEND composer for 0.4 contact.update — the sender counterpart of consume-mailbox.ts. When the
// card owner edits a method, this signs the change ONCE and produces one encrypted, addressed deposit
// per recipient for the return-channel mailbox. It is PURE (no fetch): it returns the deposit tuples;
// the caller (ContactMethodReviseDialog's sendFn) POSTs each to /api/relay/envelope. Kept fetch-free so
// it is unit-testable and the UI injects the owner identity + the recipient lookup.
//
// SECURITY SHAPE (why this is safe):
//  • SIGN ONCE — the signature is over the envelope, so it is identical for every recipient; each
//    recipient's verifyIncomingContactUpdate checks it against the sender's card they already hold
//    (authenticity + I-7 tamper-evidence). buildAndSign enforces the field firewall + honest manifest,
//    so an unsendable change fails LOUD here before anything is encrypted.
//  • ENCRYPT PER-RECIPIENT — encryptContactUpdateTo(signed, recipient pubkey) → opaque armored blob;
//    the relay stores ciphertext only (custody / I-1: it cannot read contacts or reconstruct the edge).
//  • ADDRESS by deriveMailboxId(recipient fingerprint) — the same deterministic mailbox id the
//    recipient polls with (documented-leak bounded by I-4).
//  • A BLOCK IS FINAL — every recipient is checked against the caller's RecipientGate (the book as it stands at send time) before
//    anything is encrypted for them. The gate is a required argument, so no caller can leave it out, whatever list it was handed.
//  • FAIL-CLOSED PER RECIPIENT — a recipient with no usable public key is SKIPPED and reported, NEVER
//    sent to in a downgraded/cleartext form; and one recipient's key error never aborts the batch.

import { deriveMailboxId } from '../relay/mailbox-auth';
import { encryptContactUpdateTo, contactUpdateWireBytes } from './contact-update-envelope';
import { routeV2Send, frameFromPlan, type RoutePorts, type RouteGate } from './v2-send-route';
import { buildAndSignContactUpdate, type BuildContactUpdateArgs } from '../trust/contact-update-sign';
import type { RecipientGate } from './contact-update-gate';

/** The card owner's signing identity (from the unlocked vault). pq secret present ⇒ hybrid suite. */
export interface ContactUpdateOwner {
  fingerprint: string;
  epoch: number;
  privateKeyArmored: string;
  passphrase: string;
  pqSigningSecretKey?: Uint8Array;
}

/** A recipient who holds the owner's card: fingerprint (→ mailbox) + armored pubkey (→ encrypt-to). */
export interface ContactUpdateRecipient {
  fingerprint: string;
  publicKeyArmored: string;
  /** The recipient's verified ML-KEM-1024 pubkey (base64). Present ⇒ the deposit is sealed PQ-hybrid
   *  (HNDL). ABSENT ⇒ fail-closed: the recipient is SKIPPED (reason 'no-pq-kem'), never downgraded. */
  pqKemPublicKey?: string;
}

/** One ready-to-POST deposit for /api/relay/envelope. */
export interface ContactUpdateDeposit {
  mailbox_id: string;
  blob: string;
}

/** The batch result — honest per-recipient accounting so the UI can say "sent to N of M" truthfully. */
export interface ContactUpdateSendPlan {
  deposits: ContactUpdateDeposit[];
  /** 'held' (4d-3a, v2 only): the route helper held this recipient (a local fault, e.g. an unreadable store); NOT final, unlike 'blocked': the next send re-plans it from scratch. */
  skipped: Array<{ fingerprint: string; reason: 'bad-fingerprint' | 'blocked' | 'no-public-key' | 'no-pq-kem' | 'encrypt-failed' | 'held' }>;
}

/** DARK (4d-3a): the explicit switch for a v2 (gated) send. Absent = today's v1 deposits, byte for byte, and the route helper is never called. Nothing in the app passes it. `route` is a test seam. */
export interface ContactUpdateRouteOpts {
  v2?: { gate: RouteGate; ports?: RoutePorts };
  route?: typeof routeV2Send;
}

/** The change the owner is publishing: the delta + the NEW monotonic card version. */
export interface ContactUpdateChange {
  version: number;
  delta: Record<string, unknown>;
  updated_at?: string; // inject for determinism; else now()
}

/**
 * Sign the change ONCE and produce one encrypted, addressed deposit per recipient. Pure — the caller
 * POSTs each {mailbox_id, blob} to /api/relay/envelope. A recipient without a usable public key is
 * SKIPPED (reported), never sent to in a downgraded form (fail-closed per recipient); a single
 * recipient's encrypt error is reported and does not abort the rest of the batch.
 *
 * Throws (does NOT partially send) if the change itself is unsendable — buildAndSign rejects it (field outside the allowlist,
 * empty delta, junk version) — or if the recipient check is missing or throws: a whole-update failure, before any deposit.
 */
export async function buildContactUpdateDeposits(
  change: ContactUpdateChange,
  owner: ContactUpdateOwner,
  recipients: ContactUpdateRecipient[],
  admit: RecipientGate,
  routeOpts: ContactUpdateRouteOpts = {},
): Promise<ContactUpdateSendPlan> {
  if (typeof admit !== 'function') throw new Error('refusing to send a contact update without a recipient check');
  const route = routeOpts.route ?? routeV2Send;
  const args: BuildContactUpdateArgs = {
    fingerprint: owner.fingerprint,
    epoch: owner.epoch,
    version: change.version,
    delta: change.delta,
    updated_at: change.updated_at,
  };

  // Sign once. buildAndSign enforces the firewall + honest manifest → an unsendable change throws
  // here (whole-update failure) before we encrypt or address anything.
  const signed = await buildAndSignContactUpdate(
    args,
    owner.privateKeyArmored,
    owner.passphrase,
    owner.pqSigningSecretKey,
  );

  const deposits: ContactUpdateDeposit[] = [];
  const skipped: ContactUpdateSendPlan['skipped'] = [];

  for (const r of recipients) {
    if (typeof r.fingerprint !== 'string' || r.fingerprint.length === 0) {
      skipped.push({ fingerprint: String(r?.fingerprint), reason: 'bad-fingerprint' });
      continue;
    }
    if (!admit(r.fingerprint)) {
      skipped.push({ fingerprint: r.fingerprint, reason: 'blocked' });
      continue;
    }
    if (typeof r.publicKeyArmored !== 'string' || r.publicKeyArmored.length === 0) {
      // No key ⇒ we cannot E2E-encrypt to them. SKIP — never send cleartext/downgraded.
      skipped.push({ fingerprint: r.fingerprint, reason: 'no-public-key' });
      continue;
    }
    if (typeof r.pqKemPublicKey !== 'string' || r.pqKemPublicKey.length === 0) {
      // fail-closed: no pq_kem → skip, never downgrade (HNDL). A legacy/classical/RSA-only recipient with
      // no verified ML-KEM-1024 pubkey is SKIPPED (reported), NOT sealed classically on the wire.
      skipped.push({ fingerprint: r.fingerprint, reason: 'no-pq-kem' });
      continue;
    }
    // 4d-3a (DARK): ONE route call per recipient, with the real bytes. Nothing stateful precedes the seal here (no ratchet), so there is no pre-flight: the path is chosen once.
    // A hold is a per-recipient skip, never a throw and never v1; blocked is final; a typo of a canonical id THROWS out of the helper (a caller bug, before any POST).
    let plan: Extract<Awaited<ReturnType<typeof routeV2Send>>, { kind: 'v2' }> | undefined;
    let planned: Uint8Array | undefined;
    if (routeOpts.v2) {
      planned = contactUpdateWireBytes(signed);
      const routed = await route({ owner: owner.fingerprint, peer: r.fingerprint, body: planned, now: Date.now(), gate: routeOpts.v2.gate, ports: routeOpts.v2.ports });
      if (routed.kind === 'blocked') {
        skipped.push({ fingerprint: r.fingerprint, reason: 'blocked' });
        continue;
      }
      if (routed.kind === 'hold') {
        skipped.push({ fingerprint: r.fingerprint, reason: 'held' });
        continue;
      }
      if (routed.kind === 'v2') plan = routed;
    }
    try {
      const blob = await encryptContactUpdateTo(signed, r.publicKeyArmored, r.pqKemPublicKey, plan ? frameFromPlan(plan, planned!) : undefined);
      deposits.push({ mailbox_id: plan ? plan.mailboxId : deriveMailboxId(r.fingerprint), blob });
    } catch {
      // A malformed/unreadable recipient key must not abort the batch.
      skipped.push({ fingerprint: r.fingerprint, reason: 'encrypt-failed' });
    }
  }

  return { deposits, skipped };
}

/** Hard limit for one relay deposit. A relay that never answers counts as a refusal instead of stopping the queue until a reload. */
export const CONTACT_UPDATE_DEPOSIT_TIMEOUT_MS = 30_000;

/** Outcome of actually POSTing the deposits — honest per-recipient accounting for a "sent to N of M" UI. */
export interface SendContactUpdateResult {
  /** mailbox_ids that accepted the deposit (relay 200). */
  deposited: string[];
  /** recipients skipped before POST (no/bad key) — carried from buildContactUpdateDeposits. */
  skipped: ContactUpdateSendPlan['skipped'];
  /** deposits whose POST failed (relay non-2xx or network error) — retryable, not a crypto failure. */
  failed: Array<{ mailbox_id: string; status: number | string }>;
}

/**
 * The drop-in: sign once, encrypt per-recipient, and POST each deposit to the return-channel mailbox.
 * The "mailbox deposit" the stub reserves. Pure of UI concern — the caller (dialog) supplies
 * change/owner/recipients and maps this result to its own UX. Each POST is independent: one failure is
 * collected, never aborts the batch (at-least-once; the recipient's version floor makes re-send idempotent).
 * Throws only if the change itself is unsendable (buildContactUpdateDeposits' firewall) — before any POST.
 */
export async function sendContactUpdate(
  change: ContactUpdateChange,
  owner: ContactUpdateOwner,
  recipients: ContactUpdateRecipient[],
  admit: RecipientGate,
  opts: { fetchImpl?: typeof fetch; relayBase?: string; depositTimeoutMs?: number } & ContactUpdateRouteOpts = {},
): Promise<SendContactUpdateResult> {
  const doFetch = opts.fetchImpl ?? fetch;
  const relayBase = opts.relayBase ?? '/api/relay';

  const { deposits, skipped } = await buildContactUpdateDeposits(change, owner, recipients, admit, { v2: opts.v2, route: opts.route });

  const deposited: string[] = [];
  const failed: SendContactUpdateResult['failed'] = [];
  for (const d of deposits) {
    const timeoutMs = opts.depositTimeoutMs ?? CONTACT_UPDATE_DEPOSIT_TIMEOUT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : undefined;
      const timeout = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          controller?.abort();
          reject(new Error('deposit-timeout'));
        }, timeoutMs);
      });
      const posted = doFetch(`${relayBase}/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mailbox_id: d.mailbox_id, blob: d.blob }),
        signal: controller?.signal,
      });
      const res = await Promise.race([posted, timeout]);
      if (res.ok) deposited.push(d.mailbox_id);
      else failed.push({ mailbox_id: d.mailbox_id, status: res.status });
    } catch (e) {
      failed.push({ mailbox_id: d.mailbox_id, status: e instanceof Error && e.message === 'deposit-timeout' ? 'timeout' : 'network-error' });
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  return { deposited, skipped, failed };
}
