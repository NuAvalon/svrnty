// src/lib/trust/block-suppression.ts
/**
 * Piece-2 mutual-block — block → durable SUPPRESSION-record POPULATE (task #579; Archie do-no-harm gate
 * #159479/#159668; spec KB#92246; grounding KB#92281).
 *
 * WHAT IT IS: the write-path that makes the per-person BLOCK action populate F's durable, rotation-stable
 * owner-local suppression RECORD (suppression.ts) — the SOLE load-bearing emit-side source of "whom I've
 * gone private to". The per-contact `blocked` flag (piece-1) stays as defense-in-depth (it is UNIONed at the
 * emit callsite — suppression.ts §F3), but the durable_id-keyed RECORD is what survives key-rotation /
 * mailbox-rebuild / relay-transfer: it is F's vault data, keyed by the peer's CANONICAL fingerprint
 * (hex(SHA256(sign‖enc‖kem‖sig)) — fingerprint.ts, rotation-stable), not by any rotating UUID / mailbox_fp /
 * route_id. Block writes the person-entry; unblock removes the person-entry it wrote.
 *
 * A missing record suppresses everyone. Creation keeps global suppression on and the store
 * collects the other flagged people in the same attempt. An unreadable row is never replaced.
 *
 * DELIVERY-agnostic + DARK: this only writes an owner-local record that the (not-yet-wired) emit path reads;
 * with emit dark it is a no-live-effect populate. §C firewall: the record NEVER rides the wire.
 *
 * The store seam is INJECTED (defaults to the real client-store) so this is unit-testable IndexedDB-free —
 * mirrors know-layer-sync.ts's KnowOverlayStore pattern.
 */
import { updateSuppressionRecord } from '@/lib/identity/client-store';
import { BlockListUnreadableError } from './block-list-error';
import { canonicalPersonId } from '@/lib/trust/person-id';
import { suppressPerson, type SuppressionRecord } from '@/lib/trust/suppression';
import type { Decision, SealedRead, Update } from '@/lib/trust/suppression-restore';

/**
 * The one client-store call this helper needs, injected for tests (no IndexedDB): the ATOMIC update of the owner's suppression record. A Block or Unblock decided on a record read before a
 * restore merged its persons must not put the record back without them, so the change is never read-then-replace: the store commits only if the record is still what was read.
 */
export interface SuppressionStoreSeam {
  updateSuppression: (ownerFingerprint: string) => Update<SuppressionRecord>;
}

const defaultStore: SuppressionStoreSeam = { updateSuppression: updateSuppressionRecord };

export type BlockSuppressionOutcome =
  | 'added' // block → person durable_id added to the record (written)
  | 'removed' // unblock → person durable_id removed from the record (written)
  | 'already' // idempotent no-op: block an already-suppressed / unblock a non-suppressed person
  | 'no-durable-id' // keyless/gray contact (no canonical fingerprint) — nothing durable to suppress
  | 'no-list' // unblock on a device that holds no list at all: there is nothing to take the person off
  | 'skipped-fail-closed' // record unreadable (null) — do NOT reduce suppression on doubt (block still holds)
  | 'skipped-error'; // a write failed (e.g. session locked mid-op) — swallowed; block still holds, later retry

export interface BlockSuppressionResult {
  wrote: boolean;
  outcome: BlockSuppressionOutcome;
}

/**
 * Apply a block/unblock to F's durable suppression record.
 *
 * @param ownerFingerprint F's own fingerprint (the record owner / AAD binding).
 * @param peerDurableId    the peer's CANONICAL fingerprint (TrustEdge.peer_fingerprint /
 *                         ContactRecord.fingerprint = hex(SHA256(sign‖enc‖kem‖sig)); rotation-stable).
 * @param blocked          true = block (add person-entry); false = unblock (remove person-entry).
 * @param store            injectable store seam (defaults to the real client-store).
 *
 * Idempotent. Fail-closed (never reduces suppression on an unreadable record). Never throws — a write
 * failure is swallowed (the block still holds via the fail-closed record + the `blocked` flag), so callers
 * may `void` it alongside the existing reconcileAllowedOnConsentChange fire-and-forget.
 */
/**
 * The decision, on the record as the store read it. PURE: the atomic update can run it more than once (it decides again on a newer record when another write landed first). Only a Block can create a record.
 */
export function decideBlock(held: SealedRead<SuppressionRecord>, id: string, blocked: boolean): Decision<SuppressionRecord, BlockSuppressionOutcome> {
  if (held.state === 'unreadable') return { result: 'skipped-fail-closed' };
  if (held.state === 'absent' && !blocked) return { result: held.emptied ? 'skipped-fail-closed' : 'no-list' }; // a row that lost its value is damage: who was on it is unknown
  const rec = held.state === 'ok' ? held.value : { global: true, groups: [], persons: [] };
  // One person = one id: the record names a person by the canonical id (person-id.ts), whatever spelling the contact row carries, or the strict carry parser refuses the entry and the whole
  // record is left out of the sealed vault. An id the rule refuses is not a person: nothing is written.
  const person = canonicalPersonId(id);
  if (person === null) {
    if (blocked) return { result: 'no-durable-id' };
    // An Unblock is the owner's own act on that row, and the build that wrote the entry stored ANY non-empty id (trim + lower-case: a 40-hex row, a short prefix row): remove what equals it by that old
    // comparison, so the row's entry can still be cleared and the backup carries again. Nothing is written when no entry equals it.
    const old = id.trim().toLowerCase();
    if (!old) return { result: 'no-durable-id' };
    const kept = rec.persons.filter((p) => p.trim().toLowerCase() !== old);
    return kept.length === rec.persons.length ? { result: 'no-durable-id' } : { write: { ...rec, persons: kept }, result: 'removed' };
  }
  // Every stored entry that spells the same person (an older Block wrote the row's own spelling), so a Block replaces it and an Unblock removes it.
  const others = rec.persons.filter((p) => canonicalPersonId(p) !== person);
  if (blocked) {
    if (others.length === rec.persons.length - 1 && rec.persons.includes(person)) return { result: 'already' }; // exactly the canonical entry, nothing else spelling this person
    const write = suppressPerson({ ...rec, persons: others }, person);
    return held.state === 'absent' ? { write, result: 'added', includeBlockedContacts: true } : { write, result: 'added' };
  }
  // unblock: remove every entry that names this person; nothing written when there was none.
  return others.length === rec.persons.length ? { result: 'already' } : { write: { ...rec, persons: others }, result: 'removed' };
}

export async function applyBlockSuppression(
  ownerFingerprint: string,
  peerDurableId: string | undefined | null,
  blocked: boolean,
  store: SuppressionStoreSeam = defaultStore,
): Promise<BlockSuppressionResult> {
  const id = (peerDurableId ?? '').trim();
  if (!id || (blocked && canonicalPersonId(id) === null)) return { wrote: false, outcome: 'no-durable-id' };

  try {
    const outcome = await store.updateSuppression(ownerFingerprint)<BlockSuppressionOutcome>((held) => decideBlock(held, id, blocked));
    return { wrote: outcome === 'added' || outcome === 'removed', outcome };
  } catch (error) {
    if (error instanceof BlockListUnreadableError) return { wrote: false, outcome: 'skipped-fail-closed' };
    // A write failure (e.g. the session locked between read and write, or a record that keeps changing) never surfaces: the block is still enforced by the fail-closed record state + the
    // `blocked` flag, and a later block retries the write.
    return { wrote: false, outcome: 'skipped-error' };
  }
}
