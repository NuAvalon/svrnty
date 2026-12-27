/**
 * Grow Gate — glass holding room for Grow arrivals.
 *
 * Arrive (solicited TOFU) → Gate. Admit → Known star. Verify = private key-check.
 * Trust is mutual and is NOT granted here.
 *
 * Giver-side: the return-channel still verifies the joiner-response (fleet crypto unchanged)
 * and consumes the issued-code slot. The joiner is NOT addContact'd until Admit.
 * Joiner-side: remote confirm enqueues the giver here; in-person confirm admits
 * as Known with in_person provenance. Verify is a later owner tap — scanning a
 * code is not verify.
 *
 * Identity forge/restore "Gate" (SoverentityFrontend) is a different machine.
 */

import {
  addContact,
  admitCleanupRows,
  commitExtra,
  enqueueGateArrival,
  getContactByFingerprint,
  getGateArrival,
  issuedCodeChannel,
  markAcceptedInMap,
  recordAcceptedJoiner,
  removeGateArrival,
  turnAwayIfBlocked,
  turnAwayInMap,
  releaseAcceptedId,
  takeAnswerAtGate,
  type ContactRecord,
  type GateAnswerTaken,
  type GateArrival,
  type GrowMintChannel,
  type IssuedCodeMap,
} from '@/lib/identity/client-store';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { UNNAMED } from '@/lib/contacts/contact-label';
import { casRetry } from '@/lib/identity/contact-cas';
import { frameSafeName, isBlankName } from '@/lib/identity/frame-safe-name';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
import type { PendingJoiner } from '@/lib/trust/joiner-response';
import { holdEpoch, noteGateReport, type GateReport, type GateReportKind } from '@/lib/trust/carried-pass-hold';
import '@/lib/trust/carried-pass-hold-lock';

export type { GateArrival, GrowMintChannel };

export const GATE_COPY = {
  title: 'Gate',
  waiting: 'Waiting at the Gate',
  empty: 'No one waiting. Remote joiners land here until you admit them.',
  admit: 'Admit as Known',
  dismiss: 'Dismiss',
  inPerson: 'In person',
  scannedInPerson: 'scanned in person',
  verifiedMark: 'verified',
  remote: 'Remote',
  inPersonHint:
    'Single-use. Mint this when they are in front of you. After they join, generate a new code.',
  remoteHint: 'They wait at the Gate until you admit them as Known. Verify stays yours.',
  joinPresence: 'Were you with them?',
  joinTogether: 'We were together',
  joinRemote: 'I joined remotely',
  joinTogetherHint:
    'They become Known, with in-person provenance. Scanning a code is not verify — that tap stays yours. This does not prove who they are in the world.',
  joinRemoteHint: 'They wait at your Gate. Known comes when you admit them.',
  latticeRemote: 'They wait at your Gate — not a star yet. Open the arc on Galaxy to admit them.',
  latticeTogether:
    'They are a star you Know. Verify when you are sure this key is the person you mean.',
  joinPresenceHint:
    'In person they can become Known now. Remote, they wait at your Gate. Verify is a later tap.',
  search: 'Search the Gate',
  sphereHint: 'Your known sphere. The hole is the Gate — tap to let them in.',
  spentInPerson: 'This in-person code was used. Generate a new one for the next person.',
  regen: 'Generate a new code',
  groupLabel: 'Group (optional)',
  notesLabel: 'Note (optional)',
  provenance: 'Joined from',
  // Block at the Gate. The confirm's title is gateBlockConfirmTitle(name).
  block: 'Block',
  blockConfirmLine: "They'll be blocked and hidden. To undo it, open them in your contacts and choose Unblock.",
  blockCancel: 'Cancel',
} as const;

/** The Block confirm's title. The name is the stranger's own text, so it is filled the way the visibility switch fills it (visibilitySwitchFill): frameSafeName in quotes, so it
 *  can't read as our sentence, close the quotes or reorder the line (bidi controls go); a name that shows nothing becomes "this person". */
export function gateBlockConfirmTitle(name: unknown): string {
  return `Block ${isBlankName(name) ? 'this person' : `"${frameSafeName(name)}"`}?`;
}

/** Clamp an attacker-typed display name for Gate / admit (defense-in-depth, not XSS). */
export function clampArrivalName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  let out = '';
  for (const ch of raw) {
    const c = ch.codePointAt(0) ?? 0;
    if (c >= 0x20 && c !== 0x7f && (c < 0x80 || c > 0x9f)) out += ch;
  }
  return out.trim().slice(0, 80);
}

export function parseTagList(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of String(raw || '').split(/[,;\n]/)) {
    const t = part.trim().slice(0, 32);
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    out.push(t);
    if (out.length >= 12) break;
  }
  return out;
}

/** Search the Gate overlay — name, fingerprint, or invite code. */
export function matchGateQuery(arrival: GateArrival, query: string): boolean {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  const name = (arrival.displayName || '').toLowerCase();
  const fp = (arrival.fingerprint || '').toLowerCase();
  const nonce = (arrival.inviteNonce || '').toLowerCase();
  return name.includes(q) || fp.includes(q) || nonce.includes(q);
}

/**
 * Owner-local glass mark. Scan provenance is never "verified".
 * `verified` only after the explicit confirm tap.
 */
export function ownerLocalBadge(opts: {
  mintChannel?: string | null;
  verified: boolean;
}): { kind: 'verified' | 'scanned' | null; label: string } {
  if (opts.verified) return { kind: 'verified', label: GATE_COPY.verifiedMark };
  if (opts.mintChannel === 'in_person') return { kind: 'scanned', label: GATE_COPY.scannedInPerson };
  return { kind: null, label: '' };
}

/** Belt-and-suspenders: a contact accidentally flagged grow_gate is not a Galaxy star. */
export function isGrowGateRecord(c: { metadata?: { grow_gate?: unknown } } | null | undefined): boolean {
  return c?.metadata?.grow_gate === true;
}

export function starsOnly<T extends { metadata?: { grow_gate?: unknown } }>(contacts: T[]): T[] {
  return contacts.filter((c) => !isGrowGateRecord(c));
}

/**
 * First write wins at the Gate: the pin a signed card carried is kept on the waiting arrival, and a later card for the same person with a
 * DIFFERENT pin changes nothing and is reported as a conflict. A card with no pin never erases one already held.
 */
export function mergeArrivalPin(waiting: { nextAuthorityCommitment?: unknown } | null, incoming: unknown): { pin: string | null; conflict: boolean } {
  const held = canonicalAuthorityPin(waiting?.nextAuthorityCommitment);
  const next = canonicalAuthorityPin(incoming);
  if (held && next && held !== next) return { pin: held, conflict: true };
  return { pin: held ?? next, conflict: false };
}

export type AdmitOptions = {
  name?: string;
  tags?: string[];
  notes?: string;
};

export function buildAdmitRecord(
  arrival: GateArrival,
  opts: AdmitOptions = {},
): Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'> {
  const name = clampArrivalName(opts.name ?? arrival.displayName) || clampArrivalName(arrival.displayName) || UNNAMED;
  const tags = (opts.tags || []).map((t) => t.trim()).filter(Boolean).slice(0, 12);
  const notes = String(opts.notes || '').slice(0, 2000);
  const localMeta: Record<string, unknown> = {
    tags,
    notes,
    grow_invite_nonce: arrival.inviteNonce,
    grow_mint_channel: arrival.mintChannel,
  };
  const rec: Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'> = {
    name,
    fingerprint: arrival.fingerprint,
    public_key: arrival.publicKeyArmored,
    trust_level: 'known',
    email: '',
    epoch: arrival.epoch,
    version: 0,
    tags,
    notes,
    metadata: localMeta,
  };
  if (arrival.pqKemPublicKey) rec.pq_kem_public_key = arrival.pqKemPublicKey;
  if (arrival.pqSigPublicKey) rec.pq_sig_public_key = arrival.pqSigPublicKey;
  const pin = canonicalAuthorityPin(arrival.nextAuthorityCommitment);
  if (pin) rec.next_authority_commitment = pin;
  return rec;
}

export async function admitGateArrival(
  ownerFp: string,
  arrival: GateArrival,
  opts: AdmitOptions = {},
): Promise<ContactRecord> {
  const existing = await getContactByFingerprint(ownerFp, arrival.fingerprint);
  let record: ContactRecord;
  if (existing) {
    record = existing;
  } else {
    record = await addContact(ownerFp, buildAdmitRecord(arrival, opts));
  }
  await removeGateArrival(ownerFp, arrival.fingerprint);
  emitContactChange({ ids: [record.id], reason: 'ui-edit' });
  return record;
}

export async function dismissGateArrival(ownerFp: string, peerFp: string): Promise<void> {
  // The user's DECLINE: the person also leaves every issued-code row on the device, their place staying used as a count. FIRST, so a release that fails throws before the decline and the user retries; the
  // other order could leave a declined person's fingerprint on the device with nothing left to retry. (admitGateArrival does NOT release: an admitted person is in the book and the row is how a redelivery is recognised.)
  await releaseAcceptedId(ownerFp, peerFp);
  // A No keeps nothing: the arrival AND the person's saved Gate switch leave in ONE commit (the same rows an Admit cleans up), so no entry outlives the decline for any other road to read.
  await casRetry('dismiss-gate-arrival', () => commitExtra((snap) => admitCleanupRows(ownerFp, peerFp, Date.now(), undefined, snap)));
  emitContactChange({ ids: [], reason: 'ui-edit' });
}

function pqToB64(u8?: Uint8Array): string | undefined {
  if (!u8 || u8.length === 0) return undefined;
  let binary = '';
  for (let i = 0; i < u8.length; i++) binary += String.fromCharCode(u8[i]);
  if (typeof btoa === 'function') return btoa(binary);
  return Buffer.from(u8).toString('base64');
}

export function arrivalFromPendingJoiner(
  pj: PendingJoiner,
  mintChannel: GrowMintChannel,
): GateArrival {
  const arrival: GateArrival = {
    fingerprint: pj.fingerprint,
    displayName: clampArrivalName(pj.displayName),
    publicKeyArmored: pj.publicKeyArmored,
    epoch: pj.epoch,
    inviteNonce: pj.inviteNonce,
    mintChannel,
    arrivedAt: pj.ts || new Date().toISOString(),
    direction: 'inbound_joiner',
  };
  const sig = pqToB64(pj.pqSigningPublicKey);
  if (sig) arrival.pqSigPublicKey = sig;
  // §5 canonical-fp: carry the KEM leg too, else buildAdmitRecord omits pq_kem_public_key and addContact's
  // canonical fingerprintMatchesKey (needs BOTH PQ legs) refuses the joiner ("binding failed").
  const kem = pqToB64(pj.pqKemPublicKey);
  if (kem) arrival.pqKemPublicKey = kem;
  // The joiner's own pin, from the signed response (canonical only): the Gate keeps it so Admit can put it on the contact.
  const pin = canonicalAuthorityPin(pj.authorityPin);
  if (pin) arrival.nextAuthorityCommitment = pin;
  return arrival;
}

/** The store functions the Gate uses; tests pass their own. With `takeAnswerAtGate` (always there in the app) an arrival is ONE commit; a double without it keeps no carried set. */
export interface GateStore {
  getContactByFingerprint: typeof getContactByFingerprint;
  getGateArrival: typeof getGateArrival;
  enqueueGateArrival: typeof enqueueGateArrival;
  takeAnswerAtGate?: typeof takeAnswerAtGate;
  turnAwayIfBlocked?: typeof turnAwayIfBlocked;
  recordAcceptedJoiner: typeof recordAcceptedJoiner;
}
const realGateStore: GateStore = { getContactByFingerprint, getGateArrival, enqueueGateArrival, takeAnswerAtGate, turnAwayIfBlocked, recordAcceptedJoiner };

/** What the Gate reports for an answer it did not keep as sent. Everything else is an ordinary outcome. */
const REPORTED: Partial<Record<GateAnswerTaken, GateReportKind>> = { older: 'other-arrival', 'out-of-range': 'out-of-range' };

/**
 * Giver consume: persist at the Gate, consume the code slot, do NOT addContact.
 * A carried set (pj.carriedPass) is kept in the owner-sealed held answers until the owner's Admit (client-store takeAnswerAtGate): while the person waits their newest answer counts.
 * For someone ALREADY in the book it is dropped and reported ('existing-contact'): their own road is a later step. It never reaches the Gate entry, a log or a report.
 * `repeat`: verifyJoinerResponse knew this answer's invite and person already. It counts only while the person still waits, and never brings anybody back.
 */
export async function acceptJoinerAtGate(
  ownerFp: string,
  pj: PendingJoiner,
  codes: IssuedCodeMap,
  store: GateStore = realGateStore,
  report: (r: GateReport) => void = noteGateReport,
  repeat = false,
): Promise<{ ignited: boolean } | null> {
  const carried = pj.carriedPass ?? null;
  // The session epoch, read BEFORE the first await: a lock, logout or identity switch during any await below moves it, and then no report is filed (it names a person).
  const atEpoch = holdEpoch();
  const tell = (kind: GateReportKind): void => { if (holdEpoch() === atEpoch) report({ person: pj.fingerprint, kind }); };
  const existing = await store.getContactByFingerprint(ownerFp, pj.fingerprint);
  if (existing) {
    if (repeat) return null;
    if (await store.turnAwayIfBlocked?.(ownerFp, pj.inviteNonce, pj.fingerprint)) {
      turnAwayInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint, Date.now());
      return null; // no report either: nothing on this device says that a blocked person answered
    }
    if (carried) tell('existing-contact');
    markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
    await store.recordAcceptedJoiner(ownerFp, pj.inviteNonce, pj.fingerprint);
    return null;
  }
  const arrival = arrivalFromPendingJoiner(pj, issuedCodeChannel(codes, ownerFp, pj.inviteNonce));
  if (store.takeAnswerAtGate) {
    const r = await store.takeAnswerAtGate(ownerFp, arrival, pj.inviteNonce, pj.fingerprint, carried, repeat);
    if (r.taken === 'blocked') {
      turnAwayInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint, Date.now()); // this poll's own copy of the row, as the commit left it
      return null;
    }
    const kind = REPORTED[r.taken];
    if (kind) tell(kind);
    if (r.startedAfresh) tell('held-restarted');
    if (!repeat) markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
    if (r.taken === 'new' || r.taken === 'replaced') emitContactChange({ ids: [], reason: 'live-apply' });
    return r.taken === 'new' ? { ignited: true } : null;
  }
  if (repeat) return null;
  const waiting = await store.getGateArrival(ownerFp, pj.fingerprint);
  // Test-double seam only. The snapshot is marked BEFORE the persist call: file-backed seams merge the marked snapshot.
  if (!waiting) await store.enqueueGateArrival(ownerFp, arrival);
  markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
  await store.recordAcceptedJoiner(ownerFp, pj.inviteNonce, pj.fingerprint);
  if (waiting) return null;
  emitContactChange({ ids: [], reason: 'live-apply' });
  return { ignited: true };
}

export function joinerPersistPlan(
  presence: 'in_person' | 'remote' | null,
  alreadyInBook: boolean,
): 'already-known' | 'admit-known' | 'enqueue-gate' | 'need-presence' {
  if (alreadyInBook) return 'already-known';
  if (presence === 'in_person') return 'admit-known';
  if (presence === 'remote') return 'enqueue-gate';
  return 'need-presence';
}
