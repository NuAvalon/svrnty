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
  enqueueGateArrivalAndRecordAccepted,
  getContactByFingerprint,
  getGateArrival,
  issuedCodeChannel,
  markAcceptedInMap,
  recordAcceptedJoiner,
  removeGateArrival,
  releaseAcceptedId,
  type ContactRecord,
  type GateArrival,
  type GrowMintChannel,
  type IssuedCodeMap,
} from '@/lib/identity/client-store';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { casRetry } from '@/lib/identity/contact-cas';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
import type { JoinerCarriedPass, PendingJoiner } from '@/lib/trust/joiner-response';
import { holdCarried, holdEpoch, noteGateReport, type GateReport } from '@/lib/trust/carried-pass-hold';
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
} as const;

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
  const name = clampArrivalName(opts.name ?? arrival.displayName) || clampArrivalName(arrival.displayName) || 'Unknown';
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

/**
 * #1105 M1c: what acceptJoinerAtGate needs for a carried pass: the in-memory hold and the report sink. Nothing here writes to any store: the
 * outbound passes have LIVE readers (v2-send-route), so the Gate stays dark until the go-live slice (gate-outbound-passes.test.ts O11).
 */
export interface CarriedPassDeps {
  hold: (owner: string, inviteNonce: string, joinerFp: string, carried: JoinerCarriedPass, atEpoch: number) => 'held' | 'same' | 'conflict' | 'stale';
  /** Person + kind only. */
  report: (r: GateReport) => void;
}

export function carriedPassDepsFor(): CarriedPassDeps {
  return { hold: holdCarried, report: noteGateReport };
}

/** #1105 M1c: hold an arrival's carried pass in memory until the giver's Admit; a different second one for the same arrival is reported, the first kept. */
function holdForArrival(ownerFp: string, pj: PendingJoiner, c: JoinerCarriedPass, deps: CarriedPassDeps, atEpoch: number): void {
  let r: 'held' | 'same' | 'conflict' | 'stale';
  try {
    r = deps.hold(ownerFp, pj.inviteNonce, pj.fingerprint, c, atEpoch);
  } catch {
    r = 'conflict';
  }
  if (r === 'conflict') deps.report({ person: pj.fingerprint, kind: 'hold-conflict' });
}

/**
 * Giver consume: persist at the Gate, consume the code slot, do NOT addContact.
 * Injected store in tests; production passes the real IndexedDB helpers.
 * #1105 M1c: a carried pass (pj.carriedPass) is held in memory for a new arrival or a redelivery of the SAME arrival (holdForArrival), and
 * dropped + reported for a waiting arrival from ANOTHER invite and for someone ALREADY in the book ('existing-contact': storing their pass would
 * feed live send routing before go-live; that write belongs to the go-live slice). It never reaches the Gate map or any store.
 */
export async function acceptJoinerAtGate(
  ownerFp: string,
  pj: PendingJoiner,
  codes: IssuedCodeMap,
  store: {
    getContactByFingerprint: typeof getContactByFingerprint;
    getGateArrival: typeof getGateArrival;
    enqueueGateArrival: typeof enqueueGateArrival;
    enqueueGateArrivalAndRecordAccepted?: typeof enqueueGateArrivalAndRecordAccepted;
    recordAcceptedJoiner: typeof recordAcceptedJoiner;
  } = {
    getContactByFingerprint,
    getGateArrival,
    enqueueGateArrival,
    enqueueGateArrivalAndRecordAccepted,
    recordAcceptedJoiner,
  },
  pass: CarriedPassDeps = carriedPassDepsFor(),
): Promise<{ ignited: boolean } | null> {
  const carried = pj.carriedPass;
  // The session epoch, read BEFORE the first await (Apollo 664): a lock, logout or identity switch during any await below clears the holds and moves it, and
  // then this call neither fills a hold nor files a report (a report names a person; it must not outlive the session either).
  const atEpoch = holdEpoch();
  const live = (): boolean => holdEpoch() === atEpoch;
  const deps: CarriedPassDeps = { ...pass, report: (r) => { if (live()) pass.report(r); } };
  const existing = await store.getContactByFingerprint(ownerFp, pj.fingerprint);
  if (existing) {
    if (carried) deps.report({ person: pj.fingerprint, kind: 'existing-contact' });
    markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
    await store.recordAcceptedJoiner(ownerFp, pj.inviteNonce, pj.fingerprint);
    return null;
  }
  const waiting = await store.getGateArrival(ownerFp, pj.fingerprint);
  if (waiting) {
    if (carried) {
      if (waiting.inviteNonce === pj.inviteNonce) holdForArrival(ownerFp, pj, carried, deps, atEpoch);
      else deps.report({ person: pj.fingerprint, kind: 'other-arrival' });
    }
    markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
    await store.recordAcceptedJoiner(ownerFp, pj.inviteNonce, pj.fingerprint);
    return null;
  }
  const mintChannel = issuedCodeChannel(codes, ownerFp, pj.inviteNonce);
  const arrival = arrivalFromPendingJoiner(pj, mintChannel);
  if (store.enqueueGateArrivalAndRecordAccepted) {
    const decision = await store.enqueueGateArrivalAndRecordAccepted(ownerFp, arrival, pj.inviteNonce, pj.fingerprint);
    if (decision !== 'recorded') return null;
  } else {
    // Test-double seam only: production always carries the atomic writer above. The snapshot is marked BEFORE this seam's persist
    // call, as it was before the atomic writer existed: file-backed seams merge the marked snapshot.
    await store.enqueueGateArrival(ownerFp, arrival);
    markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
    await store.recordAcceptedJoiner(ownerFp, pj.inviteNonce, pj.fingerprint);
  }
  if (carried) holdForArrival(ownerFp, pj, carried, deps, atEpoch);
  markAcceptedInMap(codes, ownerFp, pj.inviteNonce, pj.fingerprint);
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
