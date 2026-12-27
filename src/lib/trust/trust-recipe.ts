/**
 * Trust recipe — local glass only.
 *
 * Know (card in the book) → Verify (private, this device) → Trust (mutual, or it isn't).
 * Verified is NEVER a public badge. Only you know whom you verified. It is a
 * prerequisite for Trust on this device — collaboration in the real world /
 * another channel, then you mark it here.
 *
 * ⛔ Does not implement PSI / visible() / wire vouch. Overlay disclosure is fleet.
 * Owner-local fields must never serialize on publish / PSI-sync.
 */

export const TRUST_RECIPE_COPY = {
  /** Three-line constitution (reach). */
  knowLayer:
    'People I know can see others I know, but only if they know them as well and we all want it to be known.',
  trustLayer:
    'People I trust can see others I trust, but only if they trust them and are trusted by them and we all want it to be known.',
  mutualOnly: 'In this domain, trust only exists if it is mutual.',
  helpTitle: 'The Formula',
  /** Name is not the key. */
  verifyWhy:
    "Anyone can use my name. They can't forge this key.",
  verifyPrivate:
    'Only you see whom you\'ve verified. Nobody else gets a badge. You only need this step if you want to Trust them — and they must do the same on their side.',
  verifyInPerson: 'In person',
  verifyOtherChannel: 'Another channel',
  verifyConfirm: "Yes — I scanned this from their phone, it's them",
  verifyConfirmBody:
    'A camera scan is provenance. This tap is verify — you are sure this key is the person you mean.',
  verifiedHere:
    'You verified this key on this device. Nobody else sees that. Trust still needs them to verify you too.',
  growHint:
    'Show this so they can join you. In person, they can become a star you Know. Remote, they wait at the Gate until you admit them. Verify is a later tap.',
  mycelial:
    'The lattice knits; it doesn\'t recruit. New stars are people who joined you. Lines are ties you were meant to see.',
  /** Peer-chord hover + legend (Hypatia K2 — consent-explicit, not observational). */
  peerKnowChord: 'A circle they disclosed to you',
  peerTrustChord: 'Both disclosed they trust each other',
  peerMeshLegend:
    'Between people: a circle they disclosed to you (gold), or trust both sides disclosed (white-gold). Dashed gold is a group you named — not a bond. These lines are disclosures, not observations — svrnty never infers who knows whom.',
  gateStart: 'Start',
  gateContinue: 'Continue',
  /** Site-bottom manifesto (the thing we must never lose). */
  manifestoWord: 'SVRNTY',
  manifestoKeep: 'We must never lose it, and we must never give it away.',
  manifestoAxes: 'post-quantum-ready · local-first · social-recovery-coming',
  manifestoCloser: 'you are not a product',
  decay:
    "If you don't stay in touch, trust can fade. That's a nudge to re-meet, not a score.",
  recoveryTitle: 'Recovery',
  // GIVE is live (Shamir M-of-N via ShardGiveDialog) → present-tense honest. The recover round-trip
  // (collect/rebuild) is NOT mounted yet, so this line claims only the give, not the round-trip.
  recoverySelect: 'Guardians. Give someone you Trust a piece of your recovery, split so no single piece can rebuild you.',
  // Roadmap line for beta Help — the unmounted half (claim-honesty): rebuild-from-pieces,
  // rotate-holders, change-seed/password are stubs, so present them as Coming, not present-tense.
  recoveryComing: 'Coming: rebuild from those pieces, rotate who holds them, and change your seed or password.',
  recoveryRotate: 'Rotate Guardians. When a holder changes, you change who holds a piece.',
  recoverySeed: 'Change Seed. New root. The old one is done.',
  recoveryPassword: 'Change Password. Unlocks this device. Not a website login.',
  // NOTE: recoveryDistress is DELIBERATELY NOT rendered in beta Help (HelpGuide step 6) — send is a NO-OP
  // but this copy asserts a working silent-cry (life-safety FALSE claim; non-
  // negotiable fail-safe). Kept as a constant only for when Distress actually wires up. Do NOT render.
  recoveryDistress:
    'Distress. A silent cry. Default is all Guardians; you can pick one. Your phone keeps no proof it was sent. The relay understands nothing. They see an ember in your star. The card burns until someone acts in the world.',
} as const;

export const GROW_INVITE_CAP = 7;
// Per-link cap config: a Grow link's distinct-joiner cap is chosen by the issuer AT
// GENERATION (opt-in viral). Default 1 = single-use (the safe, honest default — a plain link stays
// single-use); max 1000. The cap is stored PER-CODE in the issued-code store and enforced at the
// accept-oracle (codeUnderCap reads the per-code cap), NOT globally.
export const GROW_INVITE_DEFAULT = 1;
export const GROW_INVITE_MAX = 1000;
/** Clamp a user-chosen per-link cap to an integer in [1, GROW_INVITE_MAX]; junk → the default. */
export function clampGrowCap(n: unknown): number {
  const v = Math.floor(Number(n));
  if (!Number.isFinite(v)) return GROW_INVITE_DEFAULT;
  return Math.max(1, Math.min(GROW_INVITE_MAX, v));
}

export type OwnerLocalVerify = {
  /** You confirmed this key is the person you mean. Private to this device. */
  owner_verified_at: string;
  method: 'in_person' | 'other_channel' | 'owner_confirmed';
  /**
   * The fingerprint of the key you checked (lowercase). It is written once, from the stored record, when you confirm. A stamp from before this
   * field existed has none: it says nothing about WHICH key was checked, so it does not count for a new Trust grant, and nothing fills it in later.
   */
  fingerprint?: string;
  current_fp?: string;
};

export type KeySource = {
  did?: unknown;
  current_fp?: unknown;
  fingerprint?: string | null;
  peer_fingerprint?: string | null;
  metadata?: Record<string, unknown> | null;
};

/** Preserve absence, including across a second projection. A present malformed did must fail closed. */
export function contactKeyFields(source: KeySource) {
  return {
    ...('did' in source ? { did: source.did } : {}),
    ...('current_fp' in source ? { current_fp: source.current_fp } : {}),
  };
}

export class VerificationKeyChanged extends Error {
  constructor(readonly current: string) {
    super('Verification key changed');
  }
}

const META_KEY = 'owner_verify';

/** The one form every fingerprint compare uses: trimmed, lowercase. Anything that is not a string is "none". */
function fingerprintKey(v: unknown): string {
  return typeof v === 'string' ? v.trim().toLowerCase() : '';
}

/**
 * THE comparison between a stamp and the key it is checked against. Both Trust sinks (create and promote) and every screen reach it through
 * ownerHasVerified, so there is nowhere for them to drift. Length-strict, because it is plain equality. A stamp with no fingerprint (legacy), a
 * record with no fingerprint, or two different fingerprints never match.
 */
export function stampMatchesKey(stamp: OwnerLocalVerify | undefined, currentFingerprint: unknown, source: KeySource = {}): boolean {
  if ('did' in source && currentFingerprintOf(source) !== currentFingerprint) return false;
  const checked = fingerprintKey('did' in source ? stamp?.current_fp : stamp?.fingerprint);
  const current = fingerprintKey(currentFingerprint);
  return !!stamp?.owner_verified_at && checked !== '' && current !== '' && checked === current;
}

/**
 * Does the owner's Verify stamp on this row name this key, in either of the two places it is kept (the top-level field and its copy in the metadata)? Handed the current fingerprint
 * (never the row's stored spelling). The pair gate is the only caller outside tests; it names no stamp field itself.
 */
export function ownerStampNames(source: KeySource & { owner_verify?: OwnerLocalVerify }, current: unknown): boolean {
  return stampMatchesKey(source.owner_verify, current, source) || stampMatchesKey(source.metadata?.[META_KEY] as OwnerLocalVerify | undefined, current, source);
}

/**
 * A durable identity uses only its current key. Legacy contacts use the record or edge fingerprint.
 */
export function currentFingerprintOf(source: KeySource): string {
  if ('did' in source) {
    return typeof source.did === 'string' && source.did.trim() && typeof source.current_fp === 'string'
      ? source.current_fp : '';
  }
  return source.fingerprint || source.peer_fingerprint || '';
}

// Picture only. A key change must still change the number used for verification.
export function sealSourceOf(row: KeySource): string {
  return typeof row.did === 'string' && /^[0-9a-f]{64}$/.test(row.did) ? row.did : currentFingerprintOf(row);
}

/**
 * Verified at the contact's CURRENT key (currentFingerprintOf). The old
 * `verification` record is not read: it never said which key was checked (Email / QR / mutual_vouch were never "I made sure it's them" either).
 */
export function ownerHasVerified(source: KeySource & {
  verification?: { verified_at?: string | null; method?: string };
  metadata?: Record<string, unknown>;
  owner_verify?: OwnerLocalVerify;
}): boolean {
  const current = currentFingerprintOf(source);
  const inMeta = source.metadata?.[META_KEY] as OwnerLocalVerify | undefined;
  return stampMatchesKey(source.owner_verify, current, source) || stampMatchesKey(inMeta, current, source);
}

/**
 * The verify-before-trust decision, used by BOTH store sinks (create and promote), so they cannot drift. A Trust GRANT (not trusted before, trusted
 * now) needs a stamp for the record's current key. A contact that was already trusted passes untouched (nothing is revoked or re-checked), and so does
 * un-trusting. A record that was never trusted and is not trusted now passes too.
 */
export function trustGrantRefused(wasTrusted: boolean, nowTrusted: boolean, record: Parameters<typeof ownerHasVerified>[0]): boolean {
  return nowTrusted && !wasTrusted && !ownerHasVerified(record);
}

export function canGrantTrust(source: Parameters<typeof ownerHasVerified>[0] & { trusted?: boolean }): {
  ok: boolean;
  reason?: 'need-verify';
} {
  if (source.trusted) return { ok: true };
  if (!ownerHasVerified(source)) return { ok: false, reason: 'need-verify' };
  return { ok: true };
}

/**
 * Does somebody who was trusted in the owner's OWN sealed backup stay trusted, although no mark names their current key? Asked only by the proven restore, and only after
 * the gate above said no. A restore puts back what the owner already had; it is not a new grant, so the mark is read the way it was read before marks named a key: a time
 * is enough, and so is the oldest form (`verification`, in person or another channel). A mark that DOES name a key and still did not count is for another key: then the
 * answer is no, even with an old mark beside it. Nothing is written into an old mark, and it still does not count for a new Trust tap.
 */
export function oldMarkStandsInOwnBackup(source: Parameters<typeof ownerHasVerified>[0]): boolean {
  const marks = [source.owner_verify, source.metadata?.[META_KEY] as OwnerLocalVerify | undefined].filter((m): m is OwnerLocalVerify => !!m && typeof m === 'object');
  if (marks.some((m) => 'fingerprint' in m || 'current_fp' in m)) return false;
  if (marks.some((m) => !!m.owner_verified_at)) return true;
  const v = source.verification;
  return !!v?.verified_at && (v.method === 'in_person' || v.method === 'other_channel');
}

/** Group fingerprint for compare-aloud / QR footer (not a badge). */
export function formatFingerprintForVerify(fp: string): string {
  const hex = (fp || '').replace(/[^a-fA-F0-9]/g, '').toUpperCase();
  if (hex.length < 8) return fp || '';
  const parts: string[] = [];
  for (let i = 0; i < hex.length; i += 4) parts.push(hex.slice(i, i + 4));
  return parts.join(' ');
}

/** Carry only a comparison already made for these exact keys. The two copies can differ on old rows. */
export function carryStamp(row: KeySource & { owner_verify?: OwnerLocalVerify }, currentId: string) {
  if (!/^[0-9a-f]{64}$/.test(currentId)) return null;
  function carried(stamp?: OwnerLocalVerify): OwnerLocalVerify | null {
    if (!stamp || !stampMatchesKey(stamp, currentId)) return null;
    return { owner_verified_at: stamp.owner_verified_at, method: stamp.method, current_fp: currentId };
  }
  const top = carried(row.owner_verify);
  const meta = carried(row.metadata?.[META_KEY] as OwnerLocalVerify | undefined);
  if (!top && !meta) return null;
  return {
    ...(top ? { owner_verify: top } : {}),
    ...(meta ? { metadata: { ...row.metadata, [META_KEY]: meta } } : {}),
  };
}

export function buildOwnerVerifyMeta(
  existing: Record<string, unknown> | undefined,
  method: OwnerLocalVerify['method'],
  fingerprint: string,
  source: KeySource = {},
): Record<string, unknown> {
  const checked = fingerprintKey('did' in source ? currentFingerprintOf(source) : fingerprint);
  if (!checked) throw new Error('an owner verification needs the fingerprint it is for');
  return {
    ...(existing || {}),
    [META_KEY]: {
      owner_verified_at: new Date().toISOString(),
      method,
      ...('did' in source ? { current_fp: checked } : { fingerprint: checked }),
    } satisfies OwnerLocalVerify,
  };
}

/** Local persist shape — never include public `verification` (that is not a badge). */
export function ownerVerifyPersistPatch(
  existing: Record<string, unknown> | undefined,
  method: OwnerLocalVerify['method'],
  fingerprint: string,
  source: KeySource = {},
): { metadata: Record<string, unknown>; owner_verify: OwnerLocalVerify } {
  const metadata = buildOwnerVerifyMeta(existing, method, fingerprint, source);
  return {
    metadata,
    owner_verify: metadata[META_KEY] as OwnerLocalVerify,
  };
}

/** Negative: owner_verify must not appear on publish-shaped payloads. */
export function stripOwnerLocalForPublish<T extends Record<string, unknown>>(payload: T): T {
  const out = { ...payload };
  delete (out as { owner_verify?: unknown }).owner_verify;
  const meta = out.metadata;
  if (meta && typeof meta === 'object') {
    const next = { ...(meta as Record<string, unknown>) };
    delete next[META_KEY];
    delete next.blocked;
    delete next.notes;
    delete next.tags;
    delete next.distress_inbound;
    delete next.open_visibility;
    // §C F1 (Flint privacy co-review 2026-09-03): the visibility-overlay outputs are owner-local —
    // NEVER on the wire. disclosed_circle = the computed mutual-known circle (Apollo populates it);
    // they_trust = the reciprocal-trust output (Phase-2). Both ride the same owner-local band as
    // blocked/distress_inbound (contact-edge.ts:58). Durable fast-follow (Flint rec): invert this
    // denylist to a wire-safe ALLOWLIST so a new owner-local field fails CLOSED, not leaks by default.
    delete next.disclosed_circle;
    delete next.they_trust;
    delete next.grow_gate;
    delete next.grow_invite_nonce;
    delete next.grow_mint_channel;
    // share_settings is an owner-local container — open_visibility, per_contact_private, and
    // known_visibility (#255) all ride it and NONE belong on the wire. Drop the whole sub-object
    // (fail-CLOSED: the allowlist-inversion the §C F1 comment above flagged) so a new owner-local
    // share_settings field can't leak by default. Closes #255's known_visibility AND the latent
    // per_contact_private leak the old field-by-field denylist missed (Flint #171523).
    delete next.share_settings;
    out.metadata = next;
  }
  delete (out as { distress_inbound?: unknown }).distress_inbound;
  delete (out as { open_visibility?: unknown }).open_visibility;
  delete (out as { disclosed_circle?: unknown }).disclosed_circle; // §C F1 — owner-local, never on wire
  delete (out as { they_trust?: unknown }).they_trust; // §C F1 — owner-local, never on wire
  delete (out as { grow_gate?: unknown }).grow_gate;
  delete (out as { grow_invite_nonce?: unknown }).grow_invite_nonce;
  delete (out as { grow_mint_channel?: unknown }).grow_mint_channel;
  return out;
}
