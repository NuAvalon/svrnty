// src/lib/invite/meeting-answer.ts
// The joiner's ANSWER to an invite with a one-time meeting mailbox: the format's second half (the first is meeting.ts). Pure and dark: no storage,
// no network, nothing imports it yet.
//
// It is the joiner-response envelope plus two signed fields: the mailbox it was written for and the relay the joiner uses. An answer copied into
// another invite's mailbox, or carried to another relay, is refused by what its sender signed. Both signature halves are required, under a tag of
// its own. It is sealed to the invite's one-time keys, never to the giver's card.

import { hexToBytes } from '@noble/hashes/utils.js';
import type { MailboxPublicKeys, MailboxSecretKeys } from '@/lib/crypto/mailbox-envelope';
import { base64ToUint8 } from '@/lib/crypto/pq';
import { verifyWithEnvelope } from '@/lib/crypto/sign-envelope';
import { canonicalize } from '@/lib/format/canonical';
import { DOMAIN_MEET_ANSWER, type JoinerResponseEnvelope } from '@/lib/format/envelope';
import { derivedIdIfKeyMatches } from '@/lib/identity/fingerprint';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
import { relayOriginOf, signBothHalves, type BothHalvesSigner, type MeetBlock, type MeetingKeys } from '@/lib/invite/meeting';
import { isMailboxIdV2 } from '@/lib/relay/mailbox-auth-v2';
import {
  buildJoinerResponseEnvelope, capJoinerName, carriedFromEnvelope, isWellFormed, padFor, type BuildJoinerResponseArgs, type PendingJoiner,
} from '@/lib/trust/joiner-response';

export const MEET_ANSWER_TYPE = 'svrnty-meet-answer-v1';

export interface MeetAnswerEnvelope extends JoinerResponseEnvelope {
  joiner_pq_sig_public_key: string;
  joiner_pq_kem_public_key: string;
  /** The invite's mailbox, from its signed block. */
  meeting_box: string;
  /** The relay the JOINER uses. */
  relay_origin: string;
}
export interface MeetAnswer {
  type: typeof MEET_ANSWER_TYPE;
  envelope: MeetAnswerEnvelope;
  signature: { classical: string; pq_signature: string };
}

const REQUIRED = [
  'giver_fingerprint', 'invite_nonce', 'joiner_display_name', 'joiner_epoch', 'joiner_fingerprint', 'joiner_pq_kem_public_key',
  'joiner_pq_sig_public_key', 'joiner_public_key', 'meeting_box', 'pad', 'relay_origin', 'ts',
];
const OPTIONAL = ['joiner_gate_pass', 'joiner_mailbox_id', 'joiner_next_authority_commitment', 'joiner_pass_id', 'joiner_pass_seq', 'pair_key'];

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const isText = (v: unknown): v is string => typeof v === 'string' && v !== '';
const hasExactly = (v: Record<string, unknown>, sorted: string[]) => Object.keys(v).sort().join() === sorted.join();

/** The exact shape, or false. The joiner-response rules, then the stricter ones of this format: no unknown field, both keys, both halves. */
function isMeetAnswer(a: unknown): a is MeetAnswer {
  if (!isObject(a) || !hasExactly(a, ['envelope', 'signature', 'type']) || a.type !== MEET_ANSWER_TYPE) return false;
  const { envelope: e, signature: s } = a;
  if (!isObject(e) || !isObject(s) || !hasExactly(s, ['classical', 'pq_signature']) || !isText(s.classical) || !isText(s.pq_signature)) return false;
  if (!REQUIRED.every((k) => k in e) || !Object.keys(e).every((k) => REQUIRED.includes(k) || OPTIONAL.includes(k))) return false;
  return isWellFormed({ envelope: e, signature: s })
    && isText(e.joiner_pq_sig_public_key) && isText(e.joiner_pq_kem_public_key)
    && isMailboxIdV2(e.meeting_box)
    && typeof e.relay_origin === 'string' && relayOriginOf(e.relay_origin) === e.relay_origin
    && typeof e.pad === 'string' && /^0*$/.test(e.pad);
}

/** The bytes both halves sign: the whole envelope, the padding included. */
export function meetAnswerSigningInput(envelope: MeetAnswerEnvelope): string {
  return canonicalize(envelope, { exclude: ['signature'] });
}

/** Build and sign an answer to a block that {@link verifyMeetBlock} passed. `relayOrigin` is the joiner's own, not the block's. */
export async function buildMeetAnswer(
  a: Omit<BuildJoinerResponseArgs, 'giverFp'> & { meet: MeetBlock; relayOrigin: string },
  signer: BothHalvesSigner,
): Promise<MeetAnswer> {
  const { meet, relayOrigin, ...args } = a;
  const base = buildJoinerResponseEnvelope({ ...args, giverFp: meet.giver_fingerprint });
  const envelope = { ...base, meeting_box: meet.box, relay_origin: relayOrigin } as MeetAnswerEnvelope;
  envelope.pad = padFor(envelope);
  // The receiver's own check, before anything is signed: an answer the giver would drop must fail here, where the joiner can still be told.
  if (!isMeetAnswer({ type: MEET_ANSWER_TYPE, envelope, signature: { classical: 'x', pq_signature: 'x' } })) {
    throw new Error('the answer has a field that is not exact; nothing was signed');
  }
  return { type: MEET_ANSWER_TYPE, envelope, signature: await signBothHalves(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(envelope), signer) };
}

/** What was sealed, or null for anything that is not exactly an answer. */
export function parseMeetAnswer(text: string): MeetAnswer | null {
  try {
    const a: unknown = JSON.parse(text);
    return isMeetAnswer(a) ? a : null;
  } catch {
    return null;
  }
}

/** Seal to the invite's one-time keys. The package comes from the caller, so this file does not choose the frame. */
export function sealMeetAnswer<T>(answer: MeetAnswer, meet: MeetBlock, seal: (plaintext: Uint8Array, to: MailboxPublicKeys) => Promise<T>): Promise<T> {
  return seal(new TextEncoder().encode(JSON.stringify(answer)), { x25519Pub: hexToBytes(meet.seal_x25519), mlkem1024Pub: base64ToUint8(meet.seal_mlkem1024) });
}

/** Open one row of the meeting mailbox. Null: not sealed to this invite, or not an answer. */
export async function openMeetAnswer<T>(sealed: T, keys: MeetingKeys, open: (sealed: T, mine: MailboxSecretKeys) => Promise<Uint8Array | null>): Promise<MeetAnswer | null> {
  const plaintext = await open(sealed, { x25519Sec: keys.sealX25519.secretKey, mlkem1024Sec: keys.sealMlkem.secretKey });
  return plaintext ? parseMeetAnswer(new TextDecoder().decode(plaintext)) : null;
}

export type MeetAnswerRefusal = 'other-giver' | 'other-mailbox' | 'other-server' | 'other-code' | 'keys-do-not-match' | 'bad-signature';

/**
 * Is this a true answer to THIS invite? Cheap checks first, the signature last. Whether the code still has room is the store's question, asked
 * after this one. The person is the id DERIVED from the keys. `carriedPass` holds a secret: it goes to a sealed record only.
 */
export async function verifyMeetAnswer(
  answer: MeetAnswer,
  invite: { giverFingerprint: string; box: string; relayOrigin: string; code: string },
): Promise<{ joiner: PendingJoiner } | { refused: MeetAnswerRefusal }> {
  const { envelope: e, signature } = answer;
  if (e.giver_fingerprint !== invite.giverFingerprint) return { refused: 'other-giver' };
  if (e.meeting_box !== invite.box) return { refused: 'other-mailbox' };
  if (e.relay_origin !== invite.relayOrigin) return { refused: 'other-server' };
  if (e.invite_nonce !== invite.code) return { refused: 'other-code' };
  const pq = { kem_public_key: e.joiner_pq_kem_public_key, sig_public_key: e.joiner_pq_sig_public_key };
  const fingerprint = await derivedIdIfKeyMatches(e.joiner_fingerprint, e.joiner_public_key, pq);
  if (fingerprint === null) return { refused: 'keys-do-not-match' };
  // Read again here, not only in the parser: this function must refuse a classical-only answer whoever calls it.
  if (!isText(signature.pq_signature)) return { refused: 'bad-signature' };
  const pqSigningPublicKey = base64ToUint8(pq.sig_public_key);
  let signed = false;
  try {
    signed = await verifyWithEnvelope(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(e), signature, e.joiner_public_key, pqSigningPublicKey);
  } catch {
    signed = false;
  }
  const carried = carriedFromEnvelope(e as unknown as Record<string, unknown>);
  if (!signed || carried === 'bad') return { refused: 'bad-signature' };
  const authorityPin = canonicalAuthorityPin(e.joiner_next_authority_commitment);
  return {
    joiner: {
      fingerprint,
      epoch: e.joiner_epoch,
      publicKeyArmored: e.joiner_public_key,
      pqSigningPublicKey,
      pqKemPublicKey: base64ToUint8(pq.kem_public_key),
      ...(authorityPin ? { authorityPin } : {}),
      displayName: capJoinerName(e.joiner_display_name),
      inviteNonce: e.invite_nonce,
      ts: e.ts,
      ...(carried !== 'none' ? { carriedPass: { ...carried } } : {}),
    },
  };
}
