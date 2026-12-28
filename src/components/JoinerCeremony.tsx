// src/components/JoinerCeremony.tsx
'use client';
//
// The joiner's side of a Grow connection: the joiner's sheet.
//
// Somebody who opens a Grow link without an open vault is asked to open it first. With the vault open, the screen shows the giver's signed card and the sheet:
// who this person is to you (somebody new, or somebody already in your contacts), what they will see, and Accept. The sheet IS the joiner's Admit: Accept makes
// the giver a contact, with the visibility and lens the sheet showed and the joiner's set when pass exchange is live, in ONE commit (joiner-sheet-commit.ts,
// joiner-accept.ts), and only after that commit does the signed answer go back to the giver. Not now writes nothing and sends nothing.
//
//   1. No identity  → the screen asks them to open their own SVRNTY vault first.
//   2. Locked        → unlock inline (owner act: your OWN vault, the key never leaves the device). The sheet is drawn only from an open book.
//   3. The sheet     → somebody new: Apply defaults / Change what they see / Not now. Somebody in the book: Keep as it is / Change (the lens only) / Not now.
//                      A blocked giver (or one whose Block can't be read): the known-giver tail, nothing committed and nothing sent.
//   4. Done          → the lines joiner-sheet.ts says are true for what happened.
//
// PRESERVED exactly:
//   • classifyImportedCard refuse-branch (fp↔key mismatch / malformed → never imported). THE ANTI-SPOOF GATE.
//   • The checks on a contact already in the book before anything is written (beacon key, pin, back-fill), and first-write-wins on the pin for somebody new.
//   • depositJoinerResponse: the return channel that makes the edge MUTUAL (fail-soft; a failure is a local diagnostic, never surfaced to a peer).
//   • SHARD ("the tear") landing on this device keeps its focused accept panel.
//
// Nothing here touches a server beyond the client-side relay; all state is local (IndexedDB). The shared ceremony state machine (src/lib/ceremony/machine.ts)
// still drives the INITIATOR (Ceremony.tsx).

import { useCallback, useEffect, useRef, useState } from 'react';
import { resolveRelay } from '@/lib/sync/relay';
import {
  getActiveFingerprint,
  loadIdentity,
  loadKey,
  loadPQKeys,
  updateContact,
  getContactByFingerprint,
  storeHeldShard,
  HeldShardLocked,
  HeldShardHolderNotOpen,
  SHARD_CUSTODY_TYPE,
  isSessionUnlocked,
  initSessionKey,
  readKeyRecordForm,
  deviceKeyState,
  pieceRefusalCause,
  proveUnlockFor,
  lockSession,
  getGateArrival,
  getAllContacts,
  readBeaconKeyRecord,
  assertKeysUnchanged,
  describeAtRestError,
  assertBookOpens,
} from '@/lib/identity/client-store';
import { sendJoinerResponse } from '@/lib/sync/send-joiner-response';
import { pqSigningSecretForMeetAnswer, realMeetAnswerDeps, sendMeetAnswer, sendMeetAnswersOnEvent, type MeetAnswerSendResult } from '@/lib/sync/send-meet-answer';
import { parseInvitePackage, verifyInvitePackage, type InvitePackage, type MeetBlock } from '@/lib/invite/meeting';
import { INVITE_EXPIRED, INVITE_FRESH_LINK, meetAnswerDoneLines, OTHER_SERVER } from '@/lib/invite/meeting-copy';
import { ownBuildOrigin } from '@/lib/config/domain';
import { isMeetingInviteLive } from '@/lib/claim-gates';
import { blockedInBook } from '@/lib/sync/contact-update-gate';
import { admitsPersonOfRow } from '@/lib/trust/admit-person';
import { alreadyKnownCopy } from './joiner-done-copy';
import { ADD_BLOCK_COPY, type AdmitBlockedError, acceptBlockedMessage } from '@/lib/trust/block-list-error';
import { unblockBeforeAdding } from '@/lib/trust/block-latch-wiring';
import { afterUnblock } from '@/lib/trust/unblock-before-adding';
import { BlockedAddNotice, type BlockedAdd } from './contacts/BlockedAddNotice';
import { giverBlockedState, runKnownGiverTail, type GiverBlockedState } from './joiner-known-giver';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { emailFromOutside, nameFromOutside } from '@/lib/contacts/contact-text';
import { cardIdentity, classifyDetachedCard, classifyImportedCard } from '@/lib/identity/identity-card-sign';
import type { DocumentResult } from '@/lib/identity/identity-document-carry';
import { knownCardBackfill } from '@/lib/contacts/known-card-backfill';
import { authorityPinConflictMessage, gateAuthorityPinConflictMessage } from '@/lib/identity/authority-pin-copy';
import { publicKeyOf as beaconPublicKeyOf } from '@/lib/identity/beacon-key-record';
import { ownBeaconFrom, knownBeaconOf, decideBeaconIntake } from '@/lib/trust/beacon-contact-key';
import { backfillContactBeaconKey, backfillContactBeaconSigner, replaceContactBeaconKey } from '@/lib/trust/beacon-key-intake-real';
import { rowDerivedId, rowKeysOf } from '@/lib/trust/beacon-row-id';
import { cardDocumentAllowed } from '@/lib/trust/card-document-intake';
import { replaceNotice } from '@/lib/trust/beacon-key-replace-copy';
import { beaconKeyConflictMessage } from '@/lib/identity/beacon-key-copy';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
import type { StoredMailbox } from '@/lib/identity/device-mailbox';
import { isPQEncapLive } from '@/lib/claim-gates';
import { clampArrivalName, mergeArrivalPin } from '@/lib/trust/grow-gate';
import { joinerFailureMessage, JOINER_FAILURE_MESSAGES, SHARD_KEEP_COPY } from './joiner-ceremony-copy';
import { subscribeSessionLock } from '@/lib/identity/session-lock-listeners';
import { AdmitIdentityCollisionError, type AdmitIdentityOutcome, type ContactRecord } from '@/lib/identity/client-store';
import { joinerExistingIdentityLine, joinerHeldIdentityLine, joinerOwnIdentityLine } from '@/lib/contacts/identity-collision-copy';
import { admitWithVisibility, savedChoicesRow } from '@/lib/contacts/pending-visibility';
import { isStaleTab, joinerVisibilityStart, type VisibilityStart } from '@/lib/contacts/visibility-start';
import { acceptEnabled, anewLine, doneLines, doneLinesNew, JOINER_SHEET_COPY, sheetLead, sheetRow, wideningWarnings, type LensOutcome, type SheetRow } from './joiner-sheet';
import { acceptSheet, type SheetPick } from './joiner-sheet-accept';
import { answerWithin, meetAnswerOutcomeWithin, sheetArrival, sheetCommit, type SheetLensChoice } from './joiner-sheet-commit';
import { isPassExchangeLive } from '@/lib/claim-gates';
import { acceptJoinerSheet } from '@/lib/trust/joiner-accept';
import { realJoinerAcceptDeps } from '@/lib/trust/joiner-accept-real';
import type { JoinerCarriedPass } from '@/lib/trust/joiner-response';
import { passExchangeState } from '@/lib/trust/pass-exchange-state';
import { lensGrantMoreRows } from '@/lib/lenses/lens-grant-rows';
import { lensById, planLensReassign } from '@/lib/lenses/lens-plan';
import { lensForRecipient, loadLensGrants, type LensGrantBook } from '@/lib/lenses/lens-grants';
import { lensWideningWarning } from '@/lib/lenses/lens-copy';
import { loadCardForSheet, methodKindLabel, type OwnerCardBag, type OwnerMethodKind } from '@/components/identity/owner-card';
import { OWNER_DATA_COPY } from '@/components/identity/owner-data-copy';
import { OwnerLensPicker } from '@/components/identity/OwnerLensPicker';
import { VisibilitySwitch } from '@/components/contacts/VisibilitySwitch';
import { VISIBILITY_SWITCH_COPY } from '@/components/contacts/visibility-switch-copy';
import { visibilityStopMessage } from '@/components/contacts/visibility-stop-message';
import { pieceRefusalFor } from './joiner-piece-refusal';
import { keeperHeldLine, preAcceptLines } from './joiner-keeper-copy';
import { JOIN_RETRY_LABEL, joinStopLine, keyForDeposit, keyGateAtWrite, keyGateBeforePrompt, replyNoteFor, retryKeyRead, stopHasRetry, type DepositOutcome, type JoinStop } from './joiner-key-gate';
import { unlockFailureLine } from '@/lib/identity/key-epoch-copy';
import { classifyUnlockFailure, unlockFailureLineFor } from '@/lib/identity/unlock-failure';
import { LegacyDeviceSetStep } from '@/components/LegacyDeviceSetStep';
import { LEGACY_DEVICE_COPY } from '@/components/legacy-device-copy';

// Emerald/gold palette — matches the initiator (Ceremony.tsx) so the two devices read as
// one ceremony.
const C = {
  bg: '#0a0a0f',
  panel: 'rgba(10, 14, 12, 0.92)',
  emerald: '#34d399',
  emeraldDim: 'rgba(52, 211, 153, 0.15)',
  gold: '#c8a84e',
  ink: '#e8e4d9',
  faint: 'rgba(255,255,255,0.35)',
  err: '#ef4444',
};

interface PeerCard {
  name: string;
  fingerprint: string;
  publicKey: string;
  email: string;
  // Authenticated pq (branch 4b) or null; alarm drives the import banner (branch-3 loud / 4c soft-info).
  pq: { pq_kem_public_key: string; pq_sig_public_key: string } | null;
  // piece-2: authenticated device-mailbox (onion seal-target), non-null ONLY under a valid signature
  // (classifyImportedCard branch 4). Threaded into the direct persist paths exactly like pq.
  deviceMailbox: StoredMailbox | null;
  // #787: the card's authority pin, non-null ONLY under a valid signature (branch 4). Kept on an already-known contact that holds none (first write wins).
  authorityPin: string | null;
  // The identity document carried by the signed card, when the import classifier proved it good.
  document?: DocumentResult;
  // The parsed card, kept so the beacon key can be checked at PERSIST time: that needs my own key and the key this contact holds, and reading my own key needs
  // the unlocked session, which this screen only has after the person unlocks.
  card: unknown;
  alarm: 'quiet' | 'loud' | 'soft-info';
  /** A one-time meeting invite's verified block; null for the ordinary Grow card. */
  meet: MeetBlock | null;
}

type Phase = 'loading' | 'card' | 'done';

/** Errors are told apart by their code, never by their text. */
const codeOf = (e: unknown): unknown => (typeof e === 'object' && e !== null ? (e as { code?: unknown }).code : undefined);
const methodLabel = (kind: string): string => methodKindLabel(kind as OwnerMethodKind);
const textField = (v: unknown): string => typeof v === 'string' ? v : '';

async function heldCollisionName(ownerFp: string, err: AdmitIdentityCollisionError): Promise<string> {
  if (!err.heldId) return '';
  const book = await getAllContacts(ownerFp).catch(() => []);
  return book.find((row) => row.id === err.heldId)?.name ?? '';
}

function joinerCollisionLine(err: AdmitIdentityCollisionError, heldName: string): string {
  return err.collision === 'own-did' ? joinerOwnIdentityLine : joinerHeldIdentityLine(heldName);
}

function joinerExistingCollisionLine(err: AdmitIdentityOutcome, name: string): string | null {
  if (err?.kind !== 'collision') return null;
  return joinerExistingIdentityLine(name);
}

// R1 return-channel deposit. After the joiner adds the giver, deposit a signed
// joiner-response to the GIVER's mailbox so the giver learns of us and the edge becomes MUTUAL — closing
// the one-directional Grow asymmetry (giver polls → verifyJoinerResponse → gates us → the 0.4
// contact.update wire now flows both ways). Best-effort + FAIL-SOFT: signing requires our unlocked
// private key; if the identity is locked or the deposit fails, the local gate entry still stands and the
// flow never blocks — any failure is a local-only diagnostic, NEVER surfaced to a peer/relay (I-1).
// The giver's mailbox holds the response for ~7d, so a deposit that lands on a later unlocked open still
// connects. IDENTITY-ONLY: carries our {fp, epoch, key, name}, never contact methods.
// `carried` = the set the Accept's commit stored for this person (joiner-accept.ts), or null: only that commit's result goes into the answer, never a set read from anywhere else.
async function depositJoinerResponse(ownerFp: string, peer: PeerCard, code: string, carried: JoinerCarriedPass | null): Promise<DepositOutcome> {
  try {
    if (!peer.fingerprint || !peer.publicKey || !code) return 'skipped'; // nothing to bind the response to
    const got = await keyForDeposit(ownerFp, { loadKey });
    if (got.stop === 'no-key') {
      // No key row was found, so nothing can be signed. The screen stops before this point on a device without the key (joiner-key-gate), so this is only a row that vanished in between; it says
      // what is known and no more. The gate entry, if one was written, stands locally, and the caller tells the person (replyNoteFor).
      console.warn('[joiner-response] no key was loaded, so no reply was sent');
      return 'no-key';
    }
    if (got.stop === 'not-delivered') {
      // The key read itself failed: the reason is not known, so this is NOT the "no longer holds the key" case.
      console.warn('[joiner-response] the key could not be read, so no reply was sent');
      return 'not-delivered';
    }
    const key = got.key;
    const id = await loadIdentity(ownerFp);
    const ownPub: string = id?.identity?.public_key || '';
    if (!ownPub) return 'skipped'; // no own key to present — cannot build a verifiable response
    const displayName: string = id?.identity?.display_name || id?.identity?.name || '';
    const ownPin = canonicalAuthorityPin(id?.next_authority_commitment ?? id?.identity?.next_authority_commitment);
    // A giver you blocked gets nothing back. Read now, inside this try: if the book can't be read, no deposit goes out (the flow is fail-soft).
    const isBlocked = blockedInBook(await getAllContacts(ownerFp));
    const res = await sendJoinerResponse(
      {
        fingerprint: ownerFp,
        epoch: 0, // no key-rotation yet — the joiner ships contact.updates at epoch 0 (matches giver floor)
        publicKeyArmored: ownPub,
        displayName,
        privateKeyArmored: key.privateKey,
        passphrase: key.passphrase,
        // §5 canonical-fp binding: thread our PQ pubkeys so the giver recomputes our 64-hex canonical id.
        // Only when BOTH are present (a canonical identity); a classical identity omits them.
        ...(id?.post_quantum?.kem_public_key && id?.post_quantum?.sig_public_key
          ? { kemPublicKeyB64: id.post_quantum.kem_public_key, sigPublicKeyB64: id.post_quantum.sig_public_key }
          : {}),
        // Our own pin, read the way the card builder reads it (wrapper first, then the nested identity). Only a canonical value goes out.
        ...(ownPin ? { nextAuthorityCommitment: ownPin } : {}),
        ...(carried ? { carriedPass: carried } : {}),
      },
      {
        fingerprint: peer.fingerprint,
        publicKeyArmored: peer.publicKey,
        // HNDL: the giver's ML-KEM-1024 pubkey → hybrid seal. Absent (classical giver card) ⇒
        // buildJoinerResponseDeposit fail-closed-skips (null), never a classical/downgraded deposit.
        giverPqKemPublicKey: peer.pq?.pq_kem_public_key,
        inviteNonce: code,
      },
      { isBlocked },
    );
    if (!res.ok) {
      console.warn('[joiner-response] deposit not delivered (gate entry stands locally):', res.status);
      return 'not-delivered';
    }
    return 'sent';
  } catch (err) {
    console.warn('[joiner-response] deposit failed (gate entry stands locally):', err);
    return 'not-delivered';
  }
}

/**
 * The meeting-invite answer. It never falls back to the giver's ordinary mailbox: only the verified block's box and keys are used.
 * The same sheet commit's carried pass goes into the signed answer; a key/identity/read failure happens before the waiting record can exist.
 */
async function depositMeetAnswer(ownerFp: string, peer: PeerCard, code: string, carried: JoinerCarriedPass | null, afterRecord?: () => void): Promise<MeetAnswerSendResult> {
  const failed = (status: string): MeetAnswerSendResult => ({ state: 'failed', status, recordKept: false });
  try {
    if (!peer.meet) return failed('no-meet');
    const got = await keyForDeposit(ownerFp, { loadKey });
    if (got.stop) return failed(got.stop);
    const [id, pq] = await Promise.all([loadIdentity(ownerFp), loadPQKeys(ownerFp)]);
    const ownPub: string = id?.identity?.public_key || '';
    const displayName: string = id?.identity?.display_name || id?.identity?.name || '';
    const ownPin = canonicalAuthorityPin(id?.next_authority_commitment ?? id?.identity?.next_authority_commitment);
    const relayOrigin = ownBuildOrigin();
    if (!ownPub || !id?.post_quantum?.kem_public_key || !id?.post_quantum?.sig_public_key || !relayOrigin) return failed('identity-unreadable');
    return await sendMeetAnswer(
      {
        fingerprint: ownerFp,
        epoch: 0,
        publicKeyArmored: ownPub,
        displayName,
        privateKeyArmored: got.key.privateKey,
        passphrase: got.key.passphrase,
        pqKemPublicKey: id.post_quantum.kem_public_key,
        pqSigPublicKey: id.post_quantum.sig_public_key,
        pqSigningSecret: pqSigningSecretForMeetAnswer(pq),
        ...(ownPin ? { nextAuthorityCommitment: ownPin } : {}),
        ...(carried ? { carriedPass: carried } : {}),
      },
      { meet: peer.meet, code, relayOrigin },
      afterRecord ? { ...realMeetAnswerDeps, afterRecord } : realMeetAnswerDeps,
    );
  } catch {
    return failed('identity-unreadable');
  }
}

/**
 * One join per link. A changed link, or another identity opened in another tab while this one waited, starts the whole screen again: nothing shown or chosen for one
 * person, or by one owner, is carried over to the next.
 */
export function JoinerCeremony({ code, keyFragment }: { code: string; keyFragment: string }) {
  const [round, setRound] = useState(0);
  const startOver = useCallback(() => setRound((r) => r + 1), []);
  return <OneJoin key={JSON.stringify([round, code, keyFragment])} code={code} keyFragment={keyFragment} onStartOver={startOver} />;
}

function OneJoin({ code, keyFragment, onStartOver }: { code: string; keyFragment: string; onStartOver: () => void }) {
  const [phase, setPhase] = useState<Phase>('loading');
  const [kind, setKind] = useState<'card' | 'shard' | null>(null);
  const [peer, setPeer] = useState<PeerCard | null>(null);
  const [ownerFp, setOwnerFp] = useState<string | null>(null);
  const [noIdentity, setNoIdentity] = useState(false);
  const [alreadyKnown, setAlreadyKnown] = useState(false);
  const [giverState, setGiverState] = useState<GiverBlockedState>('unknown');
  // The line shown on THIS device's own done screen when a newer signed card from a known contact replaced what is saved for them (never on a view the other person sees).
  const [keyNotice, setKeyNotice] = useState<string | null>(null);
  // The joiner's sheet, drawn after the unlock. `drawn` = the start the switch shows (never a saved switch entry); `existingRow` = the contact, for someone in the book.
  const [row, setRow] = useState<SheetRow>('unknown');
  const [drawn, setDrawn] = useState<VisibilityStart | null>(null);
  const [drawing, setDrawing] = useState(false);
  const [existingRow, setExistingRow] = useState<Awaited<ReturnType<typeof getContactByFingerprint>>>(null);
  const [lensBag, setLensBag] = useState<OwnerCardBag | null>(null);
  const [lensBook, setLensBook] = useState<LensGrantBook | null>(null); // null = the lens book can't be read: no lens is given
  // 'choose' = the first buttons; 'confirm' = after Apply defaults or Change: the lens, one warning per method it widens, and Accept.
  const [stage, setStage] = useState<'choose' | 'confirm'>('choose');
  const [pickKind, setPickKind] = useState<'defaults' | 'change' | null>(null);
  const [switchOn, setSwitchOn] = useState(false);
  const [lensId, setLensId] = useState<string | null>(null);
  const [confirmed, setConfirmed] = useState<ReadonlySet<string>>(new Set());
  const [sheetNote, setSheetNote] = useState<string | null>(null);
  // The last Accept was refused by the owner's block list: the line, and Unblock beside it.
  const [blockedAccept, setBlockedAccept] = useState<BlockedAdd | null>(null);
  const [unblocking, setUnblocking] = useState(false);
  const [doneText, setDoneText] = useState<string[] | null>(null);
  const [declined, setDeclined] = useState(false);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Unlock gate: the joiner arrives at /c/ with a LOCKED session (the memory-only session key does not survive the navigation). The sheet can only be drawn from an
  // open book, and Accept signs the answer, so the passphrase is asked first. In the in-app scan path the vault is already unlocked, so this never shows.
  const [unlockPass, setUnlockPass] = useState('');
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockBusy, setUnlockBusy] = useState(false);
  // The open identity's key record is the old plaintext form and nothing of it is under a passphrase: no unlock here proves anything, so the set step comes first (377e).
  const [legacyOnly, setLegacyOnly] = useState(false);
  const [setStepOpen, setSetStepOpen] = useState(false);
  // Why the join stopped for want of this device's key (joiner-key-gate): the screen then shows that line alone, with no button and no passphrase box.
  const [joinStop, setJoinStop] = useState<JoinStop | null>(null);
  // Set only when the reply to the giver could not be signed because this device's key was gone by the time of the deposit, AFTER the Gate write (replyNoteFor): the done screen then says so.
  const [replyNote, setReplyNote] = useState<string | null>(null);
  const [identityCollisionNote, setIdentityCollisionNote] = useState<string | null>(null);

  // Shard ("the tear") landing on this device.
  // The lines before Accept, made from the link at mount; until then the wording that claims nothing (no name from the link).
  const [shardIntro, setShardIntro] = useState(() => preAcceptLines(undefined));
  const [shardState, setShardState] = useState<'idle' | 'accepting' | 'accepted' | 'exists'>('idle');
  const [shardMsg, setShardMsg] = useState<string>('');
  // The piece is kept sealed under the session key, so keeping it needs the OPEN identity's passphrase. The prompt stays until an unlock keeps it (no dismiss control);
  // while it is open, the heading with the giver's name is hidden (ledger row 375 v4) and 375b sits under the prompt.
  const [shardNeedsUnlock, setShardNeedsUnlock] = useState(false);
  const [shardNoCheck, setShardNoCheck] = useState(false);

  const startedRef = useRef(false);

  // --- Mount: get our identity, resolve + decrypt the relay, classify the payload. ---
  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;
    let cancelled = false;

    (async () => {
      try {
        const fp = await getActiveFingerprint();
        if (cancelled) return;
        if (!fp) {
          // Somebody without an open vault is asked to open it first (see the top of this file). No active identity =
          // nothing to add them to. A dedicated screen, not a scary error.
          setNoIdentity(true);
          return;
        }
        setOwnerFp(fp);
        // Read-only: whether this device can check a passphrase for the open identity at all. Any doubt reads as not legacy-only (the store refuses on its own).
        void deviceKeyState(fp).then((st) => { if (!cancelled) setLegacyOnly(st === 'legacy-only'); }).catch(() => {});
        // Read-only: no key row for this identity on this device (or the keys can't be read) = the join stops here, before any button or passphrase box (never rejects: a failed read is an answer).
        void keyGateBeforePrompt(fp, { readKeyRecordForm }).then((stop) => { if (!cancelled && stop) setJoinStop(stop); });

        const decrypted = await resolveRelay(code, keyFragment);
        if (cancelled) return;

        const parsed = JSON.parse(decrypted);
        if (parsed?.type === SHARD_CUSTODY_TYPE) {
          setKind('shard');
          setShardIntro(preAcceptLines(parsed));
          setPeer(null);
          (window as any).__svrnty_shard = parsed;
          return;
        }

        // A meeting invite is the signed package {card, meet}; an ordinary Grow card keeps the old road. The block is verified
        // BEFORE the reassuring card is drawn: a true card with a forged or expired block must not become an answer somewhere else.
        const invitePkg = parseInvitePackage(decrypted);
        let cardPayload: unknown = parsed;
        let meet: MeetBlock | null = null;
        let d: Awaited<ReturnType<typeof classifyImportedCard>>;
        if (invitePkg) {
          if (!isMeetingInviteLive()) {
            setError(INVITE_FRESH_LINK);
            return;
          }
          const origin = ownBuildOrigin();
          const verdict = origin ? await verifyInvitePackage(invitePkg, { relayOrigin: origin, now: Date.now() }) : { refused: 'bad-card' as const };
          if (cancelled) return;
          if ('refused' in verdict) {
            setError(verdict.refused === 'other-server' ? OTHER_SERVER : verdict.refused === 'expired' ? INVITE_EXPIRED : INVITE_FRESH_LINK);
            return;
          }
          d = verdict.card;
          cardPayload = invitePkg.card;
          meet = invitePkg.meet;
        } else {
          if (isMeetingInviteLive()) {
            // The meeting format is the invite format: a bare card is not an invite any more. A recovery piece returned above;
            // anything else stops here with nothing written and nothing sent.
            setError(INVITE_FRESH_LINK);
            return;
          }
          // C2 / Invariant-1 + signature: classify the card BEFORE showing the reassuring fingerprint box or
          // persisting anything. Branch 1 (fp↔key fail / malformed) refuses the card — otherwise the
          // out-of-band "is this your fingerprint?" ritual would falsely pass while the stored key is an
          // attacker's. Branches 2/3/4 import the classical contact; the pq sub-disposition decides whether
          // the authenticated pq_kem/pq_sig is stored (spec §4). THIS IS THE ANTI-SPOOF GATE — unchanged.
          d = await classifyImportedCard(parsed); // beacon-key: unused here (checked at persist time, with my own key and the held key)
          if (cancelled) return;
        }
        if (!d.importClassical) {
          setError(invitePkg
            ? INVITE_FRESH_LINK
            : 'This card could not be verified — its fingerprint does not match its key, so it was not imported. Ask them to send you a fresh link.');
          return;
        }
        const p = (invitePkg ? invitePkg.card.identity : cardIdentity(cardPayload)) as Record<string, unknown>;
        setKind('card');
        setPeer({
          name: nameFromOutside(p.display_name, p.name, p.peer_name),
          fingerprint: textField(p.fingerprint) || textField(p.peer_fingerprint),
          publicKey: textField(p.public_key) || textField(p.publicKey),
          email: emailFromOutside(p.email),
          pq: d.pq,
          deviceMailbox: d.deviceMailbox,
          authorityPin: d.authorityPin,
          document: d.document,
          // A meeting card is in the detached signature format. Keep its whole verified package so the known-contact checks reclassify it
          // through the detached-card path, with whatever identity-document fields it truly carries; never invent undefined document fields.
          card: invitePkg ?? parsed,
          alarm: d.alarm === 'reject' ? 'quiet' : d.alarm,
          meet,
        });
        setPhase('card');
      } catch (err: any) {
        if (cancelled) return;
        setError(joinerFailureMessage(err, 'openLink'));
      }
    })();

    return () => {
      cancelled = true;
      // Re-arm: React StrictMode (next dev) runs setup -> cleanup -> setup. Without this the second setup
      // returns at the guard while the first was cancelled, so nothing ever resolves and the card never loads.
      startedRef.current = false;
    };
  }, [code, keyFragment]);

  // A locked book says nothing about anybody: the sheet goes back to asking for the unlock, and nothing chosen on it is kept.
  useEffect(() => {
    return subscribeSessionLock(() => { setRow('unknown'); setDrawn(null); setStage('choose'); setPickKind(null); setConfirmed(new Set()); });
  }, []);

  // Unlock/app-open/foreground/online retry of waiting meeting answers. The module itself is dark while isMeetingInviteLive is false.
  useEffect(() => {
    if (!ownerFp || !isMeetingInviteLive()) return;
    const again = () => { if (document.visibilityState === 'visible') void sendMeetAnswersOnEvent(ownerFp); };
    again();
    window.addEventListener('online', again);
    document.addEventListener('visibilitychange', again);
    return () => {
      window.removeEventListener('online', again);
      document.removeEventListener('visibilitychange', again);
    };
  }, [ownerFp]);

  // --- The joiner's sheet. It is the joiner's Admit: Accept makes the giver a contact, with what the sheet shows, in ONE commit, and only then sends the answer. ---
  // Drawn only from an open session: a locked book can't say whether this person is already a contact (row 'unknown' = the unlock comes first).
  // Every read here is a read, never a write. A saved switch entry is never the start (joinerVisibilityStart): what the sheet shows is the contact's state or the owner's default.
  // Two draws can run at once (the card arriving, an unlock): only the newest may put anything on the screen, whichever of them ends last.
  const drawTurn = useRef(0);
  const drawSheet = useCallback(async () => {
    if (!peer || !ownerFp) return;
    const turn = ++drawTurn.current;
    const late = () => turn !== drawTurn.current;
    setDrawing(false); // an older draw no longer ends its own "drawing"; this one starts its own below
    // No sheet on a device that holds no key for this identity, or can't read its keys: asked BEFORE the prompt, because on such a device any typed text "unlocks".
    const early = await keyGateBeforePrompt(ownerFp, { readKeyRecordForm });
    if (late()) return;
    if (early) { setJoinStop(early); return; }
    if (!isSessionUnlocked()) { setRow('unknown'); return; }
    setDrawing(true);
    setError(null);
    try {
      const existing = peer.fingerprint ? await getContactByFingerprint(ownerFp, peer.fingerprint) : null;
      // For the PERSON: a Block on any row of theirs counts, and a read that fails is 'unknown', which is drawn like 'blocked' (nothing is sent).
      const giver: GiverBlockedState = existing ? await giverBlockedState(() => getAllContacts(ownerFp), admitsPersonOfRow, existing) : 'not-blocked';
      const passes = existing ? await passExchangeState(ownerFp, peer.fingerprint) : 'none';
      const start = await joinerVisibilityStart(ownerFp, peer);
      if ((await getActiveFingerprint()) !== ownerFp) { lockSession(); onStartOver(); return; } // another tab opened another identity while this one read
      const id = await loadIdentity(ownerFp);
      // The sealed card is loaded first: a sheet drawn while it still opens would show the empty card's lens. A card that can't be opened gives no lens (null); the person can still be accepted.
      const bag = await loadCardForSheet(ownerFp, id?.identity?.email);
      // An unreadable lens book is never written over and gives no lens (null here); the person can still be accepted.
      const book = await loadLensGrants(ownerFp).then((b) => (b.unreadable === true ? null : b), () => null);
      if (late()) return;
      // The book locked while these reads were under way: the lock already took the sheet away, and a late answer must not draw it again on a locked book.
      if (!isSessionUnlocked()) { setRow('unknown'); setDrawn(null); return; }
      // Locked and unlocked again while the card loaded: the card isn't there, so there is nothing true to draw. The unlock comes first, and draws.
      if (bag === 'not-loaded') { setRow('unknown'); setDrawn(null); return; }
      setExistingRow(existing);
      setGiverState(giver);
      setLensBag(bag);
      setLensBook(book);
      setDrawn(start);
      setSwitchOn(start.visible);
      setLensId(existing ? (book ? lensForRecipient(book, peer.fingerprint) : null) : bag?.defaultLensId ?? null);
      setConfirmed(new Set());
      setStage('choose');
      setPickKind(null);
      setRow(sheetRow({ unlocked: true, existing: existing !== null, giver, passes }));
    } catch (err) {
      if (late()) return;
      setRow('unknown');
      setDrawn(null);
      setError(describeAtRestError(err) ?? visibilityStopMessage(err) ?? joinerFailureMessage(err, 'accept'));
    } finally {
      if (!late()) setDrawing(false); // the newest draw ends it
    }
  }, [peer, ownerFp, onStartOver]);

  // The card arrived with the session already open (the in-app scan): draw at once. After the /c/ navigation it is locked, and the unlock draws.
  useEffect(() => {
    if (phase !== 'card' || !peer || !ownerFp || !isSessionUnlocked()) return;
    void drawSheet();
  }, [phase, peer, ownerFp, drawSheet]);

  // For somebody already in the book: the checks the old tap made before anything is written (beacon key, pin, back-fill), unchanged. False = it stopped, and said why.
  const knownChecks = useCallback(async (existing: NonNullable<Awaited<ReturnType<typeof getContactByFingerprint>>>): Promise<boolean> => {
    if (!peer || !ownerFp) return false;
    // The beacon key (the shared decision): checked against my own key and the key this contact holds, now that the session is unlocked.
    const ownBeacon = await ownBeaconFrom(() => readBeaconKeyRecord(ownerFp), beaconPublicKeyOf);
    const beaconDisposition = peer.meet
      ? await classifyDetachedCard((peer.card as InvitePackage).card, peer.card as InvitePackage, {
        ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
        knownBeacon: knownBeaconOf(existing),
      })
      : await classifyImportedCard(peer.card, {
        ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
        knownBeacon: knownBeaconOf(existing),
      });
    const rowId = await rowDerivedId(existing); // the id the ROW's own keys hash to: a key is stored only for the identity this row IS
    const rowKeys = rowKeysOf(existing); // the keys that id came from: the writes below refuse a row whose keys are not these
    const beaconIntake = decideBeaconIntake(existing, beaconDisposition, ownBeacon, rowId);
    if (beaconIntake.verdict === 'loud') {
      // The same generation with a DIFFERENT beacon key is loud and changes nothing; the sentence carries no key and no generation.
      setError(beaconKeyConflictMessage(existing.name));
      return false;
    }
    if (peer.authorityPin && existing.next_authority_commitment && existing.next_authority_commitment !== peer.authorityPin) {
      // first write wins: a valid card with a DIFFERENT pin is loud and changes nothing (same rule and same words as the Contacts import).
      // The name is the BOOK's (existing.name), never the card's: the card may be the impersonator's.
      setError(authorityPinConflictMessage(existing.name));
      return false;
    }
    if (beaconIntake.verdict === 'backfill' && beaconIntake.keyBackfill) {
      // A key for a contact that holds none: its own compare-and-set, which re-checks the FRESH row (no key yet, the same keys the id was derived from). The generic update below never carries a beacon field.
      await backfillContactBeaconKey(existing.id, { ...beaconIntake.keyBackfill, rowKeys });
    }
    if (knownCardBackfill(existing, peer) !== null) {
      // The same rule as the Contacts import, decided again on the record the write is applied to.
      await updateContact(existing.id, (held) => knownCardBackfill(held, peer) ?? {});
    }
    if (beaconIntake.verdict === 'backfill-signer' && beaconIntake.signerBackfill) {
      // The signer of a key already held: its own compare-and-set, which re-checks the row (never the generic update above).
      await backfillContactBeaconSigner(existing.id, { ...beaconIntake.signerBackfill, rowKeys });
    }
    if (beaconIntake.verdict === 'replace' && beaconIntake.replace) {
      // A newer SIGNED card for a contact we hold a beacon key for (the verdict exists only under a valid signature; `existing` was looked up by the card's verified
      // fingerprint). The new key is NEVER written by the back-fill above: `fields` is empty for a replace. It goes through the one release-first function.
      // The words name the BOOK's contact (existing.name), never the name the card carries.
      setKeyNotice(replaceNotice(await replaceContactBeaconKey(ownerFp, { contact: existing, next: { ...beaconIntake.replace, rowKeys } }), existing.name));
    }
    // Nothing here confirms a pair: a ceremony card is NOT bound to this session (the link is not single-use, serves the same card for its whole 7-day life to anyone
    // holding it, and carries no joiner nonce), so it is not evidence that the key is fresh. See beacon-confirmed.ts.
    return true;
  }, [peer, ownerFp]);

  // The lens the owner is about to give, as a plan against the stored book (R3: every method it would widen is confirmed on its own before Accept). Null = no lens is given.
  const lensChoice = (kind: 'defaults' | 'change' | 'keep'): SheetLensChoice | null => {
    if (kind === 'keep' || !peer || !lensBag || !lensBook) return null;
    // "Apply defaults" gives the default as stored in the card the sheet read (the commit pins the card to it); "Change" gives the lens picked.
    const id = kind === 'defaults' ? lensBag.defaultLensId ?? null : lensId;
    if (id === null) return null;
    return { bag: lensBag, plan: planLensReassign(lensBag, lensBook, peer.fingerprint, id), ...(kind === 'defaults' ? { defaultShown: id } : {}) };
  };

  /** Accept was refused by the block list, nothing was written: the add's words, with Unblock when the list names them. */
  const refusedByList = useCallback((err: unknown): boolean => {
    const line = acceptBlockedMessage(err);
    if (line === null || !peer) return false;
    setBlockedAccept({ person: peer.fingerprint, line, offer: (err as AdmitBlockedError).standing === 'on-list' });
    return true;
  }, [peer]);
  // Unblock beside the refusal. The sheet is drawn again from what is stored now, and the owner taps Accept again.
  const unblockThenAccept = useCallback(async () => {
    if (!ownerFp || !blockedAccept || unblocking || adding) return;
    const { person } = blockedAccept;
    setUnblocking(true);
    try {
      await assertBookOpens(ownerFp); // the whole book must open before a write (a row that doesn't could be a blocked person's)
      const { end } = await unblockBeforeAdding(ownerFp, person);
      if (end === 'done') await drawSheet();
      setBlockedAccept({ person, ...afterUnblock({ end, inContacts: false }, ADD_BLOCK_COPY.unblockedNowAccept) }); // Accept is still there for a contact, too: it links the two phones
    } catch (err) {
      setBlockedAccept(null);
      setError(describeAtRestError(err) ?? joinerFailureMessage(err, 'accept'));
    } finally {
      setUnblocking(false);
    }
  }, [ownerFp, blockedAccept, unblocking, adding, drawSheet]);

  // --- Accept: the ONE commit, then the answer. ---
  const acceptPick = useCallback(async (kind: 'defaults' | 'change' | 'keep') => {
    if (!peer || !ownerFp || !drawn || adding) return;
    if (row !== 'new' && row !== 'known-mutual' && row !== 'known-waiting') return;
    setAdding(true);
    setError(null);
    setSheetNote(null);
    setIdentityCollisionNote(null);
    setBlockedAccept(null);
    // This tab holds a key that no longer fits what is open on this device: it locks and begins again. Nobody was added.
    const startAgain = () => { lockSession(); onStartOver(); };
    try {
      // The contact and the answer both need this identity's private key. Asked in the open session, BEFORE the first write: a key row can be there and still not open.
      const atWrite = await keyGateAtWrite(ownerFp, { loadKey });
      if (atWrite) { setJoinStop(atWrite); return; }
      // Keys another tab replaced since this unlock end here as a stale tab (it starts again), before anything is written or sent.
      await assertKeysUnchanged();
      let pin: string | null = null;
      if (row === 'new') {
        // First write wins at the Gate too: someone already waiting here under a DIFFERENT pin is loud and changes nothing. No book entry, so the sentence carries no name.
        const pinMerge = mergeArrivalPin(await getGateArrival(ownerFp, peer.fingerprint), peer.authorityPin);
        if (pinMerge.conflict) { setError(gateAuthorityPinConflictMessage()); return; }
        pin = pinMerge.pin ?? null;
      } else if (!existingRow || !(await knownChecks(existingRow))) {
        return;
      }
      const arrival = sheetArrival(peer, clampArrivalName(peer.name), code, pin, new Date());
      const lens = lensChoice(kind);
      const pick: SheetPick = row === 'new' ? (kind === 'defaults' ? { kind: 'defaults' } : { kind: 'switch', on: switchOn }) : { kind: 'keep' };
      const documentInput = {
        card: peer.document && typeof peer.document === 'object' && 'first' in peer.document ? { first: peer.document.first, firstKeys: peer.document.firstKeys } : null,
        cardAuthorityPin: peer.authorityPin,
        // The tap's own check again, for the row this attempt would use: a card that has become loud may not ride in under cover of the Accept.
        allowExistingRecord: (fresh: ContactRecord) => cardDocumentAllowed(fresh, peer, () => ownBeaconFrom(() => readBeaconKeyRecord(ownerFp), beaconPublicKeyOf)),
      };
      const end = await acceptSheet(pick, row, drawn, {
        read: () => joinerVisibilityStart(ownerFp, peer),
        savedRow: () => savedChoicesRow(ownerFp),
        still: async () => {
          const sameOwner = (await getActiveFingerprint()) === ownerFp;
          if (!sameOwner) startAgain(); // another tab opened another identity while this one waited
          return sameOwner;
        },
        commit: sheetCommit(ownerFp, arrival, lens, { accept: acceptJoinerSheet, acceptDeps: (admit) => realJoinerAcceptDeps(admit, anewLine(row, isPassExchangeLive(), '') !== null, arrival.inviteNonce), admit: admitWithVisibility, lensRows: lensGrantMoreRows }, documentInput),
      });
      if (end.step === 'stopped') return;
      if (end.step === 'redraw') {
        // What is true now is not what the sheet showed: nothing was written. It is drawn again and waits for their tap.
        await drawSheet();
        setSheetNote(JOINER_SHEET_COPY.sheetChanged);
        return;
      }
      if (end.step !== 'done') {
        if (isStaleTab(end.error)) return startAgain();
        const why = codeOf(end.error);
        if (why === 'default-lens-changed' || why === 'lens-confirm-stale') {
          // The lens shown is not the lens the book would give now: nothing was written; drawn again, asked again.
          await drawSheet();
          setSheetNote(why === 'default-lens-changed' ? JOINER_SHEET_COPY.defaultLensChanged : JOINER_SHEET_COPY.sheetChanged);
          return;
        }
        if (end.error instanceof AdmitIdentityCollisionError) {
          setError(joinerCollisionLine(end.error, await heldCollisionName(ownerFp, end.error)));
          return;
        }
        if (refusedByList(end.error)) return;
        setError(visibilityStopMessage(end.error) ?? joinerFailureMessage(end.error, 'accept'));
        return;
      }
      // Committed. Only the set this commit stored and read back rides in the answer. A collision refusal after the commit is said beside the done lines.
      const admittedContact = await getContactByFingerprint(ownerFp, peer.fingerprint).catch(() => null);
      const collisionLine = joinerExistingCollisionLine(end.result.identity as AdmitIdentityOutcome, admittedContact?.name ?? existingRow?.name ?? '');
      if (collisionLine) setIdentityCollisionNote(collisionLine);
      const carried = end.result.carried;
      const lensName = lens ? lensById(lens.bag, lens.plan.toLensId)?.name ?? null : null;
      if (row === 'new' && peer.meet) {
        // The local write of the waiting record is not relay time: the done screen waits for it, then bounds only the POST.
        const result = await meetAnswerOutcomeWithin((afterRecord) => depositMeetAnswer(ownerFp, peer, code, carried, afterRecord));
        setDoneText(meetAnswerDoneLines(result.state, peer.name, result.recordKept));
        setPhase('done');
        return;
      }
      if (row === 'new') {
        // The done line says whether the answer went, so it waits for the send, but never longer than answerWithin allows (the person is a contact already).
        const outcome = await answerWithin(depositJoinerResponse(ownerFp, peer, code, carried));
        const lensOutcome: LensOutcome = lensName !== null ? { kind: 'applied', lens: lensName } : lensBook === null || lensBag === null ? { kind: 'unreadable' } : { kind: 'none' };
        setReplyNote(replyNoteFor(outcome));
        setDoneText(doneLinesNew(peer.name, outcome, lensOutcome));
        setPhase('done');
        return;
      }
      // Somebody already in the book: the Block is read again at send time (the known-giver tail); only a fresh 'not-blocked' read sends.
      const sending: { outcome?: Promise<DepositOutcome> } = {};
      const meetingSending: { outcome?: Promise<MeetAnswerSendResult> } = {};
      const state = await runKnownGiverTail({
        readBook: () => getAllContacts(ownerFp),
        admits: admitsPersonOfRow,
        existing: existingRow,
        show: setGiverState,
        deposit: () => { if (peer.meet) meetingSending.outcome = meetAnswerOutcomeWithin((afterRecord) => depositMeetAnswer(ownerFp, peer, code, carried, afterRecord)); else sending.outcome = depositJoinerResponse(ownerFp, peer, code, carried); },
        done: () => undefined,
      });
      if (state === 'not-blocked' && peer.meet && meetingSending.outcome) {
        const result = await meetingSending.outcome;
        setDoneText(meetAnswerDoneLines(result.state, existingRow?.name ?? peer.name, result.recordKept));
      } else if (state === 'not-blocked' && !peer.meet && sending.outcome) {
        const outcome = await answerWithin(sending.outcome);
        const before = lensBook ? lensForRecipient(lensBook, peer.fingerprint) : null;
        const changedTo = lens && lens.plan.toLensId !== before ? lensName : null;
        setDoneText(doneLines(row, existingRow?.name ?? peer.name, outcome, changedTo));
      }
      setAlreadyKnown(true);
      setPhase('done');
    } catch (err: any) {
      if (isStaleTab(err)) return startAgain();
      if (refusedByList(err)) return;
      setError(describeAtRestError(err) ?? joinerFailureMessage(err, 'accept'));
    } finally {
      setAdding(false);
    }
  }, [peer, ownerFp, code, adding, row, drawn, existingRow, switchOn, lensBag, lensBook, lensId, onStartOver, drawSheet, knownChecks, refusedByList]);

  // A blocked giver (or one whose Block can't be read): the old known-giver road, unchanged. Nothing is committed and nothing is sent; the tail tells them.
  const finishBlocked = useCallback(async () => {
    if (!peer || !ownerFp || !existingRow || adding) return;
    setAdding(true);
    setError(null);
    try {
      const atWrite = await keyGateAtWrite(ownerFp, { loadKey });
      if (atWrite) { setJoinStop(atWrite); return; }
      // Keys another tab replaced since this unlock end here as a stale tab (it starts again), before the back-fills.
      await assertKeysUnchanged();
      if (!(await knownChecks(existingRow))) return;
      setAlreadyKnown(true);
      await runKnownGiverTail({
        readBook: () => getAllContacts(ownerFp),
        admits: admitsPersonOfRow,
        existing: existingRow,
        show: setGiverState,
        deposit: () => { if (!peer.meet) void depositJoinerResponse(ownerFp, peer, code, null); },
        done: () => setPhase('done'),
      });
    } catch (err: any) {
      if (isStaleTab(err)) { lockSession(); onStartOver(); return; }
      setError(describeAtRestError(err) ?? joinerFailureMessage(err, 'accept'));
    } finally {
      setAdding(false);
    }
  }, [peer, ownerFp, code, existingRow, adding, knownChecks, onStartOver]);

  // Not now: nothing is written, nothing is sent, and nothing is claimed.
  const notNow = () => { setDeclined(true); setPhase('done'); };

  // Unlock the identity to sign the mutual connection, then add to the gate + deposit. initSessionKey
  // derives the key WITHOUT validating, so the store's proveUnlockFor decides what proves the passphrase (a sealed key
  // decrypts, or every sealed record of a mixed owner opens; a plaintext key alone proves nothing and sends to the set
  // step), and the session is locked again on failure so isSessionUnlocked stays honest.
  const submitUnlock = useCallback(async () => {
    if (!ownerFp || !unlockPass || unlockBusy) return;
    setUnlockBusy(true);
    setUnlockError(null);
    try {
      // The prompt shows as soon as the card is up, so the key row can go while it waits. Asked again BEFORE the typed text is used: on a device with no key any text "unlocks".
      const early = await keyGateBeforePrompt(ownerFp, { readKeyRecordForm });
      if (early) { setUnlockPass(''); setJoinStop(early); return; }
      await initSessionKey(unlockPass);
      // The store's one rule for what proves this passphrase (a plaintext key never does): sealed -> the key decrypts; mixed -> every sealed record opens.
      if ((await proveUnlockFor(ownerFp)) === 'needs-set-step') { setUnlockPass(''); setLegacyOnly(true); return; }
      setUnlockPass('');
      await drawSheet(); // now unlocked → the sheet can say who this is to you
    } catch (e) {
      lockSession(); // clear the bad session key so the gate stays honest
      setUnlockError(unlockFailureLineFor(await classifyUnlockFailure(e, () => readKeyRecordForm(ownerFp)), 'That passphrase didn’t unlock your identity. Please try again.'));
    } finally {
      setUnlockBusy(false);
    }
  }, [ownerFp, unlockPass, unlockBusy, drawSheet]);

  // --- Shard ("the tear") accept ---
  // The piece is kept SEALED under the session key, for the identity that is OPEN (ownerFp). The store refuses, writing nothing, when the device is locked
  // (HeldShardLocked) or when the session does not open that identity (HeldShardHolderNotOpen). Both refusals bring the passphrase prompt back; they are never
  // shown as "couldn't be saved". Only after a TYPED passphrase does a refusal say why: another identity's passphrase (375c) or a wrong one (the peer branch's line).
  const keepShard = useCallback(async (afterTypedUnlock: boolean): Promise<void> => {
    if (!ownerFp) return;
    const raw = (window as any).__svrnty_shard;
    if (!raw || !raw.shard) {
      setShardMsg('The piece could not be read.');
      return;
    }
    setShardState('accepting');
    try {
      await storeHeldShard(ownerFp, {
        owner_fingerprint: raw.from?.fingerprint || raw.shard.identity_fingerprint || '',
        owner_name: nameFromOutside(raw.from?.name),
        shard: raw.shard,
        threshold: raw.threshold || raw.shard.threshold || 0,
        total: raw.total || 0,
      } as any);
      setShardNeedsUnlock(false);
      setShardMsg(keeperHeldLine(raw));
      setShardState('accepted');
      try { delete (window as any).__svrnty_shard; } catch { /* ignore */ }
    } catch (err: any) {
      setShardState('idle');
      if (err instanceof HeldShardLocked || err instanceof HeldShardHolderNotOpen) {
        // Nothing was written. Back to the prompt (375a + 375b). After a typed passphrase, the line comes from ONE function that asks why the piece was refused (while the session is still open),
        // locks the session on every branch so the screen stays honest, and returns the line (row 391: on a device with nothing to check a passphrase against it is the cannot-check sentence).
        if (afterTypedUnlock && err instanceof HeldShardHolderNotOpen) {
          const r = await pieceRefusalFor({ owner: ownerFp, anyOpen: err.anyOpen, deps: { deviceKeyState, pieceRefusalCause, lockSession } });
          setShardNoCheck(r.cannotCheck);
          setUnlockError(r.line);
        }
        setShardNeedsUnlock(true);
        return;
      }
      // The open identity is unlocked and the store failed: the prompt closes, and the retry is real (375b would be false here: they did unlock).
      setShardNeedsUnlock(false);
      setShardMsg(joinerFailureMessage(err, 'keepPiece'));
    }
  }, [ownerFp]);

  const acceptShard = useCallback(async () => {
    if (!ownerFp) return;
    if (!isSessionUnlocked()) {
      // Locked: ask for the passphrase first. Nothing is written until a store succeeds.
      setShardNeedsUnlock(true);
      return;
    }
    await keepShard(false);
  }, [ownerFp, keepShard]);

  // The passphrase typed in the shard prompt. initSessionKey checks nothing by itself, so the STORE decides: it keeps the piece only if this session opens the
  // open identity. KeyEpochUnreadable (the device's epoch row) is refused here, with its own neutral line.
  const submitShardKeepUnlock = useCallback(async () => {
    if (!ownerFp || !unlockPass || unlockBusy) return;
    setUnlockBusy(true);
    setUnlockError(null);
    setShardNoCheck(false);
    try {
      try {
        await initSessionKey(unlockPass);
      } catch (e) {
        lockSession();
        // A wrong passphrase never throws here (it reaches the store and comes back as HeldShardHolderNotOpen). What throws is the device's epoch row (its own
        // neutral line) or a fault, where "couldn't be saved, try again" is true (no piece was written, and the piece is still in the page) and the wrong line would not be.
        setUnlockError(unlockFailureLine(e, JOINER_FAILURE_MESSAGES.keepPiece));
        return;
      }
      setUnlockPass('');
      await keepShard(true);
    } finally {
      setUnlockBusy(false);
    }
  }, [ownerFp, unlockPass, unlockBusy, keepShard]);

  // 377e: on a legacy-only device the passphrase prompt would prove nothing, so it is replaced by the line and the set step. onDone runs with the key sealed and the
  // session open under the new passphrase, the open identity verified: the action that was waiting (add / keep) then runs as after an unlock.
  const legacyGate = (onDone: () => void) => (
    <div style={{ marginTop: 18 }} data-testid="joiner-legacy-gate">
      {!setStepOpen ? (
        <>
          <p style={{ ...subStyle, marginBottom: 12 }}>{LEGACY_DEVICE_COPY.joinerNeedsPassphrase}</p>
          <button style={primaryBtnStyle} onClick={() => setSetStepOpen(true)}>{LEGACY_DEVICE_COPY.openSetStep}</button>
        </>
      ) : (
        <LegacyDeviceSetStep
          fingerprint={ownerFp ?? ''}
          onDone={(r) => { setLegacyOnly(false); setSetStepOpen(false); if (r.open) onDone(); /* else: the session is locked: the passphrase prompt shows (legacyOnly is off) */ }}
          onRecheck={(notice) => { setLegacyOnly(false); setSetStepOpen(false); if (notice) setUnlockError(notice); }}
        />
      )}
    </div>
  );

  // The sheet itself (row known). Every sentence on it comes from joiner-sheet.ts, where each has a test.
  const renderSheet = () => {
    if (!peer) return null;
    const note = sheetNote && <p role="status" style={{ ...subStyle, marginTop: 12, fontSize: 13 }} data-testid="join-sheet-note">{sheetNote}</p>;
    if (row === 'blocked') {
      return (
        <>
          <button style={{ ...primaryBtnStyle, opacity: adding ? 0.6 : 1 }} disabled={adding} data-testid="join-sheet-continue" onClick={() => void finishBlocked()}>
            {JOINER_SHEET_COPY.blockedContinue}
          </button>
          <button style={secondaryBtnStyle} disabled={adding} data-testid="join-sheet-not-now" onClick={notNow}>{JOINER_SHEET_COPY.notNow}</button>
        </>
      );
    }
    const known = row !== 'new';
    const name = known ? existingRow?.name ?? peer.name : peer.name;
    const held = lensBag && lensBook ? lensById(lensBag, lensForRecipient(lensBook, peer.fingerprint))?.name : undefined;
    const lead = sheetLead(row, name, held ?? null);
    const anew = anewLine(row, isPassExchangeLive(), name);
    const choice = stage === 'confirm' && pickKind ? lensChoice(pickKind) : null;
    const added = choice ? choice.plan.added : [];
    const warnings = wideningWarnings(added, name, lensWideningWarning, methodLabel);
    const willSee = choice ? lensById(choice.bag, choice.plan.toLensId)?.name : undefined;
    return (
      <>
        {lead && <p style={{ ...subStyle, marginTop: 16, fontSize: 13 }} data-testid="join-sheet-lead">{lead}</p>}
        {anew && <p style={{ ...subStyle, marginTop: 8, fontSize: 13 }} data-testid="join-sheet-anew">{anew}</p>}
        {!known && (
          // Drawn from the contact's state or the owner's default, never from a saved switch entry. It moves only after "Change what they see".
          <VisibilitySwitch
            name={peer.name}
            checked={switchOn}
            disabled={!(stage === 'confirm' && pickKind === 'change') || adding}
            gateLine
            onToggle={(next) => setSwitchOn(next)}
          />
        )}
        {!known && !lensBag && (
          <p style={{ ...subStyle, marginTop: 12, fontSize: 13 }} role="status" data-testid="join-card-closed">{OWNER_DATA_COPY.acceptNoLens(name)}</p>
        )}
        {stage === 'confirm' && pickKind === 'change' && lensBag && lensBook && (
          <div style={{ marginTop: 14 }}>
            <OwnerLensPicker
              lenses={lensBag.lenses}
              selectedId={lensId ?? undefined}
              defaultId={lensBag.defaultLensId}
              onSelect={(id) => { setLensId(id); setConfirmed(new Set()); }}
              testId="join-lens-picker"
            />
          </div>
        )}
        {stage === 'confirm' && willSee && (
          <p style={{ ...subStyle, marginTop: 12, fontSize: 13 }} data-testid="join-sheet-will-see">{JOINER_SHEET_COPY.willSee(name, willSee)}</p>
        )}
        {warnings.map((w) => (
          // R3: one confirm per method that widens, each on its own; no "confirm all".
          <label key={w.id} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', marginTop: 10, fontSize: 13, color: C.ink }}>
            <input
              type="checkbox"
              data-testid={`join-widen-${w.id}`}
              checked={confirmed.has(w.id)}
              disabled={adding}
              onChange={(e) => {
                const next = new Set(confirmed);
                if (e.target.checked) next.add(w.id); else next.delete(w.id);
                setConfirmed(next);
              }}
            />
            <span>{w.text}</span>
          </label>
        ))}
        {note}
        {stage === 'choose' ? (
          <>
            <button
              style={{ ...primaryBtnStyle, opacity: adding ? 0.6 : 1 }}
              disabled={adding}
              data-testid={known ? 'join-sheet-keep' : 'join-sheet-defaults'}
              onClick={() => {
                if (known) { void acceptPick('keep'); return; }
                // "Apply defaults" gives the owner's default lens, through the same per-method warnings: nothing to confirm = Accept at once.
                const plan = lensBag && lensBook && lensBag.defaultLensId ? planLensReassign(lensBag, lensBook, peer.fingerprint, lensBag.defaultLensId) : null;
                if (!plan || !plan.widening) { void acceptPick('defaults'); return; }
                setPickKind('defaults');
                setConfirmed(new Set());
                setStage('confirm');
              }}
            >
              {known ? JOINER_SHEET_COPY.keepAsItIs : JOINER_SHEET_COPY.applyDefaults}
            </button>
            {(!known || (lensBag && lensBook && lensBag.lenses.length > 0)) && (
              <button style={secondaryBtnStyle} disabled={adding} data-testid="join-sheet-change" onClick={() => { setPickKind('change'); setConfirmed(new Set()); setStage('confirm'); }}>
                {JOINER_SHEET_COPY.change}
              </button>
            )}
          </>
        ) : (
          <button
            style={{ ...primaryBtnStyle, opacity: adding || !acceptEnabled(added, confirmed) ? 0.6 : 1 }}
            disabled={adding || !acceptEnabled(added, confirmed)}
            data-testid="join-sheet-accept"
            onClick={() => void acceptPick(pickKind === 'defaults' ? 'defaults' : 'change')}
          >
            {adding ? '…' : JOINER_SHEET_COPY.accept}
          </button>
        )}
        <button style={secondaryBtnStyle} disabled={adding} data-testid="join-sheet-not-now" onClick={notNow}>{JOINER_SHEET_COPY.notNow}</button>
      </>
    );
  };

  // ============================ NO IDENTITY — open your vault first ============================
  if (noIdentity) {
    return (
      <Shell>
        <Badge tone="gold" label="A card is waiting for you" />
        <h2 style={headingStyle}>Open your SVRNTY vault</h2>
        <p style={subStyle}>
          Someone shared their card with you. To add them, open your own SVRNTY vault first — set up or
          unlock your identity, then open this link again.
        </p>
        <a href="/" style={linkBtnStyle}>Open SVRNTY</a>
      </Shell>
    );
  }

  // ============================ SHARD LINK — focused accept ============================
  if (kind === 'shard') {
    return (
      <Shell>
        <Badge tone="gold" label="A piece entrusted to you" />
        {shardState !== 'accepted' && shardNeedsUnlock && legacyOnly && ownerFp ? (
          legacyGate(() => { setShardNeedsUnlock(false); void keepShard(false); })
        ) : shardState !== 'accepted' && shardNeedsUnlock ? (
          // Ledger row 375 v4: while the prompt shows, no heading or sub line (no name on this screen); 375b under the prompt until an unlock keeps the piece.
          <div style={{ marginTop: 18 }}>
            <p style={{ ...subStyle, marginBottom: 12 }}>{SHARD_KEEP_COPY.prompt}</p>
            <input
              type="password"
              value={unlockPass}
              onChange={(e) => setUnlockPass(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter') void submitShardKeepUnlock(); }}
              placeholder="Your passphrase"
              autoFocus
              style={unlockInputStyle}
            />
            <button
              style={{ ...primaryBtnStyle, opacity: !unlockPass || unlockBusy ? 0.5 : 1 }}
              disabled={!unlockPass || unlockBusy}
              onClick={() => void submitShardKeepUnlock()}
            >
              {unlockBusy ? 'Unlocking…' : 'Unlock →'}
            </button>
            {unlockError && (
              <p style={{ color: C.err, fontSize: 12, marginTop: 8 }}>{unlockError}</p>
            )}
            {!shardNoCheck && (
              <p style={{ color: C.faint, fontSize: 12, marginTop: 8 }}>{SHARD_KEEP_COPY.notKeptYet}</p>
            )}
          </div>
        ) : shardState !== 'accepted' ? (
          <>
            <h2 style={headingStyle}>{shardIntro.heading}</h2>
            <p style={subStyle}>{shardIntro.from}</p>
            <p style={subStyle}>{shardIntro.body}</p>
            <button
              style={primaryBtnStyle}
              disabled={shardState === 'accepting'}
              onClick={acceptShard}
            >
              {shardState === 'accepting' ? 'Accepting…' : 'Accept the piece'}
            </button>
            {shardMsg && shardState === 'idle' && (
              <p style={{ color: C.err, marginTop: 14, fontSize: 13 }}>{shardMsg}</p>
            )}
          </>
        ) : (
          <>
            <div style={{ fontSize: 34, marginBottom: 8 }}>🜂</div>
            <h2 style={headingStyle}>You are a keeper</h2>
            <p style={subStyle}>{shardMsg}</p>
            <a href="/" style={linkBtnStyle}>Open SVRNTY</a>
          </>
        )}
        {error && <ErrorLine text={error} />}
      </Shell>
    );
  }

  // ================================ CARD LINK — one screen ================================
  return (
    <Shell>
      {/* loading — arriving / retrieving. "Opening the secure channel" + Code render are relied on by the
          grow-2tab / scan-to-join specs and prove the key never leaves the fragment. */}
      {phase === 'loading' && !error && (
        <div>
          <Spinner />
          <h2 style={headingStyle}>Opening the secure channel…</h2>
          <p style={subStyle}>Retrieving and decrypting their card. Code: {code}</p>
        </div>
      )}

      {/* card — their verified card reached your device; the sheet says who they are to you, and Accept makes them a contact. */}
      {phase === 'card' && peer && (
        <div>
          <h2 style={headingStyle}>{peer.name} wants to connect</h2>
          <p style={subStyle}>
            They shared their signed card with you — decrypted on your device, no server could read it.
          </p>
          <div style={cardBoxStyle}>
            <div style={{ fontSize: 10, color: C.faint, letterSpacing: 1, marginBottom: 4 }}>FINGERPRINT</div>
            <code style={{ color: C.emerald, fontSize: 12, wordBreak: 'break-all' }}>
              {peer.fingerprint || '—'}
            </code>
          </div>
          {/* PQ disposition (spec §4 cry-wolf: loud only on an invalid signature) */}
          {peer.alarm === 'loud' && (
            <p style={{ color: C.err, fontSize: 12, marginTop: 8 }}>
              ⚠ Could not verify this card&apos;s key material — possible tampering. It imports as a
              classical contact only; ask them to re-share over a fresh link.
            </p>
          )}
          {peer.alarm === 'soft-info' && (
            <p style={{ color: C.faint, fontSize: 12, marginTop: 8 }}>
              Their post-quantum key uses an unsupported format — importing classical only.
            </p>
          )}
          {peer.alarm === 'quiet' && peer.pq && (
            isPQEncapLive() ? (
              <p style={{ color: C.emerald, fontSize: 12, marginTop: 8 }}>
                {/* claim-sweep:ok gated-by=isPQEncapLive: true-branch of the ternary */}
                ✓ Post-quantum (hybrid) encryption — a signed card carrying a verified encryption key.
              </p>
            ) : (
              <p style={{ color: C.faint, fontSize: 12, marginTop: 8 }}>
                This card's post-quantum encryption key is verified.
              </p>
            )
          )}

          {joinStop ? (
            <>
              <p style={{ ...subStyle, marginTop: 16, fontSize: 13 }} data-testid="join-key-stop">
                {joinStopLine(joinStop)}
              </p>
              {/* One button, on a failed read only: it reruns that read and nothing else (no write, no unlock). The next Add runs both gates again. */}
              {stopHasRetry(joinStop) && ownerFp && (
                <button
                  style={primaryBtnStyle}
                  data-testid="join-key-retry"
                  onClick={() => void retryKeyRead(joinStop, ownerFp, { readKeyRecordForm }).then(setJoinStop)}
                >
                  {JOIN_RETRY_LABEL}
                </button>
              )}
            </>
          ) : row !== 'unknown' ? (
            renderSheet()
          ) : drawing ? (
            <Spinner />
          ) : legacyOnly && ownerFp ? (
            legacyGate(() => void drawSheet())
          ) : (
            <div style={{ marginTop: 18 }}>
              {/* Anti-phishing: the secret is demanded BY and FOR the user's OWN vault (owner act) — never
                  framed as the price of connecting with the giver. {peer.name} is the object, not the asker. */}
              <p style={{ ...subStyle, marginBottom: 12 }}>
                Unlock your SVRNTY to add {peer.name}. This is your own vault — your key never leaves this
                device.
              </p>
              <input
                type="password"
                value={unlockPass}
                onChange={(e) => setUnlockPass(e.target.value)}
                onKeyDown={(e) => { if (e.key === 'Enter') void submitUnlock(); }}
                placeholder="Your passphrase"
                autoFocus
                style={unlockInputStyle}
              />
              <button
                style={{ ...primaryBtnStyle, opacity: !unlockPass || unlockBusy ? 0.5 : 1 }}
                disabled={!unlockPass || unlockBusy}
                onClick={() => void submitUnlock()}
              >
                {unlockBusy ? 'Unlocking…' : 'Unlock →'}
              </button>
              {unlockError && (
                <p style={{ color: C.err, fontSize: 12, marginTop: 8 }}>{unlockError}</p>
              )}
            </div>
          )}
        </div>
      )}

      {/* done — the ONE commit went through (or, for a blocked giver, the known-giver tail finished). Not now = nothing was written, so nothing is claimed. */}
      {phase === 'done' && (
        <div>
          {declined ? null : doneText ? (
            <>
              <div style={{ fontSize: 40, marginBottom: 8 }}>🜂</div>
              {doneText.map((line) => <p key={line} style={subStyle} data-testid="join-done-line">{line}</p>)}
              {keyNotice && <p style={subStyle}>{keyNotice}</p>}
            </>
          ) : alreadyKnown ? (
            <>
              <div style={{ fontSize: 40, marginBottom: 8 }}>🜂</div>
              <h2 style={headingStyle}>{alreadyKnownCopy(peer?.name, giverState).heading}</h2>
              <p style={subStyle}>{alreadyKnownCopy(peer?.name, giverState).sub}</p>
              {keyNotice && <p style={subStyle}>{keyNotice}</p>}
            </>
          ) : null}
          {identityCollisionNote && <p role="status" style={subStyle} data-testid="join-identity-collision-note">{identityCollisionNote}</p>}
          {replyNote && <p style={subStyle} data-testid="join-reply-note">{replyNote}</p>}
          <a href="/" style={linkBtnStyle}>Open SVRNTY</a>
        </div>
      )}

      {blockedAccept && phase === 'card' && <BlockedAddNotice blocked={blockedAccept} busy={unblocking || adding} onUnblock={() => void unblockThenAccept()} color={C.ink} accent={C.emerald} />}
      {error && <ErrorLine text={error} />}
    </Shell>
  );
}

// ------------------------------- small presentational helpers -------------------------------

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 24,
        background: C.bg,
        color: C.ink,
      }}
    >
      <div style={{ width: '100%', maxWidth: 440 }}>
        <div style={{ textAlign: 'center', marginBottom: 20 }}>
          <div style={{ fontSize: 18, fontWeight: 700, letterSpacing: 6, color: C.gold }}>SVRNTY</div>
          <div style={{ fontSize: 11, color: C.faint, letterSpacing: 1 }}>Secure Identity Exchange</div>
        </div>
        <div
          style={{
            background: C.panel,
            border: `1px solid ${C.emeraldDim}`,
            borderRadius: 16,
            padding: 32,
            textAlign: 'center',
          }}
        >
          {children}
        </div>
      </div>
    </div>
  );
}

function Badge({ tone, label }: { tone: 'gold' | 'emerald'; label: string }) {
  const col = tone === 'gold' ? C.gold : C.emerald;
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, marginBottom: 14 }}>
      <div style={{ width: 8, height: 8, borderRadius: 999, background: col }} />
      <span style={{ fontSize: 11, fontWeight: 500, letterSpacing: 1, color: col }}>{label}</span>
    </div>
  );
}

function Spinner() {
  return (
    <div
      className="animate-spin"
      style={{
        display: 'inline-block',
        width: 24,
        height: 24,
        borderRadius: '50%',
        border: '2px solid rgba(52,211,153,0.2)',
        borderTopColor: C.emerald,
        marginBottom: 16,
      }}
    />
  );
}

function ErrorLine({ text }: { text: string }) {
  return (
    <p style={{ color: C.err, marginTop: 18, fontSize: 13 }}>
      {text}{' '}
      <a href="/" style={{ color: C.emerald, textDecoration: 'underline' }}>Go to SVRNTY</a>
    </p>
  );
}

const headingStyle: React.CSSProperties = {
  fontFamily: "'Cormorant Garamond', serif",
  fontSize: 26,
  fontWeight: 300,
  color: C.ink,
  letterSpacing: 1,
  margin: '0 0 8px',
};
const subStyle: React.CSSProperties = {
  fontFamily: "'Space Grotesk', sans-serif",
  fontSize: 14,
  color: C.faint,
  lineHeight: 1.6,
  maxWidth: 420,
  margin: '0 auto',
};
const cardBoxStyle: React.CSSProperties = {
  background: 'rgba(6, 10, 8, 0.8)',
  border: `1px solid ${C.emeraldDim}`,
  borderRadius: 8,
  padding: '12px 16px',
  margin: '16px auto 4px',
  maxWidth: 360,
};
const unlockInputStyle: React.CSSProperties = {
  display: 'block',
  width: '100%',
  maxWidth: 320,
  margin: '0 auto 4px',
  background: 'rgba(6, 10, 8, 0.8)',
  border: `1px solid ${C.emeraldDim}`,
  borderRadius: 8,
  padding: '11px 14px',
  color: C.ink,
  fontSize: 14,
  fontFamily: "'Space Grotesk', sans-serif",
  textAlign: 'center',
  outline: 'none',
};
const primaryBtnStyle: React.CSSProperties = {
  background: 'rgba(52, 211, 153, 0.12)',
  border: '1px solid rgba(52, 211, 153, 0.3)',
  borderRadius: 8,
  padding: '12px 22px',
  color: C.emerald,
  fontSize: 12,
  fontWeight: 500,
  letterSpacing: 2,
  textTransform: 'uppercase',
  fontFamily: "'Space Grotesk', sans-serif",
  cursor: 'pointer',
  marginTop: 20,
};
const secondaryBtnStyle: React.CSSProperties = {
  ...primaryBtnStyle,
  background: 'transparent',
  border: '1px solid rgba(255,255,255,0.12)',
  color: C.faint,
  marginLeft: 10,
};
const linkBtnStyle: React.CSSProperties = {
  display: 'inline-block',
  background: 'rgba(180, 160, 100, 0.08)',
  border: '1px solid rgba(180, 160, 100, 0.15)',
  borderRadius: 8,
  padding: '12px 22px',
  color: C.faint,
  fontSize: 12,
  letterSpacing: 1,
  textTransform: 'uppercase',
  fontFamily: "'Space Grotesk', sans-serif",
  textDecoration: 'none',
  marginTop: 20,
};
