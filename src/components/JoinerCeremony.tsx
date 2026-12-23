// src/components/JoinerCeremony.tsx
'use client';
//
// The joiner's side of a Grow connection — COLLAPSED (2026-10-10).
//
// The design: somebody who opens a Grow link without an open vault is asked to open it first.
// Scanned with the vault open, the link needs one tap to put its sender at the Gate.
// Flint's security refinement (#170073): a scanned Grow link is an INBOUND request —
// it must land in the GATE (pending), never auto-elevate into the Galaxy. Promotion to a
// Known star stays a deliberate owner tap in GrowGatePanel. The signed-card verify
// (classifyImportedCard, fingerprint↔key binding) is PRESERVED — a Grow link must not be
// spoofable into adding someone else.
//
// So the old 5-step ceremony rail (handshake → card → edge → lattice → tear) collapses to:
//   1. No identity  → the screen asks them to open their own SVRNTY vault first.
//   2. Locked        → unlock inline (owner act — your OWN vault, key never leaves the device).
//   3. Card verified → ONE tap "Add to my Gate" → enqueueGateArrival + the R1 return-channel.
//   4. Done          → "They're at your Gate. Admit them to your Galaxy when you're ready."
//
// PRESERVED exactly (admission logic unchanged — UX orchestration only):
//   • classifyImportedCard refuse-branch (fp↔key mismatch / malformed → never imported).
//   • enqueueGateArrival (scan → GATE, pending; promotion is the explicit GrowGatePanel admit).
//   • depositJoinerResponse — the R1 return-channel so the edge becomes MUTUAL (best-effort,
//     fail-soft; a locked identity or relay hiccup never blocks and never surfaces to a peer).
//   • SHARD ("the tear") landing on this device keeps its focused accept panel.
//
// Nothing here touches prod; all state is local (IndexedDB) or the client-side relay. The
// shared ceremony state machine (src/lib/ceremony/machine.ts) is unchanged and still drives the
// INITIATOR (Ceremony.tsx) — this component no longer needs the stepper.

import { useCallback, useEffect, useRef, useState } from 'react';
import { resolveRelay } from '@/lib/sync/relay';
import {
  getActiveFingerprint,
  loadIdentity,
  loadKey,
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
  enqueueGateArrival,
  getGateArrival,
  getAllContacts,
  readBeaconKeyRecord,
  assertKeysUnchanged,
} from '@/lib/identity/client-store';
import { sendJoinerResponse } from '@/lib/sync/send-joiner-response';
import { blockedInBook } from '@/lib/sync/contact-update-gate';
import { admitsPersonOfRow } from '@/lib/trust/admit-person';
import { alreadyKnownCopy } from './joiner-done-copy';
import { runKnownGiverTail, type GiverBlockedState } from './joiner-known-giver';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { classifyImportedCard } from '@/lib/identity/identity-card-sign';
import { knownCardBackfill } from '@/lib/contacts/known-card-backfill';
import { authorityPinConflictMessage, gateAuthorityPinConflictMessage } from '@/lib/identity/authority-pin-copy';
import { publicKeyOf as beaconPublicKeyOf } from '@/lib/identity/beacon-key-record';
import { ownBeaconFrom, knownBeaconOf, decideBeaconIntake } from '@/lib/trust/beacon-contact-key';
import { backfillContactBeaconKey, backfillContactBeaconSigner, replaceContactBeaconKey } from '@/lib/trust/beacon-key-intake-real';
import { rowDerivedId, rowKeysOf } from '@/lib/trust/beacon-row-id';
import { replaceNotice } from '@/lib/trust/beacon-key-replace-copy';
import { beaconKeyConflictMessage } from '@/lib/identity/beacon-key-copy';
import { canonicalAuthorityPin } from '@/lib/identity/authority-pin';
import type { StoredMailbox } from '@/lib/identity/device-mailbox';
import { isPQEncapLive } from '@/lib/claim-gates';
import { clampArrivalName, mergeArrivalPin } from '@/lib/trust/grow-gate';
import { joinerFailureMessage, JOINER_FAILURE_MESSAGES, SHARD_KEEP_COPY } from './joiner-ceremony-copy';
import { subscribeSessionLock } from '@/lib/identity/session-lock-listeners';
import { recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import { canMove, isStaleTab, settleVisibility, shownFrom, standingLine, visibilityStart, VISIBILITY_UNKNOWN, type ShownVisibility, type VisibilityLine } from '@/lib/contacts/visibility-start';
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
  // The parsed card, kept so the beacon key can be checked at PERSIST time: that needs my own key and the key this contact holds, and reading my own key needs
  // the unlocked session, which this screen only has after the person unlocks.
  card: unknown;
  alarm: 'quiet' | 'loud' | 'soft-info';
}

type Phase = 'loading' | 'card' | 'done';

// R1 return-channel deposit. After the joiner adds the giver, deposit a signed
// joiner-response to the GIVER's mailbox so the giver learns of us and the edge becomes MUTUAL — closing
// the one-directional Grow asymmetry (giver polls → verifyJoinerResponse → gates us → the 0.4
// contact.update wire now flows both ways). Best-effort + FAIL-SOFT: signing requires our unlocked
// private key; if the identity is locked or the deposit fails, the local gate entry still stands and the
// flow never blocks — any failure is a local-only diagnostic, NEVER surfaced to a peer/relay (I-1).
// The giver's mailbox holds the response for ~7d, so a deposit that lands on a later unlocked open still
// connects. IDENTITY-ONLY: carries our {fp, epoch, key, name}, never contact methods.
async function depositJoinerResponse(ownerFp: string, peer: PeerCard, code: string): Promise<DepositOutcome> {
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
  // The visibility switch on the joiner's side. The choice is saved after the unlock and before anything else in Confirm; if it can't be saved, nothing else happens.
  const [vis, setVis] = useState<ShownVisibility>(VISIBILITY_UNKNOWN);
  const [visSaveError, setVisSaveError] = useState(false);
  const [checkSwitch, setCheckSwitch] = useState<VisibilityLine | null>(null);
  const standing = standingLine(vis);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Unlock gate: the joiner arrives at /c/ with a LOCKED session (the memory-only session key does not
  // survive the navigation). Adding to the gate + signing the mutual return-channel needs the private key,
  // so we prompt for the passphrase on the "Add" tap. In the in-app scan path the vault is already unlocked,
  // so this never shows — one tap.
  const [needsUnlock, setNeedsUnlock] = useState(false);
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
          // Connect-UX #3 (continuous flow): the pending link rides sessionStorage through
          // mint/unlock — app/page.tsx picks it up the moment the session is unlocked and the
          // card lands in the Gate with no re-paste.
          try {
            sessionStorage.setItem(
              'svrnty:pending-connect',
              JSON.stringify({ code, keyFragment }),
            );
          } catch {
            /* storage unavailable — the honest "open your vault" screen still stands */
          }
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

        const p = parsed.identity || parsed;
        // C2 / Invariant-1 + signature: classify the card BEFORE showing the reassuring fingerprint box or
        // persisting anything. Branch 1 (fp↔key fail / malformed) refuses the card — otherwise the
        // out-of-band "is this your fingerprint?" ritual would falsely pass while the stored key is an
        // attacker's. Branches 2/3/4 import the classical contact; the pq sub-disposition decides whether
        // the authenticated pq_kem/pq_sig is stored (spec §4). THIS IS THE ANTI-SPOOF GATE — unchanged.
        const d = await classifyImportedCard(parsed); // beacon-key: unused here (checked at persist time, with my own key and the held key)
        if (cancelled) return;
        if (!d.importClassical) {
          setError(
            'This card could not be verified — its fingerprint does not match its key, so it was not imported. Ask them to send you a fresh link.',
          );
          return;
        }
        setKind('card');
        setPeer({
          name: p.display_name || p.name || p.peer_name || 'Unknown',
          fingerprint: p.fingerprint || p.peer_fingerprint || '',
          publicKey: p.public_key || p.publicKey || '',
          email: p.email || '',
          pq: d.pq,
          deviceMailbox: d.deviceMailbox,
          authorityPin: d.authorityPin,
          card: parsed,
          alarm: d.alarm === 'reject' ? 'quiet' : d.alarm,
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

  // A locked book says nothing about anybody: the switch goes back to unavailable, and the line that points at it goes too.
  useEffect(() => {
    return subscribeSessionLock(() => { setVis(VISIBILITY_UNKNOWN); setCheckSwitch(null); });
  }, []);

  // Start the switch from what is saved for this person. Locked: nothing can be read yet, so Confirm reads it after the unlock.
  useEffect(() => {
    setVis(VISIBILITY_UNKNOWN);
    setVisSaveError(false);
    if (!peer || !ownerFp || !isSessionUnlocked()) return;
    let cancelled = false;
    visibilityStart(ownerFp, peer).then(
      // Only the first answer fills the switch: Confirm may have read it already, and the owner may have moved it since. Not if the book was locked meanwhile.
      (start) => { if (!cancelled && isSessionUnlocked()) setVis((v) => (v.known ? v : shownFrom(start))); },
      () => undefined, // unreadable: the switch stays unavailable; Confirm reads it again and stops if it still can't
    );
    return () => { cancelled = true; };
  }, [peer, ownerFp]);

  // --- The single action: add the giver to MY Gate (pending) + fire the mutual return-channel. ---
  // Scan → GATE, never auto-Galaxy (Flint #170073). Promotion to a Known star is the explicit
  // GrowGatePanel admit tap — scanning is not trusting.
  const addToGate = useCallback(async () => {
    if (!peer || !ownerFp || adding) return;
    // Adding to the gate + signing the mutual return-channel needs the private key, and the session key is
    // memory-only (does NOT survive the /c/ navigation). Prompt for the passphrase here — unlocking both
    // enables the gate write AND signs the return deposit. If already unlocked (in-app scan), proceed.
    // No join on a device that holds no key for this identity, or can't read its keys: asked BEFORE the prompt, because on such a device any typed text "unlocks".
    const early = await keyGateBeforePrompt(ownerFp, { readKeyRecordForm });
    if (early) {
      setJoinStop(early);
      return;
    }
    if (!isSessionUnlocked()) {
      setNeedsUnlock(true);
      return;
    }
    setAdding(true);
    setError(null);
    setVisSaveError(false);
    setCheckSwitch(null);
    // This tab holds a key that no longer fits what is open on this device: it locks and begins again. Nobody was added.
    const startAgain = () => {
      lockSession();
      onStartOver();
    };
    // After the unlock, because a locked book can't say whether this person already is a contact. Before everything else, because nobody is added with a choice that
    // wasn't saved. If what is stored can't be read, this stops: guessing could turn "private" back on.
    const end = await settleVisibility(vis, {
      read: () => visibilityStart(ownerFp, peer),
      still: async () => {
        const sameOwner = (await getActiveFingerprint()) === ownerFp;
        if (!sameOwner) startAgain(); // another tab opened another identity while this one waited
        return sameOwner;
      },
      write: async ({ on, save, expected }) => {
        if (save) await recordPendingVisibility(peer, on, expected);
        // An untouched tap saves nothing, and that save's commit is what compares the device key epoch. So it asks the same question on its own: keys another tab replaced
        // since this unlock end here as a stale tab (it starts again below), before anything is written or sent on either road.
        else await assertKeysUnchanged();
      },
    });
    if (end.step !== 'done') {
      if (end.step === 'stopped') return;
      if (end.step === 'show') {
        // This value wasn't on the screen (the book was locked, or it was stored elsewhere meanwhile): show it and wait for their tap.
        setVis(shownFrom(end.start));
        setCheckSwitch(end.line);
        setAdding(false);
        return;
      }
      if (isStaleTab(end.error)) return startAgain();
      // Not read: the value on the screen may be wrong by now, so it goes. Read but not saved: the owner's choice stays, and the next tap tries to save it again.
      if (end.step === 'unread') setVis(VISIBILITY_UNKNOWN);
      const own = visibilityStopMessage(end.error);
      setError(own);
      setVisSaveError(own === null);
      setAdding(false);
      return;
    }
    try {
      // The Gate entry and the reply to the giver both need this identity's private key. Asked in the open session, BEFORE the first write on either road (a new person, a giver
      // already known): a key row can be there and still not open. Nothing is written and nothing is sent when it doesn't.
      const atWrite = await keyGateAtWrite(ownerFp, { loadKey });
      if (atWrite) {
        setJoinStop(atWrite);
        return;
      }
      // Idempotent: if we already know them (or they already wait at our gate under the same fp),
      // enqueueGateArrival upserts — don't double-report. Back-fill authenticated pq / device-mailbox onto a
      // known edge that lacks them (§7#5 upgrade-on-re-exchange), never silently replacing a different key.
      const existing = peer.fingerprint
        ? await getContactByFingerprint(ownerFp, peer.fingerprint)
        : null;
      if (existing) {
        // The beacon key (the shared decision): checked against my own key and the key this contact holds, now that the session is unlocked.
        const ownBeacon = await ownBeaconFrom(() => readBeaconKeyRecord(ownerFp), beaconPublicKeyOf);
        const beaconDisposition = await classifyImportedCard(peer.card, {
          ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
          knownBeacon: knownBeaconOf(existing),
        });
        const rowId = await rowDerivedId(existing); // the id the ROW's own keys hash to: a key is stored only for the identity this row IS
        const rowKeys = rowKeysOf(existing); // the keys that id came from: the writes below refuse a row whose keys are not these
        const beaconIntake = decideBeaconIntake(existing, beaconDisposition, ownBeacon, rowId);
        if (beaconIntake.verdict === 'loud') {
          // The same generation with a DIFFERENT beacon key is loud and changes nothing; the sentence carries no key and no generation.
          setError(beaconKeyConflictMessage(existing.name));
          return;
        }
        if (peer.authorityPin && existing.next_authority_commitment && existing.next_authority_commitment !== peer.authorityPin) {
          // first write wins: a valid card with a DIFFERENT pin is loud and changes nothing (same rule and same words as the Contacts import).
          // The name is the BOOK's (existing.name), never the card's: the card may be the impersonator's.
          setError(authorityPinConflictMessage(existing.name));
          return;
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
        setAlreadyKnown(true);
        // for the PERSON: a Block on any row of theirs (a twin) counts. The book is read here, and the read can FAIL: that is the state 'unknown', which gates like 'blocked' (nothing is deposited)
        // and still finishes the screen, so a key replace that already happened is told. The deposit decision comes from the value computed in this call, never from the state set below.
        await runKnownGiverTail({
          readBook: () => getAllContacts(ownerFp),
          admits: admitsPersonOfRow,
          existing,
          show: setGiverState,
          deposit: () => void depositJoinerResponse(ownerFp, peer, code),
          done: () => setPhase('done'),
        });
        return;
      } else {
        // The beacon key is NOT threaded through the gate pipeline either (a gated joiner is not a contact record yet): a new contact lands WITHOUT one until a
        // re-share back-fills it. Safe: no key means no request for the pair. Same boundary as the device-mailbox below.
        // NOTE (piece-2 coverage boundary, unchanged): the device-mailbox is NOT threaded through the
        // holding-room gate pipeline (GateArrival → admit) yet — a gated joiner lands WITHOUT a mailbox
        // until a re-exchange back-fills it (safe: emit under-reveals, fail-closed). Threading the gate
        // pipeline is a tracked fast-follow (co-owned with Apollo's emit UI work).
        // First write wins at the Gate too: someone already waiting here under a DIFFERENT pin is loud and changes nothing (same rule and words as Contacts import).
        const pinMerge = mergeArrivalPin(await getGateArrival(ownerFp, peer.fingerprint), peer.authorityPin);
        if (pinMerge.conflict) {
          // No book entry here and every Gate name came from a card, so the sentence carries no name at all.
          setError(gateAuthorityPinConflictMessage());
          return;
        }
        await enqueueGateArrival(ownerFp, {
          fingerprint: peer.fingerprint,
          displayName: clampArrivalName(peer.name),
          publicKeyArmored: peer.publicKey,
          epoch: 0,
          inviteNonce: code,
          mintChannel: 'remote', // scan provenance is never "verified" — the owner's later tap is (grow-gate).
          arrivedAt: new Date().toISOString(),
          direction: 'scanned_giver',
          ...(peer.pq
            ? { pqKemPublicKey: peer.pq.pq_kem_public_key, pqSigPublicKey: peer.pq.pq_sig_public_key }
            : {}),
          ...(pinMerge.pin ? { nextAuthorityCommitment: pinMerge.pin } : {}),
        });
        emitContactChange({ ids: [], reason: 'ui-edit' });
      }
      // R1, for a NEW arrival at the gate (the known-giver road above finishes in its own tail): fire the return-channel deposit to the giver (best-effort, non-blocking) so the connection
      // becomes MUTUAL. Done advances regardless of whether the deposit lands (fail-soft).
      void depositJoinerResponse(ownerFp, peer, code).then((o) => setReplyNote(replyNoteFor(o)));
      setPhase('done');
    } catch (err: any) {
      setError(joinerFailureMessage(err, 'addToGate'));
    } finally {
      setAdding(false);
    }
  }, [peer, ownerFp, code, adding, vis, onStartOver]);

  // Unlock the identity to sign the mutual connection, then add to the gate + deposit. initSessionKey
  // derives the key WITHOUT validating, so the store's proveUnlockFor decides what proves the passphrase (a sealed key
  // decrypts, or every sealed record of a mixed owner opens; a plaintext key alone proves nothing and sends to the set
  // step), and the session is locked again on failure so isSessionUnlocked stays honest.
  const submitUnlock = useCallback(async () => {
    if (!ownerFp || !unlockPass || unlockBusy) return;
    setUnlockBusy(true);
    setUnlockError(null);
    try {
      await initSessionKey(unlockPass);
      // The store's one rule for what proves this passphrase (a plaintext key never does): sealed -> the key decrypts; mixed -> every sealed record opens.
      if ((await proveUnlockFor(ownerFp)) === 'needs-set-step') { setUnlockPass(''); setLegacyOnly(true); return; }
      setNeedsUnlock(false);
      setUnlockPass('');
      await addToGate(); // now unlocked → adds to the gate + signs & deposits the joiner-response + advances
    } catch (e) {
      lockSession(); // clear the bad session key so the gate stays honest
      setUnlockError(unlockFailureLineFor(await classifyUnlockFailure(e, () => readKeyRecordForm(ownerFp)), 'That passphrase didn’t unlock your identity. Please try again.'));
    } finally {
      setUnlockBusy(false);
    }
  }, [ownerFp, unlockPass, unlockBusy, addToGate]);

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
        owner_name: raw.from?.name || 'Unknown',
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

  // ============================ NO IDENTITY — open your vault first ============================
  if (noIdentity) {
    return (
      <Shell>
        <Badge tone="gold" label="A card is waiting for you" />
        <h2 style={headingStyle}>Open your SVRNTY vault</h2>
        <p style={subStyle}>
          Someone shared their card with you. Set up or unlock your identity — the card is kept waiting
          and lands in your Gate as soon as you&apos;re in. No re-paste.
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

      {/* card — their verified card reached your device; one tap to add them to your Gate. */}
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
          ) : !needsUnlock ? (
            <>
              <p style={{ ...subStyle, marginTop: 16, fontSize: 13 }}>
                Add them to your Gate. Scanning isn’t trusting — you choose when to welcome them into your
                Galaxy.
              </p>
              <VisibilitySwitch
                name={peer.name}
                checked={vis.known && vis.on}
                disabled={!canMove(vis) || adding}
                gateLine
                saveError={visSaveError}
                onToggle={(next) => {
                  setVis((v) => ({ ...v, on: next, touched: true }));
                  setVisSaveError(false);
                }}
              />
              {standing && <p style={{ ...subStyle, marginTop: 12, fontSize: 13 }}>{VISIBILITY_SWITCH_COPY[standing]}</p>}
              {checkSwitch && <p role="status" style={{ ...subStyle, marginTop: 12, fontSize: 13 }}>{VISIBILITY_SWITCH_COPY[checkSwitch]}</p>}
              <button
                style={{ ...primaryBtnStyle, opacity: adding ? 0.6 : 1 }}
                disabled={adding}
                data-testid="join-add-to-gate"
                onClick={() => void addToGate()}
              >
                {adding ? 'Adding…' : 'Add to my Gate →'}
              </button>
            </>
          ) : legacyOnly && ownerFp ? (
            legacyGate(() => { setNeedsUnlock(false); void addToGate(); })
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

      {/* done — they're at the Gate (or already known); Galaxy promotion stays a deliberate tap. */}
      {phase === 'done' && (
        <div>
          <div style={{ fontSize: 40, marginBottom: 8 }}>🜂</div>
          {alreadyKnown ? (
            <>
              <h2 style={headingStyle}>{alreadyKnownCopy(peer?.name, giverState).heading}</h2>
              <p style={subStyle}>{alreadyKnownCopy(peer?.name, giverState).sub}</p>
              {keyNotice && <p style={subStyle}>{keyNotice}</p>}
            </>
          ) : (
            <>
              <h2 style={headingStyle}>{peer?.name || 'They'} are at your Gate</h2>
              <p style={subStyle}>
                Welcome them into your Galaxy whenever you’re ready — open Galaxy and tap the Gate to admit
                them as Known. Verify stays your own later tap.
              </p>
            </>
          )}
          {replyNote && <p style={subStyle} data-testid="join-reply-note">{replyNote}</p>}
          <a href="/" style={linkBtnStyle}>Open SVRNTY</a>
        </div>
      )}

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
