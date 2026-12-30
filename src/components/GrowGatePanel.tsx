'use client';

/**
 * Gate list + admit sheet.
 * Grow hosts a compact list. Galaxy hosts a searchable overlay over the lattice.
 * Arrivals are not Galaxy stars until Admit.
 */

import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  GATE_COPY,
  dismissGateArrival,
  gateBlockConfirmTitle,
  matchGateQuery,
  parseTagList,
} from '@/lib/trust/grow-gate';
import { currentFingerprintOf, formatFingerprintForVerify, TRUST_RECIPE_COPY } from '@/lib/trust/trust-recipe';
import { ATREST_COPY, AtRestLockedError, blockStanding, describeAtRestError, describeAtRestUnchangedError, getActiveFingerprint, getAllContacts, getContactByFingerprint, inviteRecordsUnreadable, MAILBOX_ROOT_LOST_COPY, mailboxRootLost, readRestoredLinksLine, loadGateArrivals, lockSession, subscribeInviteRecordFaults, type GateArrival } from '@/lib/identity/client-store';
import { isPassExchangeLive } from '@/lib/claim-gates';
import { subscribeSessionLock, subscribeSessionUnlock } from '@/lib/identity/session-lock-listeners';
import { admitWithVisibility } from '@/lib/contacts/pending-visibility';
import { admitWithGiverSet } from '@/lib/trust/giver-admit';
import { sendSetAfterAdmit } from '@/lib/trust/giver-set-again';
import {
  canMove,
  isStaleTab,
  settleVisibility,
  shownFrom,
  standingLine,
  isPendingStart,
  visibilityStart,
  VISIBILITY_UNKNOWN,
  type ShownVisibility,
  type VisibilityLine,
} from '@/lib/contacts/visibility-start';
import { VisibilitySwitch } from '@/components/contacts/VisibilitySwitch';
import { isKnowLinesLive } from '@/lib/trust/know-lines-live';
import { VISIBILITY_SWITCH_COPY } from '@/components/contacts/visibility-switch-copy';
import { visibilityStopMessage } from '@/components/contacts/visibility-stop-message';
import { ADMIT_BLOCK_COPY, admitBlockedMessage } from '@/lib/trust/block-list-error';
import { subscribeContactChanges } from '@/lib/contacts/contact-events';
import { contactLabel } from '@/lib/contacts/contact-label';
import { growGateFailureMessage } from './grow-gate-copy';
import { blockGateArrival } from '@/lib/trust/gate-block';
import { AdmitIdentityCollisionError, type AdmitIdentityOutcome } from '@/lib/identity/client-store';
import { gateExistingIdentityLine, gateHeldIdentityLine, gateOwnIdentityLine } from '@/lib/contacts/identity-collision-copy';

type Props = {
  ownerFp: string;
  /** Galaxy overlay vs Grow inset. */
  variant?: 'grow' | 'overlay';
  onClose?: () => void;
  /** Fired after a successful admit so Galaxy can ignite the new star. */
  onAdmitted?: (fingerprint: string) => void;
};

const fieldStyle: CSSProperties = {
  marginTop: 6,
  width: '100%',
  background: E.inputBg,
  border: `1px solid ${E.border}`,
  borderRadius: 8,
  color: E.text,
  padding: '10px 12px',
  fontFamily: E.fontSans,
  fontSize: 13,
};

const btnStyle = (primary?: boolean): CSSProperties => ({
  width: '100%',
  padding: '10px 14px',
  borderRadius: 8,
  border: `1px solid ${primary ? E.borderLit : E.border}`,
  background: primary ? 'color-mix(in srgb, var(--se-accent) 12%, transparent)' : 'transparent',
  color: E.text,
  cursor: 'pointer',
  fontFamily: E.fontSans,
  fontSize: 13,
});

const LINES: Record<VisibilityLine, string> = {
  UNLOCKED_CHECK: VISIBILITY_SWITCH_COPY.ADMIT_CHECK,
  CHOICE_CHANGED: VISIBILITY_SWITCH_COPY.CHOICE_CHANGED_ADMIT,
  CONTACT_REMOVED: VISIBILITY_SWITCH_COPY.CONTACT_REMOVED_ADMIT,
};

/** For a while after a restore: links made after the backup are not in it, and only this line tells the owner. */
function RestoredLinksLine({ ownerFp }: { ownerFp: string }) {
  const [line, setLine] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    readRestoredLinksLine(ownerFp, isPassExchangeLive()).then((l) => { if (live) setLine(l); }, () => { if (live) setLine(null); });
    return () => { live = false; };
  }, [ownerFp]);
  return line ? <p data-testid="restored-links-line" style={{ margin: '8px 0 0', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>{line}</p> : null;
}

/** Another owner is another Gate: nothing opened or chosen by one is carried over to the next. */
export function GrowGatePanel(props: Props) {
  return <OneGate key={props.ownerFp} {...props} />;
}

async function heldCollisionName(ownerFp: string, err: AdmitIdentityCollisionError): Promise<string> {
  if (!err.heldId) return '';
  const book = await getAllContacts(ownerFp).catch(() => []);
  return book.find((row) => row.id === err.heldId)?.name ?? '';
}

function gateCollisionLine(err: AdmitIdentityCollisionError, heldName: string): string {
  return err.collision === 'own-did' ? gateOwnIdentityLine : gateHeldIdentityLine(heldName);
}

async function gateExistingCollisionLine(ownerFp: string, person: GateArrival): Promise<string> {
  const contact = await getContactByFingerprint(ownerFp, person.fingerprint).catch(() => null);
  return gateExistingIdentityLine(contact?.name ?? '');
}

function OneGate({ ownerFp, variant = 'grow', onClose, onAdmitted }: Props) {
  const [arrivals, setArrivals] = useState<GateArrival[]>([]);
  const [entering, setEntering] = useState<Set<string>>(() => new Set());
  const seenRef = useRef<Set<string>>(new Set());
  const bootedRef = useRef(false);
  const [focus, setFocus] = useState<GateArrival | null>(null);
  const [query, setQuery] = useState('');
  const [name, setName] = useState('');
  const [tags, setTags] = useState('');
  const [notes, setNotes] = useState('');
  // Reading can be left with Back. Writing can't: by then somebody is being admitted or dismissed.
  const [busy, setBusy] = useState<'no' | 'reading' | 'writing'>('no');
  const [error, setError] = useState<string | null>(null);
  const [listLine, setListLine] = useState<string | null>(null); // words only: the commit asks the block list again and decides
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirmBlock, setConfirmBlock] = useState(false); // Block asks first, because it is undone only from the contacts screen
  // The visibility switch: absent until its first read has answered. Somebody who already is a contact shows the STORED value; otherwise the saved choice, or ON when
  // there is none. A failed read shows it OFF and unchangeable.
  const [vis, setVis] = useState<ShownVisibility>(VISIBILITY_UNKNOWN);
  const [visAnswered, setVisAnswered] = useState(false);
  const [visSaveError, setVisSaveError] = useState(false);
  const [checkSwitch, setCheckSwitch] = useState<VisibilityLine | null>(null);
  // Raised when a sheet is opened or left, and by a lock. An answer that was asked for under an older number admits nobody and changes nothing on the screen.
  const turn = useRef(0);
  // Generation of the decrypted queue load. Locking or unmounting invalidates every outstanding continuation before it can repopulate state.
  const loadTurn = useRef(0);
  const lockInvalidatedSheet = useRef(false);

  // A locked book says nothing about anybody: the switch goes back to unavailable, also when its first read was still under way.
  // Lock hygiene is stronger than hiding the rows: every decrypted arrival, every open sheet and every remembered id leaves this
  // component at once, and an async load that was already in flight is generation-invalid before its continuation can put it back.
  useEffect(() => {
    const invalidateContinuations = () => {
      turn.current += 1;
      loadTurn.current += 1;
    };
    const clearDecrypted = () => {
      invalidateContinuations();
      lockInvalidatedSheet.current = true;
      setArrivals([]);
      seenRef.current = new Set();
      bootedRef.current = false;
      setEntering(new Set());
      setFocus(null);
      setName('');
      setTags('');
      setNotes('');
      setVis(VISIBILITY_UNKNOWN);
      setVisAnswered(true);
      setCheckSwitch(null);
      setConfirmBlock(false);
      setError(null);
      setLoadError(ATREST_COPY.lockedList);
      setBusy('no');
    };
    const stop = subscribeSessionLock(clearDecrypted);
    return () => {
      invalidateContinuations();
      stop();
    };
  }, []);

  // A corrupt row can be discovered by the poll, Remove or Block while this panel is already open. The in-memory fault bit carries
  // only "some invite record for this owner will not open"; it never carries a fingerprint, nonce, record bytes or reason detail.
  useEffect(() => {
    const syncFault = () => {
      if (inviteRecordsUnreadable(ownerFp)) setLoadError(ATREST_COPY.unreadableUnchanged);
      else setLoadError((cur) => (cur === ATREST_COPY.unreadableUnchanged ? null : cur));
    };
    syncFault();
    return subscribeInviteRecordFaults((owner) => {
      if (owner === ownerFp) syncFault();
    });
  }, [ownerFp]);

  const refresh = useCallback(async () => {
    const load = (loadTurn.current += 1);
    const askedTurn = turn.current;
    try {
      const list = await loadGateArrivals(ownerFp);
      // The decrypt can finish after lock/unmount (IndexedDB and WebCrypto continuations are asynchronous). In that case the result is
      // already plaintext nobody may use: it is dropped here, never in state, never visible, and never reused by an animation diff.
      if (load !== loadTurn.current || askedTurn !== turn.current) return;
      setLoadError(inviteRecordsUnreadable(ownerFp) ? ATREST_COPY.unreadableUnchanged : null);
      const ids = list.map((a) => a.fingerprint);
      if (bootedRef.current) {
        const fresh = ids.filter((id) => !seenRef.current.has(id));
        if (fresh.length > 0) {
          setEntering(new Set(fresh));
          window.setTimeout(() => setEntering(new Set()), 900);
        }
      }
      bootedRef.current = true;
      seenRef.current = new Set(ids);
      setArrivals(list);
    } catch (e) {
      if (load !== loadTurn.current || askedTurn !== turn.current) return;
      // contacts-at-rest A9: a list that cannot be read never draws as empty. Locked shows the unlock line;
      // unreadable shows the one safe invite-records line. An unrelated failure keeps the last good list.
      setLoadError(e instanceof AtRestLockedError ? ATREST_COPY.lockedList : (describeAtRestUnchangedError(e) ?? ATREST_COPY.unreadableUnchanged));
    }
  }, [ownerFp]);

  useEffect(() => {
    void refresh();
    return subscribeContactChanges(() => {
      void refresh();
    });
  }, [refresh]);

  // The lock notice clears every decrypted row at once; unlocking is the road back. Without this the panel would keep
  // showing only the locked line until some unrelated contact change happened to repoll it.
  useEffect(() => subscribeSessionUnlock((owner) => {
    if (owner === ownerFp) void refresh();
  }), [ownerFp, refresh]);

  const visible = useMemo(
    () => arrivals.filter((a) => matchGateQuery(a, query)),
    [arrivals, query],
  );

  const closeSheet = () => {
    turn.current += 1;
    setBusy('no');
    setConfirmBlock(false);
    setFocus(null);
  };

  const openAdmit = (a: GateArrival) => {
    const mine = (turn.current += 1);
    setBusy('no');
    setConfirmBlock(false);
    setFocus(a);
    setName(a.displayName);
    setTags('');
    setNotes('');
    setError(null);
    setVisSaveError(false);
    setCheckSwitch(null);
    setVis(VISIBILITY_UNKNOWN);
    setVisAnswered(false);
    const answered = (shown: ShownVisibility) => {
      if (turn.current !== mine) return;
      setVis(shown);
      setVisAnswered(true);
    };
    setListLine(null);
    blockStanding(ownerFp, a.fingerprint).then((s) => {
      if (turn.current === mine && s.kind === 'cannot-tell' && s.latch === 'none') setListLine(s.noList ? ADMIT_BLOCK_COPY.beforeTapNoList : ADMIT_BLOCK_COPY.beforeTap);
    }, () => {}); // not asked (a lock): the lock has its own line, and the Admit asks again
    visibilityStart(ownerFp, a).then((start) => answered(shownFrom(start)), () => answered(VISIBILITY_UNKNOWN));
  };

  const onAdmit = async () => {
    // Not before the switch is on the screen: admitting earlier would save a choice the owner never saw.
    if (!focus || busy !== 'no' || !visAnswered || confirmBlock) return; // not while a Block question is open on the same sheet
    const mine = turn.current;
    const person = focus;
    setError(null);
    setVisSaveError(false);
    setCheckSwitch(null);
    // This tab holds a key that no longer fits what is open on this device, so it locks and starts again at the lock screen. Nobody was admitted.
    const startAgain = () => {
      lockSession();
      setBusy('writing'); // after the lock, which frees the sheet: a reload isn't instant, and a second tap must not start another admit
      window.location.reload();
    };
    const shownAtTap = !vis.touched && lockInvalidatedSheet.current ? VISIBILITY_UNKNOWN : vis;
    let identityOutcome: AdmitIdentityOutcome | undefined;
    const end = await settleVisibility(shownAtTap, {
      visibleAtOnce: true,
      read: () => {
        if (turn.current === mine) setBusy('reading'); // not after a lock: it has freed the sheet, and nothing would free it again
        return visibilityStart(ownerFp, person);
      },
      still: async () => {
        const sameOwner = (await getActiveFingerprint()) === ownerFp;
        if (turn.current !== mine) return false;
        if (!sameOwner) startAgain(); // another tab opened another identity
        return sameOwner;
      },
      // ONE call: the contact with the sheet's fields AND the switch, the arrival's removal and the saved choice's removal land together or not at all.
      write: ({ on, expected, answered, defaultState, kind, savedNo }) => {
        setBusy('writing');
        // M2: the set held for the joiner commits in the SAME transaction as the contact, read again in every attempt (giver-admit.ts). `{}` turns on the Gate-document road; no card exists on this screen.
        return admitWithGiverSet(ownerFp, person, async (more) => {
          identityOutcome = await admitWithVisibility(person, on, { name, tags: parseTagList(tags), notes }, expected, { answered, defaultState, kind, savedNo }, more, {});
        }).then((road) => {
          void sendSetAfterAdmit(ownerFp, road); // after the commit, never awaited: the person is admitted whether it leaves now or at the next event
        });
      },
    });
    if (end.step !== 'done') {
      if (end.step === 'stopped' || turn.current !== mine) return;
      if (end.step === 'show') {
        lockInvalidatedSheet.current = false;
        setVis(shownFrom(end.start));
        setCheckSwitch(end.line);
        setBusy('no');
        return;
      }
      if (isStaleTab(end.error)) return startAgain();
      if (end.error instanceof AdmitIdentityCollisionError) {
        setError(gateCollisionLine(end.error, await heldCollisionName(ownerFp, end.error)));
        setVisSaveError(false);
        setBusy('no');
        return;
      }
      // Not read: the value on the screen may be wrong by now, so it goes. Read but not saved: the owner's choice stays. Nobody was admitted either way.
      if (end.step === 'unread') setVis(VISIBILITY_UNKNOWN);
      const own = admitBlockedMessage(end.error) ?? describeAtRestError(end.error) ?? visibilityStopMessage(end.error);
      setError(own);
      setVisSaveError(own === null);
      setBusy('no');
      return;
    }
    // They are admitted, so the list and the star follow. A collision sentence after the commit stays on this sheet; otherwise the sheet and the overlay close only if this is still the sheet that asked.
    const stillHere = turn.current === mine;
    const collision = identityOutcome?.kind === 'collision' ? identityOutcome : undefined;
    if (stillHere && !collision) closeSheet();
    await refresh();
    onAdmitted?.(person.fingerprint);
    if (collision && stillHere) {
      setError(await gateExistingCollisionLine(ownerFp, person));
      setVisSaveError(false);
      setBusy('no');
      return;
    }
    if (stillHere) onClose?.();
  };

  const onDismiss = async () => {
    if (!focus || busy !== 'no') return;
    const mine = turn.current;
    setBusy('writing');
    try {
      await dismissGateArrival(ownerFp, focus.fingerprint);
    } catch (e) {
      if (turn.current !== mine) return;
      setError(describeAtRestError(e) ?? growGateFailureMessage(e, 'dismiss'));
      setBusy('no');
      return;
    }
    if (turn.current === mine) closeSheet();
    await refresh();
  };

  // Only after the confirm. The card is checked against its keys first; the person leaves the Gate in the commit of the Block itself.
  const onBlockConfirmed = async () => {
    if (!focus || busy !== 'no' || !confirmBlock) return;
    const mine = turn.current;
    setBusy('writing');
    try {
      await blockGateArrival(ownerFp, focus);
    } catch (e) {
      if (turn.current !== mine) return;
      setError(describeAtRestError(e) ?? growGateFailureMessage(e, 'block'));
      setConfirmBlock(false);
      setBusy('no');
      await refresh(); // the Block may have been written in part, so the list shows what is true now
      return;
    }
    if (turn.current === mine) closeSheet();
    await refresh();
  };

  const shellStyle: CSSProperties =
    variant === 'overlay'
      ? {
          position: 'absolute',
          inset: 8,
          zIndex: 12,
          overflowY: 'auto',
          background: 'color-mix(in srgb, var(--se-bg) 94%, transparent)',
          border: `1px solid ${E.borderLit}`,
          borderRadius: 14,
          padding: 16,
          boxShadow: '0 0 32px rgba(249,168,37,.1)',
        }
      : {
          marginBottom: 20,
          paddingBottom: 16,
          borderBottom: `1px solid ${E.border}`,
        };

  const standing = visAnswered ? standingLine(vis) : null;
  const body = focus ? (
    <>
      <p style={{ margin: 0, fontSize: 11, letterSpacing: '0.2em', textTransform: 'uppercase', color: E.accent }}>
        {GATE_COPY.title}
      </p>
      <h3 style={{ margin: '8px 0 0', fontSize: 18, fontWeight: 400, color: E.text }}>Admit as Known</h3>
      <p style={{ margin: '8px 0 0', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>
        {TRUST_RECIPE_COPY.verifyWhy} Admit is Known. Verify is a later tap on the star.
      </p>

      <label style={{ display: 'block', marginTop: 14, fontSize: 12, color: E.muted }}>Name</label>
      <input value={name} onChange={(e) => setName(e.target.value)} style={fieldStyle} />

      <p style={{ margin: '12px 0 0', fontSize: 11, letterSpacing: '0.12em', color: E.dim }}>FINGERPRINT</p>
      <code
        style={{
          display: 'block',
          marginTop: 4,
          fontSize: 12,
          color: E.accent,
          wordBreak: 'break-all',
          fontFamily: E.fontMono,
        }}
      >
        {formatFingerprintForVerify(currentFingerprintOf(focus))}
      </code>

      <p style={{ margin: '12px 0 0', fontSize: 11, letterSpacing: '0.12em', color: E.dim }}>
        {GATE_COPY.provenance}
      </p>
      <p style={{ margin: '4px 0 0', fontSize: 12, color: E.muted }}>
        {focus.mintChannel === 'in_person' ? GATE_COPY.scannedInPerson : GATE_COPY.remote}
        {' · '}
        {focus.inviteNonce}
      </p>

      <label style={{ display: 'block', marginTop: 14, fontSize: 12, color: E.muted }}>{GATE_COPY.groupLabel}</label>
      <input
        value={tags}
        onChange={(e) => setTags(e.target.value)}
        placeholder="builders, core"
        style={fieldStyle}
      />

      <label style={{ display: 'block', marginTop: 14, fontSize: 12, color: E.muted }}>{GATE_COPY.notesLabel}</label>
      <textarea
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        rows={3}
        style={{ ...fieldStyle, resize: 'vertical' }}
      />

      {listLine && !error && <p style={{ color: E.muted, fontSize: 13, marginTop: 12 }}>{listLine}</p>}
      {error && <p style={{ color: E.danger, fontSize: 13, marginTop: 12 }}>{error}</p>}

      {visAnswered ? (
        <VisibilitySwitch
          name={focus.displayName}
          checked={vis.known && vis.on}
          disabled={!canMove(vis) || busy !== 'no'}
          gateLine
          pending={isPendingStart(vis)}
          linesLive={isKnowLinesLive()}
          saveError={visSaveError}
          onToggle={(next) => {
            lockInvalidatedSheet.current = false;
            setVis((v) => ({ ...v, on: next, touched: true }));
            setVisSaveError(false);
          }}
        />
      ) : null}
      {standing && <p style={{ margin: '12px 0 0', fontSize: 12, color: E.muted, lineHeight: 1.5 }}>{VISIBILITY_SWITCH_COPY[standing]}</p>}
      {checkSwitch && <p role="status" style={{ margin: '12px 0 0', fontSize: 12, color: E.muted, lineHeight: 1.5 }}>{LINES[checkSwitch]}</p>}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 16 }}>
        <button
          type="button"
          data-testid="grow-gate-admit-confirm"
          disabled={busy !== 'no' || !visAnswered || confirmBlock}
          onClick={() => void onAdmit()}
          style={btnStyle(true)}
        >
          {busy !== 'no' ? '…' : GATE_COPY.admit}
        </button>
        <button type="button" data-testid="grow-gate-dismiss" disabled={busy !== 'no' || confirmBlock} onClick={() => void onDismiss()} style={btnStyle()}>
          {GATE_COPY.dismiss}
        </button>
        {confirmBlock ? (
          <div role="alertdialog" aria-labelledby="grow-gate-block-title" data-testid="grow-gate-block-confirm" style={{ border: `1px solid ${E.border}`, borderRadius: 8, padding: 12 }}>
            <p id="grow-gate-block-title" style={{ margin: 0, fontSize: 14, color: E.text }}>{gateBlockConfirmTitle(focus.displayName)}</p>
            <p style={{ margin: '6px 0 10px', fontSize: 12, color: E.muted, lineHeight: 1.5 }}>{GATE_COPY.blockConfirmLine}</p>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" data-testid="grow-gate-block-yes" disabled={busy !== 'no'} onClick={() => void onBlockConfirmed()} style={btnStyle()}>
                {GATE_COPY.block}
              </button>
              <button type="button" data-testid="grow-gate-block-cancel" disabled={busy === 'writing'} onClick={() => setConfirmBlock(false)} style={btnStyle()}>
                {GATE_COPY.blockCancel}
              </button>
            </div>
          </div>
        ) : (
          <button type="button" data-testid="grow-gate-block" disabled={busy !== 'no'} onClick={() => { setError(null); setConfirmBlock(true); }} style={btnStyle()}>
            {GATE_COPY.block}
          </button>
        )}
        <button type="button" disabled={busy === 'writing'} onClick={closeSheet} style={{ ...btnStyle(), border: 'none' }}>
          Back
        </button>
      </div>
    </>
  ) : (
    <>
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', gap: 8 }}>
        <p style={{ margin: 0, fontSize: 11, letterSpacing: '0.2em', textTransform: 'uppercase', color: E.accent }}>
          {GATE_COPY.title}
          {arrivals.length > 0 ? ` · ${arrivals.length}` : ''}
        </p>
        {variant === 'overlay' && onClose ? (
          <button
            type="button"
            data-testid="galaxy-gate-overlay-close"
            onClick={onClose}
            style={{ ...btnStyle(), width: 'auto', padding: '4px 10px', border: 'none', color: E.dim }}
          >
            Close
          </button>
        ) : null}
      </div>
      {(variant === 'overlay' || arrivals.length > 3) && (
        <input
          data-testid="galaxy-gate-search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={GATE_COPY.search}
          aria-label={GATE_COPY.search}
          style={{ ...fieldStyle, marginTop: 10 }}
        />
      )}
      <RestoredLinksLine ownerFp={ownerFp} />
      {mailboxRootLost(ownerFp) ? (
        <p role="alert" style={{ margin: '8px 0 0', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>{MAILBOX_ROOT_LOST_COPY}</p>
      ) : null}
      {loadError ? (
        <p style={{ margin: '8px 0 0', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>{loadError}</p>
      ) : arrivals.length === 0 ? (
        <p style={{ margin: '8px 0 0', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>{GATE_COPY.empty}</p>
      ) : visible.length === 0 ? (
        <p style={{ margin: '8px 0 0', fontSize: 12, color: E.dim }}>No matches.</p>
      ) : (
        <ul style={{ listStyle: 'none', margin: '10px 0 0', padding: 0 }}>
          {visible.map((a) => (
            <li
              key={a.fingerprint}
              style={{
                marginBottom: 8,
                animation: entering.has(a.fingerprint)
                  ? 'tm-gate-row-in .7s cubic-bezier(.16,1,.3,1) both'
                  : undefined,
              }}
            >
              <button
                type="button"
                data-testid="grow-gate-arrival"
                data-enter={entering.has(a.fingerprint) ? 'true' : 'false'}
                onClick={() => openAdmit(a)}
                style={{
                  ...btnStyle(),
                  textAlign: 'left',
                }}
              >
                <span style={{ display: 'block', color: E.text }}>{contactLabel(a.displayName)}</span>
                <span style={{ display: 'block', marginTop: 4, fontSize: 11, color: E.dim }}>
                  {a.mintChannel === 'in_person' ? GATE_COPY.scannedInPerson : GATE_COPY.remote}
                  {' · '}
                  {a.inviteNonce}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </>
  );

  return (
    <div
      data-testid={variant === 'overlay' ? 'galaxy-gate-overlay' : 'grow-gate-list'}
      style={shellStyle}
      onPointerDown={
        variant === 'overlay'
          ? (e) => {
              e.stopPropagation();
            }
          : undefined
      }
      onWheel={
        variant === 'overlay'
          ? (e) => {
              e.stopPropagation();
            }
          : undefined
      }
    >
      {body}
      <style>{`
        @keyframes tm-gate-row-in {
          0% { opacity: 0; transform: translateY(12px) scale(.96); }
          100% { opacity: 1; transform: translateY(0) scale(1); }
        }
        @media (prefers-reduced-motion: reduce) {
          [data-testid="grow-gate-arrival"] { animation: none !important; }
        }
      `}</style>
    </div>
  );
}
