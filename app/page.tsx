// app/page.tsx
"use client";

import '@/lib/trust/piece2-genesis-register';

import { useState, useEffect, useCallback, useMemo, useRef, type CSSProperties } from 'react';
import { SoverentityFrontend } from '@/components/SoverentityFrontend';
import { ContactManagement } from '@/components/ContactManagement';
import { TrustMap } from '@/components/TrustMap';
import { GrowSurface } from '@/components/GrowSurface';
import { EncryptDecryptTab } from '@/components/encrypt-decrypt/EncryptDecryptTab';
import { NotesInbox } from '@/components/notes/NotesInbox';
import { BetaMessagingTab } from '@/components/beta-messaging/BetaMessagingTab';
import { BETA_COPY } from '@/components/beta-messaging/beta-messaging-copy';
import { isBetaIssuerProvisioned } from '@/components/beta-messaging/is-beta-gate-on';
import { RecoverySheet } from '@/components/RecoverySheet';
import { AppearanceToggle } from '@/components/ui-prefs/AppearanceToggle';
import { useAppLock } from '@/components/app-lock/useAppLock';
import { useMailNotifications } from '@/components/notes/useMailNotifications';
import { TopNav } from '@/components/nav/TopNav';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { TrustEdge } from '@/lib/trust/types';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import { starsOnly } from '@/lib/trust/grow-gate';
import { subscribeContactChanges } from '@/lib/contacts/contact-events';
import { startLiveBookPolling } from '@/lib/sync/live-book-poll';
import { appPollGate, startCarrierInApp } from '@/lib/trust/carrier-app';
import { useKnowPairs } from '@/lib/trust/know-pairs-view';
import { withSafetyWrite } from '@/lib/contacts/safety-write';
import { consentFromRecord, NO_CONSENT } from '@/lib/contacts/share-settings-patch';
import { distressWentHeldPatch, acceptIntroHeldPatch, addLabelHeldPatch, trustMapEditPatch } from '@/lib/contacts/metadata-patches';
import { reconcileAllowedOnConsentChange } from '@/lib/sync/reconcile-allowed-hook';
import { applyTrustTransition } from '@/lib/trust/apply-trust-transition';
import '@/lib/trust/effective-trust-store'; // registers the trust mirror's own refresh on unlock (nothing else loads it)
import { solarEmber as E } from '@/components/recovery/solar-ember';
import {
  loadMethodHistory,
} from '@/components/identity/method-history';
import {
  hasIdentity,
  getActiveFingerprint,
  loadIdentity,
  getAllContacts,
  getContact,
  hasEncryptedKeys,
  initSessionKey,
  readKeyRecordForm,
  deviceKeyState,
  proveUnlockFor,
  isSessionUnlocked,
  loadKey,
  lockSession,
  listIdentities,
  setActiveFingerprint,
  updateContact,
  unblockPerson,
  ownerVerifyContact,
  storeIdentity,
  loadGateArrivals,
  listReadableContacts,
  assertBookOpens,
} from '@/lib/identity/client-store';
import { INCORRECT_PASSPHRASE_COPY } from '@/lib/identity/key-epoch-copy';
import { classifyUnlockFailure, missingKeyLine, unlockFailureLineFor } from '@/lib/identity/unlock-failure';
import { saveOwnerEmail } from '@/lib/identity/save-owner-email';
import { IdentitySeal } from '@/components/identity/IdentitySeal';
import { LegacyDeviceSetStep } from '@/components/LegacyDeviceSetStep';
import { ContactMethodReviseDialog } from '@/components/identity/ContactMethodReviseDialog';
import type { MethodKind } from '@/components/identity/SovereignIdentityCard';
import { loadLocalMethods, saveLocalMethods } from '@/components/identity/local-methods';
import { useOwnerDataVersion } from '@/lib/identity/use-owner-data';
import { TRUST_RECIPE_COPY } from '@/lib/trust/trust-recipe';
import { BiometricUnlockButton } from '@/components/biometric/BiometricUnlockButton';
import {
  getBiometricEnrollment,
  probeBiometricCapability,
} from '@/components/biometric/biometric-seam';
import { subscribeNoteArrivals } from '@/lib/notes/note-events';
import { livingEdgeStatus } from '@/lib/trust/living-edge-status';
import { sendSetsOnEvent } from '@/lib/trust/giver-set-again';
import { sendMeetAnswersOnEvent } from '@/lib/sync/send-meet-answer';
import { TabActivityEmber } from '@/components/activity/TabActivityEmber';
import { galaxyActivitySignature, shouldMarkGalaxyActivity } from '@/components/activity/tab-activity';

// 'set-passphrase': the active identity's key record is the old plaintext form and nothing of it is under any passphrase (deviceKeyState 'legacy-only'): the one-time set step.
type AppState = 'checking' | 'locked' | 'set-passphrase' | 'gate' | 'unlocked';

const shellBg: CSSProperties = {
  minHeight: '100vh',
  background: E.bgCss,
  color: E.text,
  fontFamily: E.fontSans,
};

export default function Home() {
  const [appState, setAppState] = useState<AppState>('checking');
  const [identity, setIdentity] = useState<any>(null);
  // The report note a backup import/restore leaves for the owner. Held here because the gate and the Identity tab each mount their own SoverentityFrontend.
  const [importNote, setImportNote] = useState<string | null>(null);
  // "Not now" on the older-backup notice. Held here for the same reason: the Identity tab is mounted again on every tab switch, and a dismissal lasts the unlocked session.
  const [oldBackupNoticeDismissed, setOldBackupNoticeDismissed] = useState(false);
  // The note names contacts of ONE identity's unlocked session. It must not survive that session: when the identity becomes null (every lock path, manual or
  // automatic, and every switch, which goes through the locked screen) or changes to another, it is dropped here, before the next identity's tab mounts.
  const noteIdentityFp: string | null = identity?.identity?.fingerprint ?? null;
  const previousNoteIdentityFp = useRef<string | null>(null);
  useEffect(() => {
    const previous = previousNoteIdentityFp.current;
    previousNoteIdentityFp.current = noteIdentityFp;
    if (previous !== null && previous !== noteIdentityFp) setImportNote(null);
  }, [noteIdentityFp]);
  // The same moments end a dismissal: a lock (the identity becomes null) or a switch starts a new unlocked session, and the notice may show again.
  useEffect(() => { setOldBackupNoticeDismissed(false); }, [noteIdentityFp]);
  const [contacts, setContacts] = useState<TrustEdge[]>([]);
  const [bookUnreadable, setBookUnreadable] = useState(false); // a row of the book doesn't open: the map draws no lines
  const [lockedIdentity, setLockedIdentity] = useState<{ name: string; fingerprint: string } | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [unlockError, setUnlockError] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  // Phase-1 identity switcher (UI-only): other on-device vaults, loaded EPHEMERALLY into component
  // state — never persisted as a new cross-identity link (the correlation-surface line). Empty in
  // the single-identity case, so the demo shows only "New Identity" (no fingerprints co-located).
  const [otherIdentities, setOtherIdentities] = useState<{ name: string; fingerprint: string }[]>([]);
  // CUR-6 — mount device-unlock chrome when a platform authenticator is present.
  // Pre-tap honesty (coming-soon vs live action) lives in BiometricUnlockButton.
  const [biometricUnlockVisible, setBiometricUnlockVisible] = useState(false);
  // Identity card is the first surface; Trust Map via "Your circle".
  const [mainTab, setMainTab] = useState('identity');
  const [notesPeerFp, setNotesPeerFp] = useState('');
  const [notesPeerName, setNotesPeerName] = useState('');
  const [galaxyPeerFp, setGalaxyPeerFp] = useState('');
  const betaMessagingOn = isBetaIssuerProvisioned();
  // CUR-1 — revise/send from Galaxy / book "Send update" (peer preselected)
  const [mapRevise, setMapRevise] = useState<{
    kind: MethodKind;
    preselected: string[];
  } | null>(null);
  const [growOpen, setGrowOpen] = useState(false);
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [gateCount, setGateCount] = useState(0);
  const [notesActivity, setNotesActivity] = useState(false);
  const [galaxyActivity, setGalaxyActivity] = useState(false);
  const galaxySigRef = useRef<string | null>(null);
  // CUR-7: only offer lock when vault keys are encrypted at rest.
  const [canLock, setCanLock] = useState(false);

  // Check for existing identity on page load.
  // Encrypted-at-rest keys require initSessionKey before unlocking.
  useEffect(() => {
    async function checkIdentity() {
      try {
        const exists = await hasIdentity();
        if (exists) {
          const fp = await getActiveFingerprint();
          if (fp) {
            const id = await loadIdentity(fp);
            if (id) {
              // What the device holds decides the screen, not "loadKey did not throw": a plaintext key opens for any passphrase.
              const state = await deviceKeyState(fp);
              if (state === 'legacy-only') {
                setLockedIdentity({ name: id.identity?.name || 'Identity', fingerprint: fp });
                setIdentity(null);
                setCanLock(false);
                setAppState('set-passphrase');
                return;
              }
              const encrypted = state === 'sealed';
              // 'mixed' (a plaintext key beside something sealed) always shows the lock screen: only the unlock's proof may open it.
              if ((encrypted && !isSessionUnlocked()) || state === 'mixed') {
                setLockedIdentity({
                  name: id.identity?.name || 'Identity',
                  fingerprint: fp,
                });
                setIdentity(null);
                setCanLock(false);
                setAppState('locked');
                return;
              }
              setIdentity(id);
              setCanLock(encrypted);
              setAppState('unlocked');
              return;
            }
          }
        }
        setAppState('gate');
      } catch {
        setAppState('gate');
      }
    }
    checkIdentity();
  }, []);

  /** CUR-7 — Signal-model lock: clear fleet session + UI state → passphrase gate. */
  const handleLockNow = useCallback(() => {
    const fp =
      identity?.identity?.fingerprint ||
      lockedIdentity?.fingerprint ||
      null;
    const name =
      identity?.identity?.name ||
      lockedIdentity?.name ||
      'Identity';
    if (!fp) return;
    lockSession();
    setContacts([]);
    setIdentity(null);
    setPassphrase('');
    setUnlockError('');
    setMapRevise(null);
    setLockedIdentity({ name, fingerprint: fp });
    setCanLock(false);
    setMainTab('identity');
    setAppState('locked');
  }, [identity, lockedIdentity]);

  const { prefs: appLockPrefs, setPrefs: setAppLockPrefs } = useAppLock({
    enabled: appState === 'unlocked' && canLock,
    onAutoLock: handleLockNow,
  });

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lockedIdentity || !passphrase) return;

    setUnlocking(true);
    setUnlockError('');

    try {
      // User unlock passphrase derives the session key — it is NOT the PGP key passphrase.
      await initSessionKey(passphrase);
      // What the device holds decides the proof (the store's one rule): a plaintext key beside sealed records opens only when this session opens every sealed record.
      if ((await proveUnlockFor(lockedIdentity.fingerprint)) === 'needs-set-step') {
        setPassphrase('');
        setAppState('set-passphrase');
        return;
      }
      await finishUnlockFromSession();
    } catch (e) {
      lockSession();
      setUnlockError(unlockFailureLineFor(await classifyUnlockFailure(e, () => readKeyRecordForm(lockedIdentity.fingerprint)), INCORRECT_PASSPHRASE_COPY));
    } finally {
      setUnlocking(false);
    }
  };

  // Phase-1: when locked, load the OTHER on-device vaults so the switcher can offer them. Ephemeral —
  // reads the existing identities store into component state only; adds NO new persisted cross-identity
  // link. Cleared whenever we leave the locked screen.
  useEffect(() => {
    if (appState !== 'locked') { setOtherIdentities([]); return; }
    let cancelled = false;
    (async () => {
      try {
        const all = await listIdentities();
        const active = lockedIdentity?.fingerprint;
        const others = all
          .filter((r) => r.fingerprint && r.fingerprint !== active)
          .map((r) => ({ name: r.data?.identity?.name || 'Identity', fingerprint: r.fingerprint }));
        if (!cancelled) setOtherIdentities(others);
      } catch { if (!cancelled) setOtherIdentities([]); }
    })();
    return () => { cancelled = true; };
  }, [appState, lockedIdentity?.fingerprint]);

  // CUR-6: probe platform authenticator on the lock screen (feature detect only — no crypto).
  // Mount chrome when UVPA is available or enrolled; BiometricUnlockButton is honest
  // pre-tap (coming soon while isBiometricSeamLive() is false).
  useEffect(() => {
    if (appState !== 'locked' || !lockedIdentity?.fingerprint) {
      setBiometricUnlockVisible(false);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const cap = await probeBiometricCapability();
        // Mount chrome when enrolled or UVPA-available so coming-soon is discoverable.
        const enr = await getBiometricEnrollment(lockedIdentity.fingerprint);
        if (!cancelled) {
          setBiometricUnlockVisible(cap.status === 'available' || enr.enrolled);
        }
      } catch {
        if (!cancelled) setBiometricUnlockVisible(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [appState, lockedIdentity?.fingerprint]);

  const finishUnlockFromSession = async () => {
    if (!lockedIdentity) return;
    const key = await loadKey(lockedIdentity.fingerprint);
    if (!key) {
      lockSession();
      setUnlockError(await missingKeyLine(() => readKeyRecordForm(lockedIdentity.fingerprint), 'Could not decrypt keys — wrong passphrase?'));
      return;
    }
    const id = await loadIdentity(lockedIdentity.fingerprint);
    if (id) {
      setIdentity(id);
      setCanLock(true);
      setAppState('unlocked');
      setPassphrase('');
      setLockedIdentity(null);
      setMainTab('identity');
    } else {
      lockSession();
      setUnlockError('Identity data not found');
    }
  };

  // Phase-1 swap: choose another EXISTING vault to unlock instead of the current one. We are already
  // locked (no keys in memory); lockSession() first is defensive so no key material bleeds across the
  // swap. Then repoint the active pointer + unlock form at the chosen vault. Existing
  // primitives only — no new vault schema, no derivation (that is Phase 2).
  const handleSwitchIdentity = async (fingerprint: string, name: string) => {
    lockSession();
    await setActiveFingerprint(fingerprint);
    setLockedIdentity({ name, fingerprint });
    setPassphrase('');
    setUnlockError('');
    // The chosen vault may be one whose key is still plaintext: the lock screen would then accept any passphrase.
    if ((await deviceKeyState(fingerprint)) === 'legacy-only') setAppState('set-passphrase');
  };

  /** The set step sealed the key. Session still open and verifying the owner: the same finish as an unlock (loadKey now decrypts). Otherwise: the lock screen. */
  const handleSetStepDone = async (r: { open: boolean }) => {
    if (!r.open) {
      setPassphrase('');
      setAppState('locked');
      return;
    }
    setUnlocking(true);
    try {
      await finishUnlockFromSession();
    } catch {
      lockSession();
      setAppState('locked');
    } finally {
      setUnlocking(false);
    }
  };
  /** The store refused because the device is no longer what the step started from (another tab, a restore): route again from what it holds now; a notice (379b) is
   *  shown once on the lock screen. */
  const handleSetStepRecheck = async (notice?: string) => {
    if (!lockedIdentity) return;
    const state = await deviceKeyState(lockedIdentity.fingerprint).catch(() => 'mixed' as const);
    if (state !== 'legacy-only') {
      setAppState('locked');
      if (notice) setUnlockError(notice);
    }
  };

  const handleIdentityUpdate = (newIdentity: any) => {
    setIdentity(newIdentity);
    setAppState('unlocked');
    setLockedIdentity(null);
    setMainTab('identity');
    // Fresh forge encrypts at rest — enable Lock Now once identity exists.
    const fp = newIdentity?.identity?.fingerprint;
    if (fp) {
      void hasEncryptedKeys(fp).then((enc) => setCanLock(enc)).catch(() => setCanLock(false));
    }
  };

  // Load contacts — extracted as callback so ContactManagement can trigger refresh
  const refreshContacts = useCallback(async () => {
    if (!identity?.identity?.fingerprint) return;
    try {
      const fp = identity.identity.fingerprint;
      // The rows that open, and whether any did not (skipped, never repaired): one such row no longer blanks Home, but the map draws no lines while it lasts.
      const { contacts: rawContacts, unreadable } = await listReadableContacts(fp);
      setBookUnreadable(unreadable > 0);
      // Single shared projection (carries pq — see contact-edge.ts). Same helper the joiner
      // ceremony uses, so no field (incl. peer_pq_*) is dropped on one path but not the other.
      // Gate arrivals are not contacts; starsOnly is belt-and-suspenders if grow_gate leaked onto a row.
      const edges: TrustEdge[] = starsOnly(rawContacts).map(contactRecordToEdge);
      setContacts(edges);
      setGateCount((await loadGateArrivals(fp)).length);
    } catch (err: any) {
      console.error('Failed to load contacts:', err);
    }
  }, [identity]);

  // Load contacts when identity is available
  useEffect(() => {
    refreshContacts();
  }, [refreshContacts]);

  useEffect(() => {
    return subscribeContactChanges(() => {
      void refreshContacts();
    });
  }, [refreshContacts]);

  // Know's carrier, once per page; off in every shipped app. It follows locks, unlocks and identity switches by itself, so nothing here stops it.
  useEffect(() => { startCarrierInApp(); }, []);
  const knowPairs = useKnowPairs(); // "unreadable" while Know is off

  // Living book + Gate: poll at the shell so a share-link joiner lands while you're
  // on Galaxy / Grow, not only after opening Contacts. Burst after unlock, Grow, and focus.
  const livePollRef = useRef<{ burst: (ms?: number) => void; keepSteady: (on: boolean) => void } | null>(null);
  useEffect(() => {
    if (!identity?.identity?.fingerprint) return;
    const handle = startLiveBookPolling(identity, appPollGate());
    livePollRef.current = handle;
    handle.burst(12_000);
    // Dark until the pass exchange is live: my side of a new link goes out again on the same events, until it is answered.
    const owner = identity.identity.fingerprint;
    void sendSetsOnEvent(owner);
    void sendMeetAnswersOnEvent(owner);
    const onVis = () => {
      if (document.visibilityState === 'visible') onWake();
    };
    // The idle backoff stretches the cadence to ~15 s; wake it the moment the user comes back (window focus) or
    // the network returns (online), same as tab-visible.
    const onWake = () => {
      handle.burst(8_000);
      void sendSetsOnEvent(owner);
      void sendMeetAnswersOnEvent(owner);
    };
    document.addEventListener('visibilitychange', onVis);
    window.addEventListener('focus', onWake);
    window.addEventListener('online', onWake);
    return () => {
      livePollRef.current = null;
      handle.stop();
      document.removeEventListener('visibilitychange', onVis);
      window.removeEventListener('focus', onWake);
      window.removeEventListener('online', onWake);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- keyed on stable fingerprint; identity
    // object ref is not a dep (public key stable per fp; private key re-loaded each tick).
  }, [identity?.identity?.fingerprint]);

  useEffect(() => {
    if (growOpen) livePollRef.current?.burst(20_000);
  }, [growOpen]);

  // While the Notes tab is open the poll stays at the steady cadence (no idle backoff), so a reply lands within ~1.5 s;
  // elsewhere it backs off when idle. Re-runs when the poller is (re)created, so a persisted Notes tab is honoured.
  useEffect(() => {
    const poll = livePollRef.current;
    if (!poll) return;
    poll.keepSteady(mainTab === 'notes');
    if (mainTab === 'trust-map' || mainTab === 'notes') poll.burst(8_000);
  }, [mainTab, identity?.identity?.fingerprint]);

  useEffect(() => {
    return subscribeNoteArrivals(() => {
      if (mainTab !== 'notes') setNotesActivity(true);
    });
  }, [mainTab]);

  // Phase 1 mail notifications (opt-in in Settings; only while open or in a background tab). Active, unlocked identity only (N3/N4).
  useMailNotifications({
    activeFingerprint: appState === 'unlocked' ? identity?.identity?.fingerprint ?? null : null,
    unlocked: appState === 'unlocked',
  });

  useEffect(() => {
    if (mainTab === 'notes') setNotesActivity(false);
    if (mainTab === 'trust-map') setGalaxyActivity(false);
  }, [mainTab]);

  useEffect(() => {
    const attention = contacts
      .map((edge) => {
        // The ember lights for a PENDING contact (a Gate arrival, inbound CONTACT, visible by design) or a gate-count change. It must NEVER read
        // the trust phase: a lit ember for "someone trusts you" would reveal exactly the one-sided trust the invariant forbids revealing
        // (Peter hard gate KB#93521, NV-10). Flint ruling lane:svrnty #888; pinned by living-edge-no-inbound.test.ts.
        const status = livingEdgeStatus(edge);
        if (status.connection === 'pending') {
          return edge.peer_fingerprint;
        }
        return '';
      })
      .filter(Boolean);
    const next = galaxyActivitySignature(gateCount, attention);
    if (shouldMarkGalaxyActivity(galaxySigRef.current, next) && mainTab !== 'trust-map') {
      setGalaxyActivity(true);
    }
    galaxySigRef.current = next;
  }, [contacts, gateCount, mainTab]);

  const [methodHistoryTick, setMethodHistoryTick] = useState(0);
  const ownerDataV = useOwnerDataVersion(); // The sealed history lands after unlock
  const methodHistory = useMemo(() => {
    if (!identity?.identity?.fingerprint) return [];
    void methodHistoryTick;
    void ownerDataV;
    return loadMethodHistory(identity.identity.fingerprint);
  }, [identity, methodHistoryTick, ownerDataV]);

  // Loading state
  if (appState === 'checking') {
    return (
      <div style={{
        ...shellBg,
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        fontSize: '14px',
        letterSpacing: '4px',
        color: E.dim,
      }}>
        RESOLVING...
      </div>
    );
  }

  // The one-time set step: no unlock view, no skip (the key here is plaintext; every sealed write already fails on this device).
  if (appState === 'set-passphrase' && lockedIdentity) {
    return (
      <div style={{ ...shellBg, display: 'flex', justifyContent: 'center', alignItems: 'center', padding: '20px', position: 'relative' as const }}>
        <div style={{ position: 'absolute', top: 20, right: 20 }}>
          <AppearanceToggle />
        </div>
        <div style={{
          maxWidth: '400px',
          width: '100%',
          background: E.surfaceSolid,
          border: `1px solid ${E.borderLit}`,
          borderRadius: '16px',
          padding: '40px',
          boxShadow: '0 4px 60px rgba(0, 0, 0, 0.45), 0 0 80px rgba(249, 168, 37, 0.06)',
          textAlign: 'center' as const,
          backdropFilter: 'blur(20px)',
        }}>
          <div style={{ width: 72, height: 72, margin: '0 auto 16px', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <IdentitySeal fingerprint={lockedIdentity.fingerprint} size={72} />
          </div>
          <p style={{ fontFamily: E.fontMono, fontSize: '12px', color: E.muted, marginBottom: '20px' }}>{lockedIdentity.name}</p>
          <LegacyDeviceSetStep fingerprint={lockedIdentity.fingerprint} onDone={(r) => { void handleSetStepDone(r); }} onRecheck={(notice) => { void handleSetStepRecheck(notice); }} />
        </div>
      </div>
    );
  }

  // Passphrase gate
  if (appState === 'locked' && lockedIdentity) {
    return (
      <div style={{
        ...shellBg,
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        padding: '20px',
        position: 'relative' as const,
      }}>
        <div style={{ position: 'absolute', top: 20, right: 20 }}>
          <AppearanceToggle />
        </div>
        <div style={{
          maxWidth: '400px',
          width: '100%',
          background: E.surfaceSolid,
          border: `1px solid ${E.borderLit}`,
          borderRadius: '16px',
          padding: '40px',
          boxShadow: '0 4px 60px rgba(0, 0, 0, 0.45), 0 0 80px rgba(249, 168, 37, 0.06)',
          textAlign: 'center' as const,
          backdropFilter: 'blur(20px)',
        }}>
          <div
            data-testid="unlock-identity-seal"
            data-fingerprint={lockedIdentity.fingerprint}
            style={{
              width: 72,
              height: 72,
              margin: '0 auto 16px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <IdentitySeal fingerprint={lockedIdentity.fingerprint} size={72} />
          </div>

          <h1 style={{
            fontFamily: E.fontSerif,
            fontSize: '24px',
            fontWeight: 300,
            color: E.text,
            letterSpacing: '2px',
            margin: '0 0 4px',
          }}>
            Welcome back
          </h1>

          <p style={{
            fontFamily: E.fontMono,
            fontSize: '12px',
            color: E.muted,
            marginBottom: '28px',
          }}>
            {lockedIdentity.name}
          </p>

          <form onSubmit={handleUnlock}>
            <input
              type="password"
              placeholder="Enter passphrase"
              value={passphrase}
              onChange={e => { setPassphrase(e.target.value); setUnlockError(''); }}
              autoFocus
              style={{
                width: '100%',
                background: E.inputBg,
                border: `1px solid ${unlockError ? 'rgba(255, 143, 122, 0.45)' : E.border}`,
                borderRadius: '8px',
                padding: '14px 16px',
                color: E.text,
                fontSize: '14px',
                fontFamily: E.fontSans,
                outline: 'none',
                marginBottom: '8px',
                boxSizing: 'border-box' as const,
              }}
            />

            {unlockError && (
              <p style={{
                fontFamily: E.fontSans,
                fontSize: '12px',
                color: E.danger,
                marginBottom: '8px',
              }}>
                {unlockError}
              </p>
            )}

            <button
              type="submit"
              disabled={unlocking || !passphrase}
              style={{
                width: '100%',
                background: passphrase ? 'rgba(249, 168, 37, 0.14)' : 'rgba(249, 168, 37, 0.04)',
                border: `1px solid ${passphrase ? E.borderLit : E.border}`,
                borderRadius: '8px',
                padding: '14px 20px',
                color: passphrase ? E.accent : E.dim,
                fontSize: '12px',
                fontWeight: 500,
                fontFamily: E.fontSans,
                letterSpacing: '2px',
                textTransform: 'uppercase' as const,
                cursor: passphrase ? 'pointer' : 'default',
                marginTop: '8px',
              }}
            >
              {unlocking ? 'UNLOCKING...' : 'UNLOCK'}
            </button>
          </form>

          {/* CUR-6 — device unlock chrome. Seam = Flint; glass is honest while stubbed. */}
          <BiometricUnlockButton
            fingerprint={lockedIdentity.fingerprint}
            visible={biometricUnlockVisible}
            disabled={unlocking}
            onFallbackMessage={(msg) => setUnlockError(msg)}
            onUnlocked={async () => {
              setUnlocking(true);
              setUnlockError('');
              try {
                await finishUnlockFromSession();
              } catch {
                lockSession();
                setUnlockError('Device unlock failed. Enter your passphrase.');
              } finally {
                setUnlocking(false);
              }
            }}
          />

          {/* Phase-1 identity switcher (home screen) — UI only, no vault changes. Single-identity case
              shows only "New Identity"; the switch list appears solely when 2+ vaults exist on-device. */}
          <div style={{ marginTop: '24px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {otherIdentities.length > 0 && (
              <div data-testid="switch-identity" style={{ marginBottom: '4px' }}>
                <p style={{
                  fontFamily: E.fontMono,
                  fontSize: '10px',
                  letterSpacing: '1px',
                  textTransform: 'uppercase' as const,
                  color: E.dim,
                  marginBottom: '6px',
                }}>
                  Switch identity
                </p>
                {otherIdentities.map(o => (
                  <button
                    key={o.fingerprint}
                    data-testid="switch-identity-option"
                    data-fingerprint={o.fingerprint}
                    onClick={() => handleSwitchIdentity(o.fingerprint, o.name)}
                    style={{
                      width: '100%',
                      background: 'rgba(255,190,120,0.03)',
                      border: `1px solid ${E.border}`,
                      borderRadius: '8px',
                      padding: '8px 12px',
                      color: E.text,
                      fontSize: '13px',
                      fontFamily: E.fontSans,
                      textAlign: 'left' as const,
                      cursor: 'pointer',
                      marginBottom: '6px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 10,
                    }}
                  >
                    <span
                      data-testid="switch-identity-seal"
                      data-fingerprint={o.fingerprint}
                      style={{ display: 'inline-flex', flexShrink: 0 }}
                    >
                      <IdentitySeal fingerprint={o.fingerprint} size={32} />
                    </span>
                    <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                      {o.name}
                    </span>
                  </button>
                ))}
              </div>
            )}
            <button
              data-testid="new-identity-btn"
              onClick={() => setAppState('gate')}
              style={{
                width: '100%',
                background: 'none',
                border: `1px dashed ${E.borderLit}`,
                borderRadius: '8px',
                padding: '12px 16px',
                color: E.muted,
                fontSize: '12px',
                fontFamily: E.fontSans,
                letterSpacing: '1px',
                cursor: 'pointer',
              }}
            >
              + New Identity
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Gate (no identity) or main app
  return (
    <div className="min-h-screen px-4 py-3 sm:px-8 sm:py-8" style={shellBg}>
      <TopNav
        hasIdentity={Boolean(identity)}
        canLock={canLock}
        onLock={handleLockNow}
        onGrow={() => setGrowOpen(true)}
        onRecovery={() => setRecoveryOpen(true)}
        gateCount={identity ? gateCount : 0}
      />

      <main className="max-w-6xl mx-auto">
        {!identity ? (
          <SoverentityFrontend onIdentityUpdate={handleIdentityUpdate} importNote={importNote} onImportNoteChange={setImportNote} />
        ) : (
          <Tabs value={mainTab} onValueChange={setMainTab} className="w-full">
            <TabsList
              className="w-full max-w-3xl mx-auto mb-3"
              style={{
                background: 'rgba(30,20,10,.55)',
                border: `1px solid ${E.border}`,
                height: 'auto',
                padding: 4,
                fontFamily: E.fontSans,
              }}
            >
              <TabsTrigger
                value="identity"
                className="flex-1 data-[state=active]:bg-[rgba(249,168,37,0.14)] data-[state=active]:text-[#fbead2]"
                style={{ color: E.muted, fontFamily: E.fontSans }}
              >
                Identity
              </TabsTrigger>
              <TabsTrigger
                value="trust-map"
                aria-label={galaxyActivity ? 'Galaxy, new activity' : undefined}
                data-testid="tab-galaxy"
                className="flex-1 data-[state=active]:bg-[rgba(249,168,37,0.14)] data-[state=active]:text-[#fbead2]"
                style={{ color: E.muted, fontFamily: E.fontSans }}
              >
                Galaxy
                <TabActivityEmber
                  on={galaxyActivity}
                  label="new activity"
                  testId="tab-galaxy-activity"
                />
              </TabsTrigger>
              <TabsTrigger
                value="contacts"
                className="flex-1 data-[state=active]:bg-[rgba(249,168,37,0.14)] data-[state=active]:text-[#fbead2]"
                style={{ color: E.muted, fontFamily: E.fontSans }}
              >
                Contacts
              </TabsTrigger>
              <TabsTrigger
                value="encrypt-decrypt"
                aria-label="Encrypt / Decrypt"
                data-testid="tab-encrypt-decrypt"
                className="flex-1 whitespace-normal data-[state=active]:bg-[rgba(249,168,37,0.14)] data-[state=active]:text-[#fbead2]"
                style={{ color: E.muted, fontFamily: E.fontSans }}
              >
                Encrypt
              </TabsTrigger>
              <TabsTrigger
                value="notes"
                aria-label={notesActivity ? `${BETA_COPY.tabLabel}, new messages` : undefined}
                data-testid="tab-notes"
                className="flex-1 whitespace-normal data-[state=active]:bg-[rgba(249,168,37,0.14)] data-[state=active]:text-[#fbead2]"
                style={{ color: E.muted, fontFamily: E.fontSans }}
              >
                {BETA_COPY.tabLabel}
                <TabActivityEmber
                  on={notesActivity}
                  label="new messages"
                  testId="tab-notes-activity"
                />
              </TabsTrigger>
            </TabsList>

            <TabsContent value="identity">
              <SoverentityFrontend
                existingIdentity={identity}
                onIdentityUpdate={handleIdentityUpdate}
                importNote={importNote}
                onImportNoteChange={setImportNote}
                oldBackupNoticeDismissed={oldBackupNoticeDismissed}
                onOldBackupNoticeDismiss={() => setOldBackupNoticeDismissed(true)}
                appLockPrefs={canLock ? appLockPrefs : undefined}
                onAppLockPrefsChange={canLock ? setAppLockPrefs : undefined}
                onLockNow={canLock ? handleLockNow : undefined}
              />
            </TabsContent>

            <TabsContent value="trust-map">
              <TrustMap
                ownerFingerprint={identity.identity.fingerprint}
                ownerName={identity.identity.name}
                contacts={contacts}
                linesWithheld={bookUnreadable}
                knowPairs={knowPairs}
                onGrow={() => setGrowOpen(true)}
                onRefresh={async () => {
                  const { pollLiveBookOnce } = await import('@/lib/sync/live-book-poll');
                  const status = await pollLiveBookOnce(identity, appPollGate());
                  await refreshContacts();
                  return status;
                }}
                methodHistory={methodHistory}
                onMethodHistoryChange={() => setMethodHistoryTick((t) => t + 1)}
                onAssignGroup={async (fingerprints, groupName) => {
                  const label = groupName.trim();
                  if (!label) return;
                  // The snapshot is used only to find each contact's id; each write is built from the record held when it runs.
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  const records = await getAllContacts(identity.identity.fingerprint);
                  for (const fp of fingerprints) {
                    const rec = records.find(
                      (r) => (r.fingerprint || r.id) === fp || r.id === contacts.find((c) => c.peer_fingerprint === fp)?.id
                    );
                    const edge = contacts.find((c) => c.peer_fingerprint === fp);
                    const id = rec?.id || edge?.id;
                    if (!id) continue;
                    await updateContact(id, (fresh) => addLabelHeldPatch(fresh, label));
                  }
                  await refreshContacts();
                }}
                onOwnerVerify={async (edge, method, compared) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  await ownerVerifyContact(edge.id, method, compared);
                  await refreshContacts();
                }}
                onDistressWent={async (edge) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  await updateContact(edge.id, (fresh) => distressWentHeldPatch(fresh));
                  await refreshContacts();
                }}
                onTrustToggle={async (edge) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  const nextTrusted = !edge.trusted;
                  // Route through the single trust-transition chokepoint (the SAME fn as the contact-
                  // LIST toggle) so the trust-MAP surface also blind-satellite-commits AND deposits the
                  // signed affirmation — no fork-drift (Flint floor-verify #173014). EMIT-ONLY: nothing
                  // here flips reciprocal; the peer's crypto-verified receive does.
                  await applyTrustTransition(
                    {
                      fingerprint: identity.identity.fingerprint,
                      publicKeyArmored: identity.identity.public_key,
                      pqKemPublicKey: identity.post_quantum?.kem_public_key,
                      pqSigPublicKey: identity.post_quantum?.sig_public_key,
                    },
                    {
                      contactId: edge.id,
                      fingerprint: edge.peer_fingerprint,
                      publicKeyArmored: edge.peer_public_key,
                    },
                    nextTrusted,
                  );
                  await refreshContacts();
                }}
                onRemoveContact={async (edge) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  const { removeContactWithLatch } = await import('@/lib/trust/block-latch-wiring');
                  // #572 part 2 (6th invariant-exit, Flint seal #157713): contact-REMOVE is a reveal-set
                  // exit (TrustMap path) — DELETE the satellite allowed_senders row so a deleted-not-
                  // blocked peer can't keep discovering the survivor. All-false consent → unconditional DELETE.
                  const removedFp = edge.peer_fingerprint;
                  // A write that protects the owner: it takes the book lock (shared) and the contact's lock so a poll-driven write cannot make it lose its comparison.
                  // The caller words a failure by its class (applyTrustAction), so the original error is rethrown, not wrapped.
                  // The removal is recorded, the beacon latch is set, and only then is the contact deleted (a contact with no canonical fingerprint is simply deleted).
                  await withSafetyWrite(edge.id, () => removeContactWithLatch(identity.identity.fingerprint, edge.id, edge.peer_fingerprint));
                  if (removedFp) {
                    void reconcileAllowedOnConsentChange({
                      ownerFp: identity.identity.fingerprint,
                      senderFp: removedFp,
                      consent: NO_CONSENT,
                    });
                  }
                  await refreshContacts();
                }}
                onBlockContact={async (edge, blocked) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  // A write that protects the owner: it takes the book lock (shared) and the contact's lock so a poll-driven write cannot make it lose its comparison, and it
                  // is built from the record held when it runs. Blocking clears trust and open_visibility so the peer leaves every PSI reveal set
                  // (the read side is fail-closed too: ownerEdges !blocked). See blockPatch. The caller words a failure by its class (applyTrustAction), so the
                  // original error is rethrown, not wrapped.
                  // Block sets the beacon latch FIRST, then this flag, then the AWAITED suppression write (see setContactBlocked); Unblock: the list, then this flag, and it leaves the latch.
                  // The person's id comes from the row's KEYS, as on the contact screen, so a row stored as a short prefix or in colon form still latches and loses the PERSON's set.
                  const { setContactBlocked, blockContactWithSets, BlockUnfinishedError } = await import('@/lib/trust/block-latch-wiring');
                  const { UnblockUnfinishedError } = await import('@/lib/trust/block-list-error');
                  const { derivedIdOfStoredRow } = await import('@/lib/trust/admit-person');
                  const clickedRow = (await getContact(edge.id, identity.identity.fingerprint)) ?? { id: edge.id, fingerprint: edge.peer_fingerprint };
                  const durableId = (await derivedIdOfStoredRow(clickedRow)) ?? edge.peer_fingerprint;
                  const { finished, unblock } = await setContactBlocked(identity.identity.fingerprint, durableId, blocked, async () => {
                    await withSafetyWrite(edge.id, () => (blocked ? blockContactWithSets(identity.identity.fingerprint, edge.id, durableId) : unblockPerson(identity.identity.fingerprint, edge.id)));
                  });
                  // TrustMap path: block -> DELETE the allowed_senders row, so a blocked peer cannot keep discovering the owner through a stale row.
                  // Unblock does NOT re-add: trust + open-vis must be re-granted explicitly. The consent is read back from the stored record.
                  const afterBlock = await getContact(edge.id, identity.identity.fingerprint);
                  void reconcileAllowedOnConsentChange({
                    ownerFp: identity.identity.fingerprint,
                    senderFp: edge.peer_fingerprint,
                    consent: afterBlock ? consentFromRecord(afterBlock) : NO_CONSENT,
                  });
                  // Piece-2: block ALSO populates the durable suppression RECORD (load-bearing emit-side source; the `blocked` flag is defense-in-depth). That write is fail-closed and now
                  // runs inside setContactBlocked (awaited). If it did not finish, the failure PROPAGATES (applyTrustAction words it) after the map has refreshed.
                  await refreshContacts();
                  if (unblock && unblock !== 'done') throw new UnblockUnfinishedError(unblock);
                  if (!finished) throw new BlockUnfinishedError();
                }}
                onAcceptIntro={async (edge) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  await updateContact(edge.id, (fresh) => acceptIntroHeldPatch(fresh));
                  await refreshContacts();
                }}
                onUpdateContact={async (edge, patch) => {
                  await assertBookOpens(identity.identity.fingerprint); // the whole book must open before a write (a row that doesn't could be a blocked person's)
                  await updateContact(edge.id, (fresh) => trustMapEditPatch(fresh, patch));
                  await refreshContacts();
                }}
                onSendMethodUpdate={(edge) => {
                  setMapRevise({
                    kind: 'email',
                    preselected: [edge.peer_fingerprint],
                  });
                }}
                onOpenNote={(edge) => {
                  const peer = String(edge.peer_fingerprint || '').trim();
                  if (!peer) return;
                  setNotesPeerFp(peer);
                  setNotesPeerName(String(edge.peer_name || '').trim());
                  setMainTab('notes');
                }}
                focusFingerprint={galaxyPeerFp}
              />
            </TabsContent>

            <TabsContent value="contacts">
              <ContactManagement
                identity={identity}
                onContactsChange={refreshContacts}
                onOpenChat={(peer) => {
                  const fp = String(peer.fingerprint || '').trim();
                  if (!fp) return;
                  setNotesPeerFp(fp);
                  setNotesPeerName(String(peer.name || '').trim());
                  setMainTab('notes');
                }}
                onSendMethodUpdate={(peer) => {
                  const fp = String(peer.fingerprint || '').trim();
                  if (!fp) return;
                  setMapRevise({
                    kind: 'email',
                    preselected: [fp],
                  });
                }}
              />
            </TabsContent>

            <TabsContent value="encrypt-decrypt">
              <EncryptDecryptTab identity={identity} />
            </TabsContent>

            <TabsContent value="notes">
              {betaMessagingOn ? (
                <BetaMessagingTab identity={identity} />
              ) : (
                <NotesInbox
                  identity={identity}
                  focusFingerprint={notesPeerFp}
                  focusName={notesPeerName}
                  onOpenGalaxy={(peer) => {
                    const fp = String(peer.fingerprint || '').trim();
                    if (!fp) return;
                    setGalaxyPeerFp(fp);
                    setMainTab('trust-map');
                  }}
                />
              )}
            </TabsContent>
          </Tabs>
        )}

        {identity && (
          <ContactMethodReviseDialog
            open={mapRevise !== null}
            kind={mapRevise?.kind ?? 'email'}
            initialValue={identity.identity?.email || ''}
            ownerFingerprint={identity.identity.fingerprint}
            preselectedFingerprints={mapRevise?.preselected}
            contacts={contacts
              .map((c) => {
                const peerFp = String(c.peer_fingerprint || '').trim();
                if (!peerFp) return null;
                return {
                  fingerprint: peerFp,
                  name: c.peer_name || 'Unnamed',
                  public_key: c.peer_public_key || undefined,
                  trusted: !!c.trusted,
                };
              })
              .filter((c): c is NonNullable<typeof c> => c != null)}
            onClose={() => setMapRevise(null)}
            onHistoryChange={() => setMethodHistoryTick((t) => t + 1)}
            onLocalSave={async (kind, value) => {
              const fp = identity.identity.fingerprint as string;
              if (kind === 'email') {
                const next = await saveOwnerEmail(fp, value, identity, { load: loadIdentity, store: storeIdentity });
                setIdentity(next);
                return;
              }
              saveLocalMethods(fp, { [kind]: value });
            }}
          />
        )}
      </main>

      {identity && (
        <>
        <GrowSurface
          open={growOpen}
          onClose={() => {
            setGrowOpen(false);
            void refreshContacts();
          }}
          identity={identity}
        />
        <RecoverySheet
          open={recoveryOpen}
          onClose={() => setRecoveryOpen(false)}
          identity={identity}
          contacts={contacts}
        />
        </>
      )}

      <footer
        className="mt-6 text-center sm:mt-10"
        style={{ fontFamily: E.fontSans, paddingBottom: 20 }}
      >
        <p
          style={{
            margin: 0,
            fontSize: 11,
            letterSpacing: '0.28em',
            color: E.accent,
          }}
        >
          {TRUST_RECIPE_COPY.manifestoWord}
        </p>
        <p
          style={{
            margin: '8px auto 0',
            maxWidth: 420,
            fontSize: 13,
            lineHeight: 1.45,
            color: E.muted,
          }}
        >
          {TRUST_RECIPE_COPY.manifestoKeep}
        </p>
        <p
          style={{
            margin: '8px 0 0',
            fontSize: 10,
            letterSpacing: '0.06em',
            color: E.dim,
          }}
        >
          {TRUST_RECIPE_COPY.manifestoAxes}
        </p>
      </footer>
    </div>
  );
}
