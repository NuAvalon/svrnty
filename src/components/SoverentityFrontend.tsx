"use client";

import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { SecureExportDialog, PrivateKeyExportDialog } from '@/components/SecureImportExportDialogs';
import { VaultExportDialog } from '@/components/export/VaultExportDialog';
import { OldBackupReminder } from '@/components/export/OldBackupReminder';
import { OLD_BACKUP_PRE_RESTORE_HINT } from '@/components/export/old-backup-copy';
import { markerForRestore } from '@/lib/identity/restored-from-old-backup';
import { ExportAuthGate } from '@/components/export/ExportAuthGate';
import { getBrowserIdentity, ActiveIdentityChanged, WordMismatch, wordMismatchMessage, type PendingIdentity, type TypedWord } from '@/lib/identity/browser-identity';
import { openWithPassword, LEGACY_PASSWORD_METHOD_NOTICE } from '@/lib/crypto/password-envelope';
import { restoreWritesOf } from '@/lib/identity/restore-writes';
import { classifyRestoreFailure, RestoreFormatUnrecognized, RestoreStoppedPartway, RestoreStoppedNothingSaved, RestoreMayHaveSaved, RESTORE_MESSAGES, contactsReportLines } from '@/lib/identity/restore-errors';
import type { SovereignBackup } from '@/lib/identity/client-store';
import { offersPqMigration } from '@/lib/identity/pq-migrate-gate';
import { isKeyRecordNotYetCheckable, keyRefusalLine } from '@/lib/identity/key-epoch-copy';
import { RestoreThrow } from '@/lib/crypto/coded-error';
import { DEVICE_PASSWORD_MIN, assertOlderFileFits, assertRestoreKeepsOwnerDomain, checkKeyFileRestore, purgeGateClaims, loadKey, storeKey, storePQKeys, loadPQKeys, loadIdentity, initSessionKey, isSessionUnlocked, storeIdentity, renewInstall, markDeliveryRestored, getAllContacts, formatPlaintextImportReport, importPlaintextContacts, openSessionStamp } from '@/lib/identity/client-store';
import { isRestoreDomainRefusal, restoreDomainRefusalMessage } from '@/lib/identity/restore-domain';
import { ContactInputError, contactFailureMessage } from './contact-management-copy';
import { frontendFailureMessage, commitFailureMessage, SIGNUP_CHANGED } from './soverentity-frontend-copy';
import { isRestoreDurableRefusal, RESTORE_DURABLE_MESSAGE } from '@/lib/identity/restore-durable';
import { formatVaultRestoreReport, verifiedByFileLine } from '@/lib/contacts/restore-report';
import { sendContactUpdate } from '@/lib/sync/send-contact-update';
import { sendGate } from '@/lib/sync/live-gate';
import { saveOwnerEmail } from '@/lib/identity/save-owner-email';
import { recipientGateFromBook } from '@/lib/sync/contact-update-gate';
import { admitContact } from '@/lib/trust/admit-contact';
import { buildMethodDelta } from '@/lib/contacts/method-send-delta';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { nextCardVersionLocked, partitionOwedAudience,
  isClearRefusal, prepareOwedSend, pumpOwedUpdates, resolveOwedAudience, settleInitialOwedSend, withInitialOwedSendLock } from '@/lib/sync/owed-live';
import { OwedStillPending } from '@/components/identity/OwedStillPending';
import { recordDirectOwedAnswers, recordOwedOutcome } from '@/lib/sync/owed-history';
import { CARD_UPDATES_SIGN_PQ, pqSigningSecretForSend } from '@/lib/identity/pq-signing-secret';
import type { ContactMethodSendFn, ContactMethodSendResult } from '@/components/identity/contact-method-send';
import { downloadOwnVCard } from '@/lib/contacts/own-vcard';
import { EntropyMeter } from '@/components/recovery/EntropyMeter';
import { SoulSeedReveal, watchRecoveryPage } from '@/components/recovery/SoulSeedReveal';
import { SeedRestoreInterstitial } from '@/components/recovery/SeedRestoreInterstitial';
import { SovereignIdentityCard, type MethodKind } from '@/components/identity/SovereignIdentityCard';
import { OwnerCardStudio } from '@/components/identity/OwnerCardStudio';
import { CardMenuItem } from '@/components/ui/CardActionMenu';
import { CardMorePanel } from '@/components/ui/CardMorePanel';
import { ContactShareDialog } from '@/components/ContactShareDialog';
import { buildOwnCard } from '@/lib/identity/own-card';
import { ContactMethodReviseDialog } from '@/components/identity/ContactMethodReviseDialog';
import { loadLocalMethods, saveLocalMethods } from '@/components/identity/local-methods';
import { OWNER_DATA_COPY } from '@/components/identity/owner-data-copy';
import { mayStartOver } from '@/lib/identity/owner-data';
import { useOwnerDataVersion } from '@/lib/identity/use-owner-data';
import {
  cardMethodsForFace,
  emptyOwnerCard,
  openOwnerCard,
  OWNER_CARD_ROW,
  ownerLensFace,
  type OwnerCardBag,
} from '@/components/identity/owner-card';
import { solarEmber as SE } from '@/components/recovery/solar-ember';
import { TRUST_RECIPE_COPY } from '@/lib/trust/trust-recipe';
import { BiometricSettingsPanel } from '@/components/biometric/BiometricSettingsPanel';
import { MailNotificationsSettingsPanel } from '@/components/notes/MailNotificationsSettingsPanel';
import { AppLockSettingsPanel } from '@/components/app-lock/AppLockSettingsPanel';
import { RelaySettings } from '@/components/settings/RelaySettings';
import { DeliverySettings } from '@/components/settings/DeliverySettings';
import { TrustMapSettings } from '@/components/settings/TrustMapSettings';
import { marksSecret } from '@/lib/identity/keys-from';
import { HeldMessagesMount } from '@/components/held/HeldMessagesMount';
import { RelayHoldsMount } from '@/components/relay/RelayHoldsMount';
import type { AppLockPrefs } from '@/components/app-lock/app-lock-prefs';
import { contactUpdateSendMessage } from '@/components/contact-update-send-copy';

interface SoverentityFrontendProps {
  existingIdentity?: any;
  onIdentityUpdate?: (identity: any) => void;
  onVaultRestore?: (contents: any) => void;
  /**
   * The report note after a backup import or restore, held by the PAGE. The page mounts this component in two places (the gate, and the Identity
   * tab once an identity exists), so a restore that ends by setting the identity replaces the instance that holds local state: the note must survive that swap.
   */
  importNote?: string | null;
  onImportNoteChange?: (note: string | null) => void;
  /**
   * "Not now" on the older-backup notice, held by the PAGE for the same reason as importNote: the Identity tab is mounted again on a tab switch, and a dismissal has to last the
   * session, not the mount. It is never written to the marker, so the notice returns on the next load until a new backup has been made.
   */
  oldBackupNoticeDismissed?: boolean;
  onOldBackupNoticeDismiss?: () => void;
  /** CUR-7 — Signal-model app-lock prefs (shell owns timers + lockSession). */
  appLockPrefs?: AppLockPrefs;
  onAppLockPrefsChange?: (prefs: AppLockPrefs) => void;
  onLockNow?: () => void;
}

type GateMode = 'choose' | 'forge' | 'restore' | 'restore-verify' | 'pq-migrate' | 'recovery-reveal';

// --- Constellation Background ---
// Generates fixed node positions once (via useMemo) and animates with CSS.
// Nodes drift slowly, lines pulse between nearby nodes — a living trust map.

interface ConstellationNode {
  id: number;
  x: number;
  y: number;
  size: number;
  delay: number;
  duration: number;
  drift: number;
}

function generateNodes(count: number): ConstellationNode[] {
  const nodes: ConstellationNode[] = [];
  for (let i = 0; i < count; i++) {
    nodes.push({
      id: i,
      x: Math.random() * 100,
      y: Math.random() * 100,
      size: 1.5 + Math.random() * 2.5,
      delay: Math.random() * 8,
      duration: 12 + Math.random() * 16,
      drift: 8 + Math.random() * 20,
    });
  }
  return nodes;
}

function SacredGeometryBg() {
  // Flower of Life + constellation hybrid — sacred geometry that breathes
  const nodes = useMemo(() => generateNodes(18), []);

  const lines = useMemo(() => {
    const result: { x1: number; y1: number; x2: number; y2: number; delay: number }[] = [];
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x;
        const dy = nodes[i].y - nodes[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 30) {
          result.push({
            x1: nodes[i].x, y1: nodes[i].y,
            x2: nodes[j].x, y2: nodes[j].y,
            delay: Math.random() * 6,
          });
        }
      }
    }
    return result;
  }, [nodes]);

  // Flower of Life circle positions (7 circles)
  const flowerCircles = useMemo(() => {
    const r = 60; // radius of each circle
    const cx = 270, cy = 240; // center
    const circles = [{ cx, cy }]; // center circle
    for (let i = 0; i < 6; i++) {
      const angle = (i * Math.PI) / 3;
      circles.push({
        cx: cx + r * Math.cos(angle),
        cy: cy + r * Math.sin(angle),
      });
    }
    return circles;
  }, []);

  return (
    <div style={{
      position: 'absolute',
      inset: 0,
      overflow: 'hidden',
      pointerEvents: 'none',
      zIndex: 0,
    }}>
      <style>{`
        /* Fonts self-hosted via next/font in layout.tsx */
        @keyframes drift {
          0%, 100% { transform: translate(0, 0); }
          25% { transform: translate(var(--dx), var(--dy)); }
          50% { transform: translate(calc(var(--dx) * -0.5), calc(var(--dy) * 0.7)); }
          75% { transform: translate(calc(var(--dx) * 0.3), calc(var(--dy) * -0.6)); }
        }
        @keyframes pulse-node {
          0%, 100% { opacity: 0.2; transform: scale(1); }
          50% { opacity: 0.6; transform: scale(1.3); }
        }
        @keyframes pulse-line {
          0%, 100% { opacity: 0.04; }
          50% { opacity: 0.12; }
        }
        @keyframes sacred-breathe {
          0%, 100% { opacity: 0.04; transform: scale(1) rotate(0deg); }
          50% { opacity: 0.08; transform: scale(1.02) rotate(0.5deg); }
        }
        @keyframes spin-dome {
          0% { transform: rotate(0deg); }
          100% { transform: rotate(360deg); }
        }
        @keyframes pulse-key {
          0%, 100% { opacity: 0.7; }
          50% { opacity: 1; }
        }
        @keyframes amber-pulse {
          0%, 100% { box-shadow: 0 0 30px rgba(200, 168, 78, 0.08); }
          50% { box-shadow: 0 0 50px rgba(200, 168, 78, 0.2), 0 0 80px rgba(200, 168, 78, 0.06); }
        }
        @keyframes emerald-pulse {
          0%, 100% { box-shadow: 0 0 20px rgba(249, 168, 37, 0.06); }
          50% { box-shadow: 0 0 40px rgba(249, 168, 37, 0.15), 0 0 60px rgba(249, 168, 37, 0.04); }
        }
      `}</style>

      {/* Sacred geometry — Flower of Life */}
      <svg width="100%" height="100%" style={{
        position: 'absolute', inset: 0,
        animation: 'sacred-breathe 12s ease-in-out infinite',
      }}>
        <defs>
          <radialGradient id="sacredGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#f9a825" stopOpacity="0.06" />
            <stop offset="100%" stopColor="#f9a825" stopOpacity="0" />
          </radialGradient>
        </defs>
        {/* Flower of Life circles */}
        {flowerCircles.map((c, i) => (
          <circle
            key={`flower-${i}`}
            cx={c.cx} cy={c.cy} r={60}
            fill="none"
            stroke="#f9a825"
            strokeWidth="0.5"
            opacity={0.06}
          />
        ))}
        {/* Outer ring */}
        <circle cx={270} cy={240} r={120} fill="none" stroke="#c8a84e" strokeWidth="0.3" opacity={0.05} />
        <circle cx={270} cy={240} r={180} fill="none" stroke="#c8a84e" strokeWidth="0.3" opacity={0.03} />
        {/* Center glow */}
        <circle cx={270} cy={240} r={90} fill="url(#sacredGlow)" />
        {/* Constellation lines */}
        {lines.map((line, i) => (
          <line
            key={`l${i}`}
            x1={`${line.x1}%`} y1={`${line.y1}%`}
            x2={`${line.x2}%`} y2={`${line.y2}%`}
            stroke="#c8a84e"
            strokeWidth="0.4"
            style={{
              animation: `pulse-line ${10 + line.delay * 2}s ease-in-out ${line.delay}s infinite`,
            }}
          />
        ))}
      </svg>

      {/* Constellation nodes */}
      {nodes.map(node => (
        <div
          key={node.id}
          style={{
            position: 'absolute',
            left: `${node.x}%`,
            top: `${node.y}%`,
            width: `${node.size}px`,
            height: `${node.size}px`,
            borderRadius: '50%',
            background: node.id % 3 === 0 ? '#f9a825' : '#c8a84e',
            boxShadow: `0 0 6px ${node.id % 3 === 0 ? 'rgba(52,211,153,0.3)' : 'rgba(200,168,78,0.3)'}`,
            '--dx': `${node.drift}px`,
            '--dy': `${node.drift * 0.7}px`,
            animation: `drift ${node.duration}s ease-in-out ${node.delay}s infinite, pulse-node ${6 + node.delay}s ease-in-out ${node.delay}s infinite`,
          } as React.CSSProperties}
        />
      ))}
    </div>
  );
}


async function safeJson(response: Response): Promise<any> {
  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch {
    if (response.status >= 500) throw new Error('Server error — please try again');
    throw new Error(text.slice(0, 200) || 'Unexpected response');
  }
}

// "Set Passphrase" is OFF until the re-key fix ships. handleSetPassphrase re-derives the session key and re-stores ONLY the identity key and the post-quantum
// keys; on an identity that is already encrypted at rest the contacts, the recovery vault, the shards, the device mailbox and the owner's own identity document
// stay under the OLD passphrase and stop opening (measured: the whole book disappears, the owner is told nothing, and a vault export then produces no file). This card-menu item is the only UI
// entry point to the dialog and the handler; both stay in place, unreachable, so turning this back on is one line once the re-key is in.
const SET_PASSPHRASE_ENTRY_ENABLED = false;

export function SoverentityFrontend({
  existingIdentity,
  onIdentityUpdate,
  onVaultRestore,
  importNote,
  onImportNoteChange,
  oldBackupNoticeDismissed,
  onOldBackupNoticeDismiss,
  appLockPrefs,
  onAppLockPrefsChange,
  onLockNow,
}: SoverentityFrontendProps) {
  const [identity, setIdentity] = useState(existingIdentity || null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [formData, setFormData] = useState({ name: '', email: '' });
  const [unlockPassphrase, setUnlockPassphrase] = useState('');
  const [unlockConfirm, setUnlockConfirm] = useState('');
  const [unlockError, setUnlockError] = useState('');
  const [gateMode, setGateMode] = useState<GateMode>('choose');
  const [pendingRecovery, setPendingRecovery] = useState<PendingIdentity | null>(null);
  const signup = useRef<{ pending?: PendingIdentity } | null>(null);
  const discardRecovery = useCallback(() => {
    setUnlockPassphrase('');
    setUnlockConfirm('');
    const attempt = signup.current;
    if (!attempt || attempt.pending?.state === 'committing') return;
    if (attempt.pending) getBrowserIdentity().discardIdentity(attempt.pending);
    signup.current = null;
    setPendingRecovery(null);
    setGateMode('forge');
    setLoading(false);
  }, []);
  useEffect(() => watchRecoveryPage(window, discardRecovery), [discardRecovery]);

  // Vault restore state
  const [vaultFile, setVaultFile] = useState<File | null>(null);
  const [vaultHeader, setVaultHeader] = useState<any>(null);
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [soulSeedPhrase, setSoulSeedPhrase] = useState('');
  /** 3a-pure seed recovery: device passphrase the user sets to protect recovered keys at rest. */
  const [seedNewPassphrase, setSeedNewPassphrase] = useState('');
  /** Binary .svrnty only: daily passphrase unlock vs v4 seed-only (lost passphrase). */
  const [restorePath, setRestorePath] = useState<'passphrase' | 'seed'>('passphrase');
  /** After plaintext restore: kept Known vs skipped unbindable rows. Not an error. */
  // Where the note lives. The Identity-tab instance SHOWS the page's note (no copy of its own, so when the page clears it on a lock or an identity change it
  // is gone here too); the gate instance keeps its own, because it has no page-held identity to belong to. Every change is reported to the page, which is
  // what carries a note set at the gate across the swap to the tab instance.
  const [localImportNote, setLocalImportNote] = useState<string | null>(null);
  const plaintextImportNote = onImportNoteChange && existingIdentity ? (importNote ?? null) : localImportNote;
  const setPlaintextImportNote = (note: string | null) => {
    setLocalImportNote(note);
    onImportNoteChange?.(note);
  };
  // The older-backup notice (OldBackupReminder reads the sealed marker and decides). Not now lives in the page when there is one; a mount without a page keeps its own.
  const [localOldBackupDismissed, setLocalOldBackupDismissed] = useState(false);
  const oldBackupDismissed = onOldBackupNoticeDismiss ? (oldBackupNoticeDismissed ?? false) : localOldBackupDismissed;
  const dismissOldBackupNotice = () => {
    setLocalOldBackupDismissed(true);
    onOldBackupNoticeDismiss?.();
  };
  /** Bumped when a new backup has been written, so the notice looks at the marker again. */
  const [backupWrittenTick, setBackupWrittenTick] = useState(0);
  /** After successful seed-only restore — unmissable contacts-honesty interstitial (no CTA). */
  const [seedRestoreInterstitial, setSeedRestoreInterstitial] = useState<{
    identity: any;
    fingerprint: string;
  } | null>(null);

  // PQ migration state (shown after v1 import)
  const [pendingPqMigration, setPendingPqMigration] = useState<{ fingerprint: string; identity: any } | null>(null);
  const [pqMigrating, setPqMigrating] = useState(false);
  const [hasPqKeys, setHasPqKeys] = useState(false);

  // Export dialog state (CUR-4 — auth gate before sensitive export)
  const [showExportDialog, setShowExportDialog] = useState(false);
  const [showKeyExportDialog, setShowKeyExportDialog] = useState(false);
  const [showVaultExportDialog, setShowVaultExportDialog] = useState(false);
  const [pendingExportAuth, setPendingExportAuth] = useState<'contacts' | 'keys' | null>(null);
  const [showFullBackupDialog, setShowFullBackupDialog] = useState(false);
  const [fullBackupPassword, setFullBackupPassword] = useState('');
  const [fullBackupConfirm, setFullBackupConfirm] = useState('');
  const [fullBackupLoading, setFullBackupLoading] = useState(false);

  // CUR-1 — revise contact method + shared-with send (UI)
  const [reviseKind, setReviseKind] = useState<MethodKind | null>(null);
  const [showShareIdentity, setShowShareIdentity] = useState(false);
  const [sharePackage, setSharePackage] = useState('');
  const [shareBusy, setShareBusy] = useState(false);
  const [shareError, setShareError] = useState<string | null>(null);
  const [localMethods, setLocalMethods] = useState<{ signal?: string; site?: string }>({});
  const [ownerBag, setOwnerBag] = useState<OwnerCardBag>(() => emptyOwnerCard());
  const [ownerCardShut, setOwnerCardShut] = useState(false); // the stored card can't be opened here: name and email only, no lens
  const [activeLensId, setActiveLensId] = useState<string | undefined>(undefined);
  const [audience, setAudience] = useState<
    { fingerprint: string; name: string; public_key?: string; pq_kem_public_key?: string; trusted?: boolean; tags?: string[] }[]
  >([]);
  const [fullBackupError, setFullBackupError] = useState<string | null>(null);
  const [showPassphraseDialog, setShowPassphraseDialog] = useState(false);
  const [passphraseFlash, setPassphraseFlash] = useState(false);
  const [backupFlash, setBackupFlash] = useState(false);
  const [vaultOpen, setVaultOpen] = useState(false);
  const [newPassphrase, setNewPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [passphraseError, setPassphraseError] = useState('');
  const [passphraseSuccess, setPassphraseSuccess] = useState(false);
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [restoreLoading, setRestoreLoading] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  /** What a restore that did NOT end on the identity screen did and did not bring back (a key-only file on a fresh device). Not an error. */
  const [restoreOutcome, setRestoreOutcome] = useState<string | null>(null);
  /** A backup that opened but has no password this device can use: the screen asks for a new device password, and nothing has been written yet. */
  const [devicePwPrompt, setDevicePwPrompt] = useState<null | { backup: SovereignBackup; legacyOpened: boolean; hasFilePassword: boolean }>(null);
  const [newDevicePw, setNewDevicePw] = useState('');
  const [newDevicePwConfirm, setNewDevicePwConfirm] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (existingIdentity) {
      setIdentity(existingIdentity);
    }
  }, [existingIdentity]);

  // Check for PQ keys when identity loads
  useEffect(() => {
    const fp = identity?.identity?.fingerprint;
    if (fp) {
      loadPQKeys(fp).then(pq => setHasPqKeys(!!pq)).catch(() => setHasPqKeys(false));
    } else {
      setHasPqKeys(false);
    }
  }, [identity]);

  // Who Revise can offer: the book as it stands, minus anyone a block applies to. Rebuilt each time the dialog opens, because a
  // block happens long after this list was first read. Offering is only a courtesy: the send re-checks the book itself.
  const refreshAudience = useCallback(async () => {
    const fp = identity?.identity?.fingerprint as string | undefined;
    if (!fp) {
      setAudience([]);
      return;
    }
    await getAllContacts(fp).then((rows) => {
      setAudience(
        rows
          .filter(admitContact)
          .map((c) => {
            const peerFp = String(c.fingerprint || '').trim();
            if (!peerFp) return null;
            return {
              fingerprint: peerFp,
              name: c.name || 'Unnamed',
              public_key: c.public_key || undefined,
              pq_kem_public_key: c.pq_kem_public_key || undefined, // HNDL: the recipient's ML-KEM-1024 pubkey
              trusted:
                String(c.trust_level || '').toLowerCase() === 'trusted' ||
                String(c.trust_level || '').toLowerCase() === 'verified' ||
                c.trusted === true,
              tags: (c as { tags?: string[]; metadata?: { tags?: string[] } }).tags
                || (c as { metadata?: { tags?: string[] } }).metadata?.tags
                || [],
            };
          })
          .filter((c): c is NonNullable<typeof c> => c != null)
      );
    }).catch(() => setAudience([]));
  }, [identity]);

  // CUR-1 — audience list for revise dialog
  useEffect(() => {
    const fp = identity?.identity?.fingerprint as string | undefined;
    if (!fp) {
      setAudience([]);
      return;
    }
    void refreshAudience();
  }, [identity, refreshAudience]);

  // CUR-1 — local Signal/Site drafts + the owner card. both are sealed and land after unlock, so this follows the owner-data version.
  const ownerDataV = useOwnerDataVersion();
  useEffect(() => {
    const fp = identity?.identity?.fingerprint as string | undefined;
    if (!fp) {
      setLocalMethods({});
      return;
    }
    void ownerDataV;
    setLocalMethods(loadLocalMethods(fp));
    const opened = openOwnerCard(fp, identity?.identity?.email);
    const bag = opened ?? emptyOwnerCard();
    setOwnerCardShut(opened === null);
    setOwnerBag(bag);
    setActiveLensId((prev) =>
      prev && bag.lenses.some((l) => l.id === prev) ? prev : bag.defaultLensId,
    );
  }, [identity, ownerDataV]);

  const ownerFace = useMemo(
    () =>
      ownerLensFace(ownerBag, activeLensId, {
        displayName: identity?.identity?.name,
      }),
    [ownerBag, activeLensId, identity?.identity?.name],
  );
  const ownerFaceMethods = useMemo(
    () =>
      cardMethodsForFace(ownerBag, ownerFace, {
        email: identity?.identity?.email,
        signal: localMethods.signal,
        site: localMethods.site,
      }),
    [ownerBag, ownerFace, identity?.identity?.email, localMethods],
  );

  const handleSetPassphrase = async () => {
    if (newPassphrase !== confirmPassphrase) {
      setPassphraseError('Passphrases do not match');
      return;
    }
    if (newPassphrase.length < 12) {
      setPassphraseError('Passphrase must be at least 12 characters');
      return;
    }
    try {
      const fp = identity?.identity?.fingerprint;
      if (!fp) { setPassphraseError('No identity found'); return; }
      // Unlock passphrase wraps IndexedDB at rest — NEVER overwrite the PGP key passphrase.
      // Load material first (works for legacy plaintext records), then init session + re-store encrypted.
      const existing = await loadKey(fp);
      if (!existing) { setPassphraseError('No keys found for this identity'); return; }
      const pq = await loadPQKeys(fp);
      // The replay store's rows and salt are sealed under the OLD session key: delete them while it still opens them, so a re-key orphans nothing (a failure after this only restarts replay protection).
      await purgeGateClaims(fp);
      await initSessionKey(newPassphrase);
      await storeKey(fp, existing.privateKey, existing.passphrase);
      if (pq) {
        const { storePQKeys } = await import('@/lib/identity/client-store');
        await storePQKeys(fp, pq);
      }
      setPassphraseSuccess(true);
      setPassphraseError('');
      setTimeout(() => {
        setShowPassphraseDialog(false);
        setPassphraseSuccess(false);
        setNewPassphrase('');
        setConfirmPassphrase('');
        setPassphraseFlash(true);
        setTimeout(() => setPassphraseFlash(false), 1600);
      }, 900);
    } catch { setPassphraseError('Failed to set unlock passphrase'); }
  };

  const handleExportOwnVcf = (lensId: string) => {
    const fp = identity?.identity?.fingerprint || '';
    const face = ownerLensFace(ownerBag, lensId, {
      displayName: identity?.identity?.name,
    });
    const methods = cardMethodsForFace(ownerBag, face, {
      email: identity?.identity?.email,
      signal: localMethods.signal,
      site: localMethods.site,
    });
    const pick = (kind: string) => methods.find((m) => m.kind === kind)?.value;
    const stem = (face.displayName || identity?.identity?.name || 'svrnty')
      .trim()
      .replace(/[^\w.\- ]+/g, '')
      .replace(/\s+/g, '-')
      .slice(0, 40) || 'svrnty';
    const lens = (face.lensName || 'card')
      .trim()
      .replace(/[^\w.\- ]+/g, '')
      .replace(/\s+/g, '-')
      .slice(0, 24) || 'card';
    downloadOwnVCard(
      {
        name: face.displayName || identity?.identity?.name || 'svrnty',
        fingerprint: fp,
        email: pick('email'),
        signal: pick('signal') || pick('phone'),
        site: pick('site'),
      },
      `${stem}-${lens}.vcf`,
    );
  };

  const handleCreateIdentity = async () => {
    // Unlock passphrase is required — keys must be encrypted at rest.
    if (!unlockPassphrase || unlockPassphrase.length < 12) {
      setUnlockError('Unlock passphrase required (min 12 characters)');
      return;
    }
    if (unlockPassphrase !== unlockConfirm) {
      setUnlockError('Passphrases do not match');
      return;
    }
    if (signup.current) return;
    const attempt: { pending?: PendingIdentity } = {};
    signup.current = attempt;
    setUnlockError('');
    setLoading(true);
    setError(null);
    const bi = getBrowserIdentity();
    try {
      const pending = await bi.prepareIdentity(formData);
      if (signup.current !== attempt) return bi.discardIdentity(pending);
      attempt.pending = pending;
      setPendingRecovery(pending);
      setGateMode('recovery-reveal');
    } catch (err) {
      if (signup.current !== attempt) return;
      discardRecovery();
      setError(frontendFailureMessage(err, 'createIdentity'));
    } finally {
      if (signup.current === attempt) setLoading(false);
    }
  };

  const confirmRecoveryReveal = async (typed: TypedWord[]) => {
    if (!pendingRecovery || pendingRecovery.state !== 'pending') return;
    let result;
    try {
      result = await getBrowserIdentity().commitIdentity(pendingRecovery, typed, unlockPassphrase);
    } catch (err) {
      if (err instanceof WordMismatch) return wordMismatchMessage(pendingRecovery.positions);
      discardRecovery();
      setError(err instanceof ActiveIdentityChanged ? SIGNUP_CHANGED : commitFailureMessage(err, pendingRecovery.saved));
      return;
    }
    signup.current = null;
    setPendingRecovery(null);
    setUnlockPassphrase('');
    setUnlockConfirm('');
    setIdentity(result.identity);
    onIdentityUpdate?.(result.identity);
  };

  // Email-verification + OTP handlers removed. There is no server account to
  // verify against, and any email→identity path is a custodian backdoor (email-verify today implies
  // email-recovery tomorrow → whoever controls the inbox controls the identity). Recovery is SOCIAL
  // (Shamir guardians + veto window), never inbox-based; the identity is self-certifying (key possession).

  // --- Vault Restore ---

  const handleFileSelect = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setVaultFile(file);
    setRestoreError(null);
    setRestoreOutcome(null);
    setDevicePwPrompt(null);

    try {
      // JSON-based backups, decided by what the file CONTAINS, not by its name: the app's own key export is named *.svrnty-keys, and a renamed copy of
      // any backup must still open. A binary .svrnty vault does not start with "{", so it still goes to the vault reader below.
      const head = new TextDecoder().decode(new Uint8Array(await file.slice(0, 64).arrayBuffer())).trimStart();
      if (head.startsWith('{') || file.name.endsWith('.json')) {
        const text = await file.text();
        let data: any;
        try { data = JSON.parse(text); } catch { data = null; }

        if (data) {
          const isFullBackupEncrypted = data.type === 'svrnty-full-backup';
          const isKeysOnly = data.type === 'svrnty-keys';
          const isContactsOnly = !!(data.owner_fingerprint && data.contacts && !data.identity);
          const fp = data.identity?.identity?.fingerprint || data.owner_fingerprint || data.fingerprint || data.fingerprint_hint || '';

          let format = 'json-backup';
          if (isFullBackupEncrypted) format = 'json-full-encrypted';
          else if (isKeysOnly) format = 'json-keys-encrypted';

          const displayName = isFullBackupEncrypted
            ? 'Full backup (encrypted — password required)'
            : data.identity?.identity?.name
              || data.identity?.identity?.display_name
              || (isContactsOnly ? `Contacts backup (${data.contacts?.length || 0} contacts)` : '')
              || (isKeysOnly ? 'Key backup (encrypted — password required)' : '')
              || 'Backup';

          setVaultHeader({
            format,
            displayName,
            fingerprintHint: (typeof fp === 'string' ? fp.slice(-8) : '') || '??',
            _jsonData: data,
          });
          setGateMode('restore-verify');
          return;
        }
        // If not valid JSON but .svrnty, fall through to vault binary reader
        if (file.name.endsWith('.json')) {
          setRestoreError('Could not parse JSON file.');
          return;
        }
      }

      // .svrnty vault — read unencrypted header (crypto params + version only; no identity)
      const arrayBuffer = await file.arrayBuffer();
      const { readVaultHeader } = await import('@/lib/sync/vault');
      const header = readVaultHeader(arrayBuffer);
      setVaultHeader(header);
      setRestorePath(header.version === 5 ? 'seed' : 'passphrase'); // a file without keys opens with the words only
      setSoulSeedPhrase('');
      setSeedNewPassphrase('');
      setVaultPassphrase('');
      setGateMode('restore-verify');
    } catch (err) {
      // Picking a file: by code only (restore-errors.ts); no thrower's own text is shown. A header that does not parse is rethrown by readVaultHeader as a coded
      // error; any other error here (a SyntaxError included) is the generic sentence.
      const failure = classifyRestoreFailure(err);
      if (failure.code === 'unknown') console.error('Reading the file failed with an unclassified error:', err);
      setRestoreError(failure.message);
    }
  };

  /** v4 dual-envelope: lost passphrase → extractRecoveryVault + recoverFromSeedPhrase (fleet seam). */
  const handleSeedVaultRestore = async () => {
    if (!vaultFile || vaultHeader?.format !== 'svrnty-vault') return;
    // v3-guard: never offer / run seed-only on pre-v4 (UI + crypto belt).
    if (vaultHeader.version !== 4 && vaultHeader.version !== 5) {
      setRestoreError(
        'This backup was created before passphrase-free recovery. It can be restored only with your passphrase.',
      );
      setRestorePath('passphrase');
      return;
    }
    try {
      setRestoreLoading(true);
      setRestoreError(null);
      if (!soulSeedPhrase.trim()) {
        setRestoreError(vaultHeader.version === 5 ? 'Enter your recovery words.' : 'Enter your recovery code.');
        return;
      }
      // 3a-pure (Blocker-C): recovered keys must be encrypted at rest — require a device passphrase
      // before the (fail-closed) stores run, so there is never a plaintext-at-rest window.
      if (seedNewPassphrase.length < 12) {
        setRestoreError('Set a device passphrase (at least 12 characters) to protect your recovered keys at rest.');
        return;
      }
      const arrayBuffer = await vaultFile.arrayBuffer();
      const { restoreIdentityFromSeedVault } = await import('@/components/recovery/seedVaultRestore');
      const { isMailboxV2Live } = await import('@/lib/sync/mailbox-v2-transport');
      // Copy seat: replace this explicit current behavior when the loss question ships.
      const result = await restoreIdentityFromSeedVault(arrayBuffer, soulSeedPhrase, seedNewPassphrase, 'lost_locked');
      setSoulSeedPhrase('');
      setSeedNewPassphrase('');
      setVaultPassphrase('');
      setRestorePath('passphrase');
      if (result.lists) {
        // A v5 file brought everybody back: the same report as after a restore with a password, not the page that says the contacts aren't here.
        const l = result.lists;
        const note = [verifiedByFileLine(l.verifiedByFile), formatVaultRestoreReport(l.contacts, l.linksInFile, l.links, l.gate, isMailboxV2Live() && l.mailboxRoot !== 'restored' && l.mailboxRoot !== 'kept')].filter(Boolean).join(' ');
        if (note) setPlaintextImportNote(note);
        setIdentity(result.identity);
        onIdentityUpdate?.(result.identity);
        return;
      }
      // Keys are persisted; hold identity out of the main surface until the
      // contacts-honesty interstitial is acknowledged (queue: UNMISSABLE, no CTA).
      setSeedRestoreInterstitial({
        identity: result.identity,
        fingerprint: result.fingerprint,
      });
    } catch (err) {
      if (isRestoreDomainRefusal(err)) {
        setRestoreError(restoreDomainRefusalMessage(err));
        return;
      }
      // #532 C1: the code opened the bundle but its identity record is inconsistent: its own sentence.
      if (isRestoreDurableRefusal(err)) {
        setRestoreError(RESTORE_DURABLE_MESSAGE);
        return;
      }
      // Decided by the thrower's CODE (coded-error.ts), never by its text: a message that merely mentions a hash or a seed phrase is not a wrong recovery
      // code, and no thrower's own text is shown. A wrong code fails closed with no lockout, so the person can try again.
      const failure = classifyRestoreFailure(err);
      if (failure.code === 'unknown') console.error('Seed restore failed with an unclassified error:', err);
      setRestoreError(failure.message);
    } finally {
      setRestoreLoading(false);
    }
  };

  /**
   * Import a backup and finish the restore, or ask for a device password (and stop, nothing written) when none can be used. The file's own password
   * becomes the device password only when it is long enough; a plain backup has none, so it always comes here for one on a fresh device.
   */
  const importBackupAndFinish = async (backup: SovereignBackup, opts: { filePassword?: string; devicePassword?: string; legacyOpened?: boolean }): Promise<boolean> => {
    const { importAllWithPassword } = await import('@/lib/identity/client-store');
    let report;
    try {
      report = await importAllWithPassword(backup, { filePassword: opts.filePassword, devicePassword: opts.devicePassword });
    } catch (err) {
      if ((err as { code?: unknown } | null)?.code === 'needs-device-password') {
        setDevicePwPrompt({ backup, legacyOpened: !!opts.legacyOpened, hasFilePassword: !!opts.filePassword });
        return false;
      }
      // An unclassified failure after the restore began writing: say what the device holds by COMPARING it with its state just before the first write
      // (equal = nothing saved, different = part saved, unreadable = may have been saved). A failure before that point carries no verdict and keeps the generic sentence.
      const writes = restoreWritesOf(err);
      if (writes && !isRestoreDomainRefusal(err) && classifyRestoreFailure(err).code === 'unknown') {
        console.error('Restore stopped:', writes, err);
        throw writes === 'none' ? new RestoreStoppedNothingSaved() : writes === 'some' ? new RestoreStoppedPartway() : new RestoreMayHaveSaved();
      }
      throw err;
    }
    setDevicePwPrompt(null);
    setNewDevicePw('');
    setNewDevicePwConfirm('');
    const parts: string[] = [];
    if (report.kept + report.skipped > 0) parts.push(formatPlaintextImportReport(report));
    parts.push(...contactsReportLines(report));
    if (report.shardsDropped) parts.push(RESTORE_MESSAGES.piecesRecordNotRestored);
    if (report.deviceUnlock === 'file-password') parts.push(RESTORE_MESSAGES.deviceUsesFilePassword);
    if (opts.legacyOpened) parts.push(LEGACY_PASSWORD_METHOD_NOTICE);
    if (parts.length > 0) setPlaintextImportNote(parts.join(' '));

    // PQ migration: check for missing PRIVATE PQ keys (identity may have public PQ keys but backup lacks private).
    // only a pre-canonical (40-hex) identity; fresh PQ keys can never belong to a canonical id, which carries on below (the skip road).
    if (offersPqMigration(backup)) {
      setPendingPqMigration({ fingerprint: backup.identity.identity.fingerprint, identity: backup.identity });
      setGateMode('pq-migrate');
      return true;
    }

    setIdentity(backup.identity);
    onIdentityUpdate?.(backup.identity);
    return true;
  };

  const handleDevicePasswordSubmit = async () => {
    if (!devicePwPrompt) return;
    if (newDevicePw.length < DEVICE_PASSWORD_MIN) { setRestoreError(`Use at least ${DEVICE_PASSWORD_MIN} characters.`); return; }
    if (newDevicePw !== newDevicePwConfirm) { setRestoreError("The two passwords don't match."); return; }
    try {
      setRestoreLoading(true);
      setRestoreError(null);
      await importBackupAndFinish(devicePwPrompt.backup, { devicePassword: newDevicePw, legacyOpened: devicePwPrompt.legacyOpened });
    } catch (err) {
      if (isRestoreDomainRefusal(err)) { setRestoreError(restoreDomainRefusalMessage(err)); }
      else {
        const failure = classifyRestoreFailure(err);
        if (failure.code === 'unknown') console.error('Restore failed with an unclassified error:', err);
        setRestoreError(failure.message);
      }
    } finally {
      setRestoreLoading(false);
    }
  };

  const handleVaultRestore = async () => {
    if (!vaultFile) return;

    try {
      setRestoreLoading(true);
      setRestoreError(null);
      setRestoreOutcome(null);

      // Set when the file was protected with the older password method: the owner is told, after the restore, to export a new copy.
      let legacyOpened = false;
      const withLegacyNotice = (note: string | null) => (legacyOpened ? [note, LEGACY_PASSWORD_METHOD_NOTICE].filter(Boolean).join(' ') : note);

      // JSON backup path (plain, encrypted keys, or encrypted full backup)
      if (vaultHeader?.format === 'json-backup' || vaultHeader?.format === 'json-keys-encrypted' || vaultHeader?.format === 'json-full-encrypted') {
        const data = vaultHeader._jsonData;
        const { storeKey, loadIdentity, setActiveFingerprint, storeIdentity } = await import('@/lib/identity/client-store');

        // Detect format and normalize
        if (data.type === 'svrnty-full-backup') {
          // Encrypted full backup — decrypt first, then import
          if (!vaultPassphrase) {
            setRestoreError('Enter the encryption password you set when exporting this copy.');
            return;
          }
          // The file's own tag picks the derivation: Argon2id, or the older method for a backup already held (read only).
          const opened = await openWithPassword(data, vaultPassphrase);
          legacyOpened = opened.legacy;
          const backup = JSON.parse(new TextDecoder().decode(opened.plaintext));

          // L8: when a KeyVault is present, soul-seed is the second factor.
          if (backup.vault) {
            if (!soulSeedPhrase.trim()) {
              setRestoreError('Enter your soul-seed recovery phrase (second factor).');
              return;
            }
            try {
              const { recoverFromSeedPhrase } = await import('@/lib/crypto/recovery');
              const bundle = await recoverFromSeedPhrase(backup.vault, soulSeedPhrase.trim());
              // Prefer recovering keys from the vault when plaintext keys were omitted (true 2nd factor).
              if (!backup.keys && bundle.classical_private_key && bundle.classical_passphrase) {
                backup.keys = {
                  privateKey: bundle.classical_private_key,
                  passphrase: bundle.classical_passphrase,
                };
              }
              // PQ private material shape is team-owned (serializeKeypairBundle). If the backup
              // omitted pq_keys, flag in recovery README — do not invent a bundle layout here.
              void bundle.pq_signing_secret_key;
              void bundle.pq_kem_secret_key;
            } catch {
              setRestoreError('Soul-seed does not open the recovery vault. Check the phrase and try again.');
              return;
            }
          }

          await importBackupAndFinish(backup, { filePassword: vaultPassphrase, legacyOpened });
        } else if (data.identity?.identity?.fingerprint) {
          // SovereignBackup format (from exportAll) — pass directly
          if (data.vault) {
            if (!soulSeedPhrase.trim()) {
              setRestoreError('Enter your soul-seed recovery phrase (second factor).');
              return;
            }
            try {
              const { recoverFromSeedPhrase } = await import('@/lib/crypto/recovery');
              const bundle = await recoverFromSeedPhrase(data.vault, soulSeedPhrase.trim());
              if (!data.keys && bundle.classical_private_key && bundle.classical_passphrase) {
                data.keys = {
                  privateKey: bundle.classical_private_key,
                  passphrase: bundle.classical_passphrase,
                };
              }
            } catch {
              setRestoreError('Soul-seed does not open the recovery vault. Check the phrase and try again.');
              return;
            }
          }
          await importBackupAndFinish(data, {});
        } else if (data.owner_fingerprint && data.contacts) {
          // SecureExportDialog format — contacts only, no identity.
          // Same Known-only plaintext gate as importAll; unbindable rows skip and are reported.
          const fp = data.owner_fingerprint;
          await assertOlderFileFits(fp);
          const contactsReport = await importPlaintextContacts(fp, data.contacts);
          if (contactsReport.kept + contactsReport.skipped > 0) {
            setPlaintextImportNote(formatPlaintextImportReport(contactsReport));
          }
          await markDeliveryRestored(fp); // task #714 R2a: a restore, the Delivery-receipt choice is unknown here
          await setActiveFingerprint(fp);
          const existingIdentity = await loadIdentity(fp);
          if (existingIdentity) {
            setIdentity(existingIdentity);
            onIdentityUpdate?.(existingIdentity);
          }
        } else if (data.type === 'svrnty-keys' && data.fingerprint) {
          // PrivateKeyExportDialog format — encrypted keys, need passphrase to decrypt
          if (!vaultPassphrase) {
            setRestoreError('This is an encrypted key backup. Enter your password above to decrypt it.');
            return;
          }
          // Decrypt the key data: the file's own tag picks the derivation (Argon2id, or the older method, read only).
          const opened = await openWithPassword(data, vaultPassphrase);
          legacyOpened = opened.legacy;
          const keyData = JSON.parse(new TextDecoder().decode(opened.plaintext));
          // Store key in IndexedDB
          const fp = keyData.fingerprint || data.fingerprint;
          await assertRestoreKeepsOwnerDomain(fp, vaultPassphrase, 'keeps-open-session');
          // Every check of the file and of this device's rows, BEFORE the session key is set up or anything is written. A refusal leaves the device as it was.
          const plan = await checkKeyFileRestore(fp, keyData, vaultPassphrase);
          // 3a-pure (Blocker-C): keys must be encrypted at rest. Establish the session key from the
          // export password the user just entered (unless a session is already open — don't clobber
          // it). storeKey is fail-closed, so this guarantees no plaintext-at-rest window.
          if (!isSessionUnlocked()) {
            await initSessionKey(vaultPassphrase);
          }
          await renewInstall(fp);
          await storeKey(fp, keyData.privateKey, typeof keyData.passphrase === 'string' ? keyData.passphrase : ''); // the same material checkKeyFileRestore verified
          // The file's post-quantum keys, checked above: saved only when this device holds none for this identity (a row already here is never overwritten).
          if (plan.storePQ) await storePQKeys(fp, keyData.pq_keys);
          await markDeliveryRestored(fp); // task #714 R2a: a restore, the Delivery-receipt choice is unknown here
          await setActiveFingerprint(fp);
          const existingIdentity = await loadIdentity(fp);
          if (existingIdentity) {
            setIdentity(existingIdentity);
            onIdentityUpdate?.(existingIdentity);
            if (legacyOpened) setPlaintextImportNote(LEGACY_PASSWORD_METHOD_NOTICE);
          } else {
            // A fresh device: the key is saved but there is no profile to show, so the identity screen (where notes live) never appears. Say what happened here.
            setRestoreOutcome(withLegacyNotice(RESTORE_MESSAGES.keyOnlyRestored));
          }
        } else if (data.fingerprint && (data.public_key || data.identity)) {
          // Raw identity object — wrap and import
          const fp = data.fingerprint;
          const wrappedIdentity = data.identity ? { identity: data } : { identity: { fingerprint: fp, ...data } };
          // Saving an identity record needs this device's session: on a locked device nothing is written, and the person is told to unlock first.
          if (!isSessionUnlocked()) throw new RestoreThrow('import-needs-unlock', 'keyless identity import while locked');
          await assertOlderFileFits(fp, data, wrappedIdentity);
          await assertRestoreKeepsOwnerDomain(fp, '', 'keeps-open-session');
          await renewInstall(fp);
          await storeIdentity(fp, wrappedIdentity);
          await markDeliveryRestored(fp); // task #714 R2a: a restore, the Delivery-receipt choice is unknown here
          await setActiveFingerprint(fp);
          setIdentity(wrappedIdentity);
          onIdentityUpdate?.(wrappedIdentity);
        } else {
          throw new RestoreFormatUnrecognized();
        }
      } else {
        // .svrnty vault path — daily passphrase unlock (v3 + v4)
        if (!vaultPassphrase) return;
        const arrayBuffer = await vaultFile.arrayBuffer();
        const { unpackVault } = await import('@/lib/sync/vault');
        const { contents } = await unpackVault(arrayBuffer, vaultPassphrase);
        // Decryption succeeded → everything in `contents` is now AUTHENTICATED
        // by the passphrase (AES-GCM). The safe word (contents.settings.safeWord)
        // may be shown here as a post-decrypt confirmation — the honest place for
        // the recognition ritual, unforgeable because it required the key. (Pre-
        // passphrase display was removed in v3; a cleartext safe word is fakeable.)

        // PERSIST to IndexedDB so the restored identity survives a reload. Before this,
        // "Open Vault" only hydrated the in-memory React state below and the identity was
        // LOST on the next load — a silent data-safety bug contradicting "restore … on
        // THIS DEVICE / pick up where you left off" (fleet-confirmed
        // launch-blocker). The adapter binds the private key to the fingerprint + inits
        // the session key for at-rest equivalence, mirroring genesis + the recovery-code
        // path (restoreIdentityFromSeedVault). Runs BEFORE setIdentity so a vault that
        // fails its integrity check throws here and never reaches the main surface.
        const { restoreIdentityFromVaultReport } = await import('@/components/recovery/vaultPassphraseRestore');
        // Loaded BEFORE the restore writes anything: if this load failed after it, the owner would read that the restore failed although it is stored.
        const { isMailboxV2Live } = await import('@/lib/sync/mailbox-v2-transport');
        const restored = await restoreIdentityFromVaultReport(contents, vaultPassphrase);
        // A contact the store refused is skipped, not fatal; the owner is told how many and which (same note as the plain-backup import).
        const skippedNote = formatVaultRestoreReport(restored.contacts, restored.linksInFile, restored.links, restored.gate, isMailboxV2Live() && restored.mailboxRoot !== 'restored' && restored.mailboxRoot !== 'kept');
        if (skippedNote) setPlaintextImportNote(skippedNote);

        // An older-format file: leave the owner's reminder to make a new backup (a sealed marker; restored-from-old-backup.ts has the rules, including "only when the restore stored a
        // recovery vault"). The restore above has stored that vault and opened the session key, so the write can seal. It is written BEFORE the identity is set, because setting the identity mounts the Identity tab, whose notice reads the marker once on mount;
        // that tab, not this screen, shows it (this screen is gone by then). A failed write costs only the reminder; the restore stands.
        const marker = markerForRestore(vaultHeader?.version, contents.recovery, new Date());
        if (marker) {
          try {
            const { writeRestoredFromOldBackup } = await import('@/lib/identity/client-store');
            await writeRestoredFromOldBackup(restored.fingerprint, marker);
          } catch (markerErr) {
            console.warn('Could not leave the make-a-new-backup reminder:', markerErr);
          }
        }

        setIdentity(contents.identity);
        onIdentityUpdate?.(contents.identity);
        onVaultRestore?.(contents);
      }
    } catch (err) {
      if (isRestoreDomainRefusal(err)) {
        setRestoreError(restoreDomainRefusalMessage(err));
        return;
      }
      // Decided by the error's type and code, never by its message text (restore-errors.ts): a message that merely mentions a passphrase must not read as
      // "Incorrect encryption password".
      const failure = classifyRestoreFailure(err, { v4Vault: vaultHeader?.format === 'svrnty-vault' && vaultHeader?.version === 4 });
      if (failure.code === 'unknown') console.error('Restore failed with an unclassified error:', err); // the owner sees one generic sentence; the real error is here for diagnosis
      setRestoreError(failure.message);
    } finally {
      setRestoreLoading(false);
    }
  };

  // --- Gate: Seed-restore contacts-honesty interstitial (UNMISSABLE, no CTA) ---
  // Spec DO-SECOND POST-SUCCESS INTERSTITIAL (d892bfa definitive no-CTA).
  if (seedRestoreInterstitial) {
    return (
      <SeedRestoreInterstitial
        fingerprint={seedRestoreInterstitial.fingerprint}
        onContinue={() => {
          const pending = seedRestoreInterstitial;
          setIdentity(pending.identity);
          onIdentityUpdate?.(pending.identity);
          setSeedRestoreInterstitial(null);
          setVaultFile(null);
          setVaultHeader(null);
          setGateMode('choose');
        }}
      />
    );
  }

  // --- Gate: Choose Mode ---
  if (!identity && gateMode === 'choose') {
    return (
      <div style={s.outerWrap}>
        <div style={s.gateOuter}>
          <SacredGeometryBg />
          <div style={s.gatePanel}>
            {/* Hero */}
            <div style={s.hero}>
              <div style={s.shieldIcon}>
                {/* Pointy-top hexagon + key — quiet pre-identity mark */}
                <svg
                  width="120"
                  height="120"
                  viewBox="0 0 100 100"
                  aria-hidden
                  style={{ overflow: 'visible', animation: 'gate-breathe 6s ease-in-out infinite' }}
                >
                  <defs>
                    <linearGradient id="hexGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                      <stop offset="0%" stopColor={SE.accent} stopOpacity="0.7" />
                      <stop offset="100%" stopColor={SE.accent2} stopOpacity="0.35" />
                    </linearGradient>
                  </defs>
                  <style>{`
                    @keyframes gate-breathe {
                      0%, 100% { filter: drop-shadow(0 0 10px rgba(249,168,37,.2)); }
                      50% { filter: drop-shadow(0 0 18px rgba(249,168,37,.4)); }
                    }
                    @keyframes gate-key-pulse {
                      0%, 100% { opacity: 0.88; }
                      50% { opacity: 1; }
                    }
                  `}</style>
                  {/* Pointy-top regular hexagon */}
                  <polygon
                    points="50,8 86,29 86,71 50,92 14,71 14,29"
                    fill="none"
                    stroke="url(#hexGrad)"
                    strokeWidth="1.4"
                    strokeLinejoin="miter"
                  />
                  <polygon
                    points="50,20 76,35 76,65 50,80 24,65 24,35"
                    fill="none"
                    stroke={SE.accent}
                    strokeOpacity="0.28"
                    strokeWidth="0.9"
                  />
                  {/* Key */}
                  <g
                    transform="translate(50,50)"
                    style={{ animation: 'gate-key-pulse 4s ease-in-out infinite' }}
                    stroke={SE.accent}
                    strokeWidth="1.6"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    fill="none"
                  >
                    <circle cx="0" cy="-8" r="7" />
                    <circle cx="0" cy="-8" r="2.5" fill={SE.bg} stroke={SE.accent} />
                    <line x1="0" y1="-1" x2="0" y2="16" />
                    <line x1="0" y1="8" x2="6" y2="8" />
                    <line x1="0" y1="13" x2="4.5" y2="13" />
                  </g>
                </svg>
              </div>
              <h1 style={s.gateTitle}>svrnty</h1>
              <p style={s.gateSub}>
                A card, not an account. Trust starts in the world.
              </p>
            </div>

            {/* Two Doors */}
            <div style={s.doorContainer}>
              <button
                onClick={() => setGateMode('forge')}
                style={s.doorBtn}
                aria-label={`${TRUST_RECIPE_COPY.gateStart}. Generate a new cryptographic identity.`}
                onMouseEnter={e => {
                  const el = e.currentTarget;
                  el.style.borderColor = 'var(--se-border-lit)';
                  el.style.background = 'color-mix(in srgb, var(--se-accent) 12%, transparent)';
                }}
                onMouseLeave={e => {
                  const el = e.currentTarget;
                  el.style.borderColor = 'var(--se-border)';
                  el.style.background = 'var(--se-surface)';
                }}
              >
                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="var(--se-accent)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" style={{ marginBottom: '12px' }}>
                  <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
                </svg>
                <span style={s.doorTitle}>{TRUST_RECIPE_COPY.gateStart}</span>
                <span style={s.doorDesc}>
                  A living address book and social web. You own it. We don&apos;t want your data.
                </span>
              </button>

              <button
                onClick={() => setGateMode('restore')}
                style={s.doorBtn}
                aria-label={`${TRUST_RECIPE_COPY.gateContinue}. Restore your identity from a vault file.`}
                onMouseEnter={e => {
                  const el = e.currentTarget;
                  el.style.borderColor = 'rgba(78, 205, 196, 0.45)';
                  el.style.background = 'rgba(78, 205, 196, 0.08)';
                }}
                onMouseLeave={e => {
                  const el = e.currentTarget;
                  el.style.borderColor = 'var(--se-border)';
                  el.style.background = 'var(--se-surface)';
                }}
              >
                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#4ecdc4" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" style={{ marginBottom: '12px' }}>
                  <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                  <path d="M7 11V7a5 5 0 0 1 10 0v4" />
                </svg>
                <span style={{ ...s.doorTitle, color: '#4ecdc4' }}>Restore from a copy.</span>
                <span style={s.doorDesc}>
                  Open an exported vault or backup file.
                  You&apos;ll need the encryption password you set when you exported it.
                </span>
              </button>
            </div>

            <p style={s.footer}>
              Ed25519 signing · Curve25519 encryption · post-quantum-ready (ML-DSA-87 + ML-KEM-1024).
              <br />Local-first. Sovereign.
            </p>
          </div>
        </div>
      </div>
    );
  }

  // --- Gate: Forge Identity ---
  if (!identity && gateMode === 'forge') {
    return (
      <div style={s.outerWrap}>
        <div style={s.createPanel}>
          {/* Back button */}
          <button onClick={() => { discardRecovery(); setGateMode('choose'); }} style={s.backBtn}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M19 12H5M12 19l-7-7 7-7" />
            </svg>
            Back
          </button>

          {/* Hero */}
          <div style={s.hero}>
            <div style={s.keyIcon}>
              <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#c8a84e" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
              </svg>
            </div>
            <h2 style={s.heroTitle}>{TRUST_RECIPE_COPY.gateStart}</h2>
            <p style={s.heroSub}>
              A card, not an account. Generate a sovereign keypair. Your keys never leave your device.
              Post-quantum-ready encryption. No server can read your messages. No third-party trackers.
            </p>
          </div>

          {error && <div style={s.error}>{error}</div>}

          {/* Form */}
          <div style={s.field}>
            <label style={s.label}>NAME</label>
            <input
              disabled={loading}
              type="text"
              placeholder="Your name"
              value={formData.name}
              onChange={e => setFormData(prev => ({ ...prev, name: e.target.value }))}
              style={s.input}
            />
          </div>

          <div style={s.field}>
            <label style={s.label}>UNLOCK PASSPHRASE (required)</label>
            <input
              disabled={loading}
              type="password"
              placeholder="Encrypts your keys at rest"
              value={unlockPassphrase}
              onChange={e => { setUnlockPassphrase(e.target.value); setUnlockError(''); }}
              style={s.input}
            />
            <input
              disabled={loading}
              type="password"
              placeholder="Confirm passphrase"
              value={unlockConfirm}
              onChange={e => { setUnlockConfirm(e.target.value); setUnlockError(''); }}
              style={{ ...s.input, marginTop: '8px' }}
            />
            <EntropyMeter value={unlockPassphrase} label="Unlock strength" />
            {unlockError && <p style={{ ...s.hint, color: '#ff6b6b' }}>{unlockError}</p>}
            <p style={s.hint}>Required. Protects private keys in this browser. Min 12 chars. This is NOT emailed — write it down. (Recovery code is shown next — a separate second factor.)</p>
          </div>

          <button
            onClick={handleCreateIdentity}
            disabled={loading || !formData.name || unlockPassphrase.length < 12 || unlockPassphrase !== unlockConfirm}
            style={{
              ...s.primaryBtn,
              opacity: loading || !formData.name || unlockPassphrase.length < 12 || unlockPassphrase !== unlockConfirm ? 0.5 : 1,
            }}
          >
            {loading ? (
              <span style={s.btnInner}>
                <Spinner /> Generating keys...
              </span>
            ) : (
              <span style={s.btnInner}>{TRUST_RECIPE_COPY.gateStart}</span>
            )}
          </button>

          <p style={s.footer}>
            Ed25519 signing · Curve25519 encryption · post-quantum-ready (ML-DSA-87 + ML-KEM-1024).
            <br />Your keys. Your data. Your sovereignty.
          </p>
        </div>
      </div>
    );
  }

  // --- Gate: one-time recovery reveal (seed phrase) ---
  if (!identity && gateMode === 'recovery-reveal' && pendingRecovery) {
    return (
      <SoulSeedReveal
        seedPhrase={pendingRecovery.seedPhrase}
        fingerprint={pendingRecovery.fingerprint}
        positions={pendingRecovery.positions}
        onBack={discardRecovery}
        onContinue={confirmRecoveryReveal}
      />
    );
  }

  // --- Gate: Restore Vault (file selection) ---
  if (!identity && gateMode === 'restore') {
    return (
      <div style={s.outerWrap}>
        <div style={s.createPanel}>
          {/* Back button */}
          <button onClick={() => setGateMode('choose')} style={s.backBtn}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M19 12H5M12 19l-7-7 7-7" />
            </svg>
            Back
          </button>

          {/* Hero */}
          <div style={s.hero}>
            <div style={{ ...s.keyIcon, borderColor: 'rgba(78, 205, 196, 0.2)', background: 'rgba(78, 205, 196, 0.08)' }}>
              <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#4ecdc4" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </div>
            <h2 style={s.heroTitle}>Restore from a copy</h2>
            <p style={s.heroSub}>
              Upload a .svrnty vault or .json backup you exported earlier.
              Next you&apos;ll enter the encryption password you chose for that file —
              not an account login password.
            </p>
          </div>

          {restoreError && <div style={s.error}>{restoreError}</div>}

          {/* File Upload */}
          <input
            ref={fileInputRef}
            type="file"
            accept=".svrnty,.svrnty-keys,.json"
            data-testid="restore-file-input"
            onChange={handleFileSelect}
            style={{ display: 'none' }}
          />

          <button
            onClick={() => fileInputRef.current?.click()}
            style={s.uploadBtn}
          >
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
              <polyline points="17 8 12 3 7 8" />
              <line x1="12" y1="3" x2="12" y2="15" />
            </svg>
            <span>Choose file (.svrnty or .json)</span>
          </button>

          {vaultFile && (
            <div style={s.fileInfo}>
              <span style={s.fileName}>{vaultFile.name}</span>
              <span style={s.fileSize}>{(vaultFile.size / 1024).toFixed(1)} KB</span>
            </div>
          )}

          <p style={s.footer}>
            Your vault is encrypted with AES-256-GCM.
            <br />The file never leaves this device unencrypted.
          </p>
        </div>
      </div>
    );
  }

  // --- Gate: Restore Vault (passphrase unlock / v4 seed recovery) ---
  if (!identity && gateMode === 'restore-verify' && vaultHeader) {
    const isBinaryVault = vaultHeader.format === 'svrnty-vault';
    const isV4Vault = isBinaryVault && vaultHeader.version === 4;
    const isV3Vault = isBinaryVault && vaultHeader.version === 3;
    const wordsOnly = isBinaryVault && vaultHeader.version === 5;
    const seedPathActive = isBinaryVault && restorePath === 'seed';

    return (
      <div style={s.outerWrap}>
        <div style={s.createCard}>
          <button
            onClick={() => {
              setGateMode('restore');
              setVaultHeader(null);
              setVaultPassphrase('');
              setSoulSeedPhrase('');
              setRestorePath('passphrase');
              setRestoreError(null);
            }}
            style={s.backBtn}
          >
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M19 12H5M12 19l-7-7 7-7" />
            </svg>
            Back
          </button>

          <div style={s.hero}>
            <div style={{ ...s.keyIcon, borderColor: 'rgba(78, 205, 196, 0.2)', background: 'rgba(78, 205, 196, 0.08)' }}>
              <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#4ecdc4" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </div>
            <h2 style={s.heroTitle}>
              {wordsOnly ? 'Recover with your recovery words' : seedPathActive ? 'Recover with your recovery code' : 'Unlock your exported copy'}
            </h2>
            {seedPathActive ? (
              <p style={s.heroSub}>
                {wordsOnly ? RESTORE_MESSAGES.opensWithWords : 'Enter your recovery code to unlock this backup — it works without your passphrase.'}
              </p>
            ) : (
              <p style={s.heroSub}>
                Enter the encryption password you set when you exported this file.
                This is not a website or account login password.
              </p>
            )}
            {isV4Vault && !seedPathActive && (
              <p style={s.heroSub}>
                Two ways to restore — both need your backup file:
              </p>
            )}
          </div>

          {/* Type recognition only — nothing identity-revealing pre-decrypt. */}
          {isBinaryVault && (
            <div style={s.vaultInfoCard}>
              <div style={s.vaultInfoRow}>
                <span style={s.vaultInfoLabel}>FILE</span>
                <span style={s.vaultInfoValue}>Encrypted svrnty vault · v{vaultHeader.version}</span>
              </div>
              {isV4Vault && !seedPathActive ? (
                <div style={{ ...s.safeWordHint, display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <p style={{ margin: 0 }}>
                    Password + backup file → everything (identity, contacts, and trust).
                  </p>
                  <p style={{ margin: 0 }}>
                    Recovery code + backup file → your identity only (no contacts; reconnect those).
                  </p>
                  <p style={{ margin: '4px 0 0', opacity: 0.85 }}>
                    Alternatives — never both. Password alone opens a v4 backup fully.
                  </p>
                </div>
              ) : wordsOnly ? null : (
                <p style={s.safeWordHint}>
                  {seedPathActive
                    ? 'Your recovery code unlocks the recovery data inside this backup file — but only together with the file itself. The code alone can\'t rebuild you from nothing.'
                    : 'This vault is sealed. Your name, contacts, and safe word appear only after you enter the correct passphrase — so nothing shown here can be forged. Enter your passphrase to open it.'}
                </p>
              )}
            </div>
          )}

          {restoreError && <div style={s.error}>{restoreError}</div>}
          {restoreOutcome && <div role="status" data-testid="restore-outcome" style={s.trustWarning}>{restoreOutcome}</div>}
          {devicePwPrompt && (
            <div data-testid="device-password-prompt" style={s.trustWarning}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, width: '100%' }}>
                <strong>{RESTORE_MESSAGES.chooseDevicePasswordTitle}</strong>
                <span>{devicePwPrompt.hasFilePassword ? RESTORE_MESSAGES.chooseDevicePasswordWeakFile : RESTORE_MESSAGES.chooseDevicePasswordNoFilePassword}</span>
                <input
                  type="password"
                  name="svrnty-new-device-password"
                  autoComplete="new-password"
                  placeholder="New device password"
                  value={newDevicePw}
                  onChange={e => setNewDevicePw(e.target.value)}
                  style={s.input}
                />
                <input
                  type="password"
                  name="svrnty-new-device-password-confirm"
                  autoComplete="new-password"
                  placeholder="Confirm device password"
                  value={newDevicePwConfirm}
                  onChange={e => setNewDevicePwConfirm(e.target.value)}
                  style={s.input}
                />
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    type="button"
                    onClick={handleDevicePasswordSubmit}
                    disabled={restoreLoading || newDevicePw.length < DEVICE_PASSWORD_MIN || newDevicePw !== newDevicePwConfirm}
                    style={s.restoreBtn}
                  >
                    Save to this device
                  </button>
                  <button
                    type="button"
                    onClick={() => { setDevicePwPrompt(null); setNewDevicePw(''); setNewDevicePwConfirm(''); setRestoreOutcome(RESTORE_MESSAGES.nothingSavedYet); }}
                    disabled={restoreLoading}
                    style={s.backBtn}
                  >
                    Back
                  </button>
                </div>
              </div>
            </div>
          )}

          {vaultHeader?.format === 'json-backup' ? (
            <div style={s.trustWarning}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#c8a84e" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ flexShrink: 0, marginTop: '1px' }}>
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                <line x1="12" y1="9" x2="12" y2="13" />
                <line x1="12" y1="17" x2="12.01" y2="17" />
              </svg>
              <div>
                <strong style={{ color: '#c8a84e', fontSize: '12px' }}>JSON backup detected — not encrypted.</strong>
                <p style={{ margin: '4px 0 0', fontSize: '11px', color: '#8a8070', lineHeight: '1.5' }}>
                  This file contains your identity data in plaintext. It will be imported directly into your browser&apos;s local storage.
                </p>
              </div>
            </div>
          ) : (vaultHeader?.format === 'json-keys-encrypted' || vaultHeader?.format === 'json-full-encrypted') ? (
            <div style={s.trustWarning}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#c8a84e" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ flexShrink: 0, marginTop: '1px' }}>
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                <line x1="12" y1="9" x2="12" y2="13" />
                <line x1="12" y1="17" x2="12.01" y2="17" />
              </svg>
              <div>
                <strong style={{ color: '#c8a84e', fontSize: '12px' }}>Encrypted key backup detected.</strong>
                <p style={{ margin: '4px 0 0', fontSize: '11px', color: '#8a8070', lineHeight: '1.5' }}>
                  Enter the encryption password you set when exporting this copy, then your soul-seed if the backup includes a KeyVault. Not your everyday unlock passphrase.
                </p>
              </div>
            </div>
          ) : !seedPathActive ? (
          <div style={s.trustWarning}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#c8a84e" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" style={{ flexShrink: 0, marginTop: '1px' }}>
              <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
              <line x1="12" y1="9" x2="12" y2="13" />
              <line x1="12" y1="17" x2="12.01" y2="17" />
            </svg>
            <div>
              <strong style={{ color: '#c8a84e', fontSize: '12px' }}>Only enter your passphrase on a device you trust.</strong>
              <p style={{ margin: '4px 0 0', fontSize: '11px', color: '#8a8070', lineHeight: '1.5' }}>
                Your passphrase decrypts your private keys, trust network, and contacts.
                Never enter it on a shared, public, or untrusted device.
              </p>
            </div>
          </div>
          ) : null}

          {/* Passphrase — daily path only */}
          {!seedPathActive &&
            (vaultHeader?.format === 'json-keys-encrypted' ||
              vaultHeader?.format === 'json-full-encrypted' ||
              vaultHeader?.format === 'svrnty-vault') && (
            <div style={s.field}>
              <label style={s.label}>EXPORT ENCRYPTION PASSWORD</label>
              <p style={{ margin: '0 0 8px', fontSize: '11px', color: '#8a8070', lineHeight: '1.5' }}>
                The password you chose when you exported this copy. It is not a website login password.
              </p>
              <div style={{ position: 'relative' }}>
                <input
                  type={showPassphrase ? 'text' : 'password'}
                  name="svrnty-export-encryption-password"
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  placeholder="Encryption password from export"
                  value={vaultPassphrase}
                  onChange={e => setVaultPassphrase(e.target.value)}
                  onKeyDown={e => {
                    if (e.key === 'Enter' && vaultPassphrase) handleVaultRestore();
                  }}
                  style={s.input}
                  autoFocus
                />
                <button
                  type="button"
                  onClick={() => setShowPassphrase(!showPassphrase)}
                  style={s.eyeBtn}
                  tabIndex={-1}
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                >
                  {showPassphrase ? (
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#8a8070" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24" />
                      <line x1="1" y1="1" x2="23" y2="23" />
                    </svg>
                  ) : (
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#8a8070" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                      <circle cx="12" cy="12" r="3" />
                    </svg>
                  )}
                </button>
              </div>
              {isV4Vault && (
                <p style={s.hint}>Unlocks the backup file — identity, contacts, and trust.</p>
              )}
            </div>
          )}

          {/* Recovery phrase — JSON KeyVault 2FA, or v4 binary seed-only path */}
          {(seedPathActive ||
            vaultHeader?.format === 'json-keys-encrypted' ||
            vaultHeader?.format === 'json-full-encrypted' ||
            (vaultHeader?.format === 'json-backup' && vaultHeader?._jsonData?.vault)) && (
            <div style={s.field}>
              <label style={{ ...s.label, color: SE.accent }}>
                {wordsOnly ? 'Your recovery words' : seedPathActive ? 'Recovery code' : 'RECOVERY PHRASE'}
              </label>
              <textarea
                placeholder={
                  wordsOnly ? '24 words, separated by spaces' : seedPathActive
                    ? 'Enter your recovery code — 8 groups of 8 characters (64 characters total) that you saved when you created your identity.'
                    : 'Paste the recovery phrase shown at forge (hex groups)'
                }
                value={soulSeedPhrase}
                onChange={e => setSoulSeedPhrase(e.target.value)}
                rows={3}
                style={{ ...s.input, fontFamily: SE.fontMono, fontSize: 12, resize: 'vertical' as const }}
                autoFocus={seedPathActive}
              />
              <p style={s.hint} hidden={wordsOnly}>
                {seedPathActive
                  ? 'Wrong code fails closed — no lockout; try again.'
                  : 'Second factor when the backup includes a KeyVault. Required to open sealed recovery material.'}
              </p>
            </div>
          )}

          {seedPathActive && (
            <div style={s.field}>
              <label style={s.label}>SET A DEVICE PASSPHRASE</label>
              <p style={{ margin: '0 0 8px', fontSize: '11px', color: '#8a8070', lineHeight: '1.5' }}>
                Protects your recovered keys on this device — they are encrypted at rest with this
                passphrase and never written unprotected. You&apos;ll use it to unlock this device from now on.
              </p>
              <input
                type="password"
                name="svrnty-new-device-passphrase"
                autoComplete="new-password"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                placeholder="At least 12 characters"
                value={seedNewPassphrase}
                onChange={e => setSeedNewPassphrase(e.target.value)}
                onKeyDown={e => {
                  if (e.key === 'Enter' && soulSeedPhrase.trim() && seedNewPassphrase.length >= 12) handleSeedVaultRestore();
                }}
                style={s.input}
              />
              <p style={s.hint}>
                {seedNewPassphrase.length > 0 && seedNewPassphrase.length < 12
                  ? 'At least 12 characters.'
                  : 'New device passphrase — keeps your recovered keys encrypted at rest.'}
              </p>
              <p style={s.hint}>
                If your phone was stolen while it was unlocked, restoring here doesn&apos;t lock the thief out. svrnty can&apos;t do that yet.
              </p>
            </div>
          )}

          {vaultHeader?.format === 'json-backup' && !seedPathActive ? (
            <>
              <button
                type="button"
                onClick={handleVaultRestore}
                disabled={
                  restoreLoading ||
                  (!!vaultHeader?._jsonData?.vault && !soulSeedPhrase.trim())
                }
                style={{
                  ...s.restoreBtn,
                  opacity:
                    restoreLoading ||
                    (!!vaultHeader?._jsonData?.vault && !soulSeedPhrase.trim())
                      ? 0.5
                      : 1,
                }}
              >
                {restoreLoading ? (
                  <span style={s.btnInner}>
                    <Spinner /> Restoring...
                  </span>
                ) : (
                  <span style={s.btnInner}>Open Vault</span>
                )}
              </button>
              <p style={s.footer}>
                Your backup will be imported into this browser&apos;s local storage.
              </p>
            </>
          ) : seedPathActive ? (
            <>
              <button
                type="button"
                onClick={handleSeedVaultRestore}
                disabled={restoreLoading || !soulSeedPhrase.trim() || seedNewPassphrase.length < 12}
                style={{
                  ...s.restoreBtn,
                  opacity: restoreLoading || !soulSeedPhrase.trim() || seedNewPassphrase.length < 12 ? 0.5 : 1,
                }}
              >
                {restoreLoading ? (
                  <span style={s.btnInner}>
                    <Spinner /> Recovering...
                  </span>
                ) : (
                  <span style={s.btnInner}>Recover my identity</span>
                )}
              </button>
              {!wordsOnly && <button
                type="button"
                onClick={() => {
                  setRestorePath('passphrase');
                  setSoulSeedPhrase('');
                  setSeedNewPassphrase('');
                  setRestoreError(null);
                }}
                style={{ ...s.backBtn, marginTop: 12, alignSelf: 'center' }}
              >
                I have my passphrase
              </button>}
              <p style={s.footer}>
                Recovery runs locally on this device with the backup file you selected.
                {!wordsOnly && <><br />
                Contacts sealed under the passphrase are not restored on this path.</>}
              </p>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={handleVaultRestore}
                disabled={restoreLoading || !vaultPassphrase}
                style={{
                  ...s.restoreBtn,
                  opacity: restoreLoading || !vaultPassphrase ? 0.5 : 1,
                }}
              >
                {restoreLoading ? (
                  <span style={s.btnInner}>
                    <Spinner /> Decrypting vault...
                  </span>
                ) : (
                  <span style={s.btnInner}>
                    {isBinaryVault ? 'Restore identity' : 'Open Vault'}
                  </span>
                )}
              </button>

              {isV4Vault && (
                <button
                  type="button"
                  onClick={() => {
                    setRestorePath('seed');
                    setVaultPassphrase('');
                    setSeedNewPassphrase('');
                    setRestoreError(null);
                  }}
                  style={{
                    background: 'transparent',
                    border: 'none',
                    color: SE.accent,
                    fontFamily: SE.fontSans,
                    fontSize: 13,
                    cursor: 'pointer',
                    marginTop: 16,
                    textDecoration: 'underline',
                    textUnderlineOffset: 3,
                  }}
                >
                  Lost your passphrase? Recover with your recovery code
                </button>
              )}
              {isV3Vault && (
                <div style={{ ...s.hint, marginTop: 16, textAlign: 'center' }}>
                  <p data-testid="old-backup-pre-restore-hint" style={{ margin: 0 }}>
                    {OLD_BACKUP_PRE_RESTORE_HINT}
                  </p>
                </div>
              )}

              <p style={s.footer}>
                Decryption happens locally in your browser.
                <br />Your passphrase never leaves this device.
              </p>
            </>
          )}
        </div>
      </div>
    );
  }

  // --- Gate: PQ Migration (shown after v1 import) ---
  if (gateMode === 'pq-migrate' && pendingPqMigration) {
    const handlePqUpgrade = async () => {
      // 3a-pure (Blocker-C): storePQKeys is fail-closed. The identity was just restored with a
      // device passphrase (session open), but guard explicitly so a locked session gives a clear
      // message instead of a generic failure — never a plaintext write.
      if (!isSessionUnlocked()) {
        setError('Unlock your identity first, then add post-quantum keys from settings.');
        return;
      }
      setPqMigrating(true);
      try {
        const { generatePQKeypairBundle, serializeKeypairBundle } = await import('@/lib/crypto/pq');
        const { storePQKeys } = await import('@/lib/identity/client-store');
        const pqBundle = generatePQKeypairBundle();
        const serialized = serializeKeypairBundle(pqBundle);
        await storePQKeys(pendingPqMigration.fingerprint, serialized);
        console.log('[svrnty] PQ migration: generated ML-DSA-87 + ML-KEM-1024 for', pendingPqMigration.fingerprint.slice(-8));
        setHasPqKeys(true);
        setIdentity(pendingPqMigration.identity);
        onIdentityUpdate?.(pendingPqMigration.identity);
        setPendingPqMigration(null);
        setGateMode('choose');
      } catch (err) {
        console.error('[svrnty] PQ migration failed:', err);
        setError('PQ key generation failed. You can try again later from settings.');
        setIdentity(pendingPqMigration.identity);
        onIdentityUpdate?.(pendingPqMigration.identity);
        setPendingPqMigration(null);
        setGateMode('choose');
      } finally {
        setPqMigrating(false);
      }
    };

    const handlePqSkip = () => {
      setIdentity(pendingPqMigration.identity);
      onIdentityUpdate?.(pendingPqMigration.identity);
      setPendingPqMigration(null);
      setGateMode('choose');
    };

    return (
      <div style={s.outerWrap}>
        <div style={s.createPanel}>
          <h2 style={s.title}>Identity Restored</h2>
          <p style={{ ...s.subtitle, marginBottom: 16 }}>
            Your backup does not include post-quantum private keys.
          </p>

          <div style={{
            background: 'rgba(255, 200, 50, 0.08)',
            border: '1px solid rgba(255, 200, 50, 0.25)',
            borderRadius: 8,
            padding: 16,
            marginBottom: 20,
            fontSize: 14,
            lineHeight: 1.6,
            color: 'rgba(255,255,255,0.85)',
          }}>
            <strong style={{ color: 'rgba(255, 200, 50, 0.9)' }}>What happened?</strong><br />
            Your identity has post-quantum public keys (ML-DSA-87, ML-KEM-1024), but the
            private keys weren't included in this backup. Without them, post-quantum
            signing and encryption won't work.
            <br /><br />
            <strong>Regenerate:</strong> New PQ keypairs are generated locally in your browser.
            Your Ed25519 identity and fingerprint stay the same. The old PQ public keys
            will be replaced — anyone who cached them will need your updated keys.
            <br /><br />
            <strong>Skip:</strong> Your identity works fine with Ed25519 only.
            You can regenerate PQ keys later from settings.
          </div>

          <button
            onClick={handlePqUpgrade}
            disabled={pqMigrating}
            style={{
              ...s.restoreBtn,
              opacity: pqMigrating ? 0.5 : 1,
              marginBottom: 10,
            }}
          >
            {pqMigrating ? (
              <span style={s.btnInner}><Spinner /> Generating keys...</span>
            ) : (
              <span style={s.btnInner}>Upgrade to Post-Quantum</span>
            )}
          </button>

          <button
            onClick={handlePqSkip}
            disabled={pqMigrating}
            style={{
              ...s.restoreBtn,
              background: 'transparent',
              border: '1px solid rgba(255,255,255,0.15)',
              opacity: pqMigrating ? 0.5 : 1,
            }}
          >
            <span style={s.btnInner}>Skip for now</span>
          </button>

          <p style={s.footer}>
            You can upgrade later from your identity settings.
          </p>
        </div>
      </div>
    );
  }

  // --- Identity View ---
  // A sovereign identity is SELF-CERTIFYING:
  // the vault (device + Argon2id passphrase) and the local keys ARE the identity — the fingerprint
  // binds the key, the key IS the proof, attested by no one. There is no verified/unverified model to
  // be in: the identity is complete by construction. The label claims only what the architecture
  // confers — self-certification (SOVEREIGN), never third-party verification.


  const handleShareIdentityFromCard = async () => {
    if (!identity?.identity?.fingerprint) return;
    setShareBusy(true);
    setShareError(null);
    try {
      const signed = await buildOwnCard(identity);
      if (!signed) throw new ContactInputError('share-no-key');
      setSharePackage(JSON.stringify(signed, null, 2));
      setShowShareIdentity(true);
    } catch (e) {
      setShareError(contactFailureMessage(e, 'share'));
    } finally {
      setShareBusy(false);
    }
  };

  // ── Method-grow: real SEND of a revised contact method to selected contacts. ──
  // Wires the dialog to sendContactUpdate (crypto lives in that module; called from here).
  // The owner signs from the unlocked vault; card_version is the monotonic replay floor — bumped +
  // PERSISTED BEFORE the deposit (crash-safety: a crash after deposit but before persist
  // must never re-use a version, or the next edit stale-rejects and is silently lost). epoch=0 until
  // key-rotation. Recipient poll-loop (ContactManagement) applies + repaints live — this closes it.
  const handleContactMethodSend: ContactMethodSendFn = async (req) => {
    const value = req.value.trim();
    const fp = identity?.identity?.fingerprint as string | undefined;
    if (!fp) return { ok: false, reason: 'error', message: 'No active identity.' };
    if (req.recipientFingerprints.length === 0)
      return { ok: false, reason: 'no-recipients', message: 'Pick at least one person who already has your card.' };

    // Owner signing material — requires the vault unlocked (same gate as sharing a signed card).
    // a refused key answers with its own line, before anything is signed or sent; any other failure still rejects to the dialog's catch.
    // One that can't be checked because the session just locked is this screen's locked answer (row 386).
    const keyRead = await loadKey(fp).then((key) => ({ key, refused: null }), (e) => {
      const refused = keyRefusalLine(e, 'send');
      if (refused === null && !isKeyRecordNotYetCheckable(e)) return Promise.reject(e);
      return { key: null, refused };
    });
    if (keyRead.refused !== null) return { ok: false, reason: 'error', message: keyRead.refused };
    const key = keyRead.key;
    if (!key)
      return { ok: false, reason: 'locked', message: 'Unlock your identity first to send a signed update.' };
    let pqSigningSecretKey: Uint8Array | undefined;
    try {
      const pq = await loadPQKeys(fp);
      // ⚠ This is undefined for every normal identity TODAY (see pq-signing-secret.ts), so updates go out CLASSICAL and receivers apply them.
      // Do NOT make it read the nested PQ key until receivers map pq_sig_public_key (the receiver-mapping change; verifiers first), or every update is dropped.
      pqSigningSecretKey = pqSigningSecretForSend(pq);
    } catch (e) {
      // a refused row is not an unreadable one: never carry on over it
      const refused = keyRefusalLine(e, 'send');
      if (refused !== null) return { ok: false, reason: 'error', message: refused };
      if (isKeyRecordNotYetCheckable(e)) return { ok: false, reason: 'locked', message: 'Unlock your identity first to send a signed update.' };
      // a failed read must not turn a hybrid signature into a classical one: the dialog says the send failed, and a retry can help. Returned, not thrown: this sender has no throw of its own (MR6)
      if (CARD_UPDATES_SIGN_PQ) return { ok: false, reason: 'error', message: frontendFailureMessage(e, 'sendUpdate') };
      /* classical-only today, whatever the PQ half reads: never block the send on it */
    }

    const owner = {
      fingerprint: fp,
      epoch: 0, // no key-rotation yet — recipients hold the card at epoch 0
      privateKeyArmored: key.privateKey,
      passphrase: key.passphrase,
      pqSigningSecretKey,
    };

    // Decided here, from the book as it stands now, not from the list the dialog was opened with. Duplicate rows of one person
    // collapse to ONE canonical recipient before anything is queued or signed. The admission check itself is built from a fresh book read,
    // so a store failure can never become a send.
    let book: Awaited<ReturnType<typeof getAllContacts>> = [];
    let admit: ReturnType<typeof recipientGateFromBook>;
    try {
      admit = recipientGateFromBook(await getAllContacts(fp).then((rows) => { book = rows; return rows; }));
    } catch (e) {
      return { ok: false, reason: 'error', message: frontendFailureMessage(e, 'sendUpdate') };
    }
    const resolved = await resolveOwedAudience(book, req.recipientFingerprints);
    // A person without the key material needed for an encrypted update is not queued and is not counted in {n}: no version is burned for them.
    const partitioned = partitionOwedAudience(resolved, admit);
    const people = partitioned.people;
    // The composer still sees the whole resolved selection, so a no-key or blocked person keeps the skip words today's sender had for them.
    const recipients = resolved.recipients;
    if (people.length === 0) {
      const skipped = partitioned.skipped;
      if (skipped.length === 0) return { ok: false, reason: 'no-recipients', message: 'Pick at least one person who already has your card.' };
      const { message } = contactUpdateSendMessage({ deposited: [], skipped, failed: [] });
      return { ok: false, reason: 'not-delivered', message };
    }
    // The first batch takes the round exclusion BEFORE its durable row becomes visible, then holds it through deposits
    // and settlement. A background round therefore cannot read the new untried people and deposit to them at the same time.
    type LockedSendFailure = Extract<ContactMethodSendResult, { ok: false }>;
    type LockedInitialOutcome =
      | { early: ContactMethodSendResult }
      | { locked: true }
      | LockedSendFailure
      | {
          result: Awaited<ReturnType<typeof sendContactUpdate>>;
          accepted: Set<string>;
          refused: Set<string>;
          dropped: Set<string>;
          settled: { accepted: string[]; refused: string[] };
        };
    const lockedOutcome: LockedInitialOutcome = await withInitialOwedSendLock(fp, async () => {
      // The durable queue is written BEFORE the version is taken and before the first deposits. Accepted people are settled out of it
      // after the relay answers; refused people are already safe if the app crashes or closes in between.
      const prepared = await prepareOwedSend(fp, { method: req.kind, value, people });
      if (prepared.refused === 'uncheckable') return { early: { ok: false as const, reason: 'error', message: 'The list of updates still to send could not be opened here. Nothing was queued.' } };

      // Monotonic card_version — PERSIST-FIRST and inside the same lock the background queue uses. The store raises that one field
      // in one readwrite transaction, so another identity field saved meanwhile cannot be put back.
      const bumpedVersion = await nextCardVersionLocked(fp).then((x) => x, () => null);
      if (!bumpedVersion) return { early: { ok: false as const, reason: 'error', message: frontendFailureMessage(new Error('active identity is not stored'), 'sendUpdate') } };
      const nextVersion = bumpedVersion.version;
      const bumped = bumpedVersion.record;
      setIdentity(bumped);
      onIdentityUpdate?.(bumped); // the parent's copy replaces ours on a remount, so it has to carry the new version too

      try {
        const attemptStamp = openSessionStamp();
        const result = await sendContactUpdate(
          { version: nextVersion, delta: buildMethodDelta(req.kind, value) },
          owner,
          recipients,
          admit,
          sendGate(),
        );
        if (openSessionStamp() !== attemptStamp) return { locked: true as const };
        const accepted = new Set(people.filter((person) => result.deposited.includes(deriveMailboxId(person))));
        const refused = new Set(people.filter((person) => result.failed.some((f) => f.mailbox_id === deriveMailboxId(person))));
        const unanswered = new Set(people.filter((person) => result.failed.some((f) => f.mailbox_id === deriveMailboxId(person) && !isClearRefusal(f.status))));
        const notSent = new Set(people.filter((person) => result.skipped.some((skip) => skip.fingerprint === person)));
        const dropped = new Set(people.filter((person) => result.skipped.some((skip) => skip.fingerprint === person && skip.reason === 'blocked')));
        let settled = { accepted: [] as string[], refused: [] as string[] };
        try {
          settled = await settleInitialOwedSend(fp, { people, method: req.kind, value, accepted, refused, unanswered, notSent, dropped });
        } catch {
          // A row write failure never turns an answered deposit into a screen failure: the row is retried from what is stored.
        }
        return { result, accepted, refused, dropped, settled };
      } catch (e) {
        return { ok: false, reason: 'error', message: frontendFailureMessage(e, 'sendUpdate') } as LockedSendFailure;
      }
    });
    if ('early' in lockedOutcome) return lockedOutcome.early;
    if ('ok' in lockedOutcome) return lockedOutcome;
    if ('locked' in lockedOutcome) {
      // The prepared row is the pre-answer state. A lock or identity change while the deposit was under way means
      // this late answer writes nothing and keeps nothing in memory; the next unlock continues from that row.
      return { ok: false, reason: 'locked', message: 'Unlock your identity to continue sending the update.' };
    }
    const { result, accepted, dropped, settled } = lockedOutcome;
    await recordDirectOwedAnswers(fp, { method: req.kind, value, accepted: new Set(settled.accepted), refused: new Set(settled.refused) }).catch(() => undefined);
    void pumpOwedUpdates(fp, { outcome: (event) => recordOwedOutcome(fp, event) }).catch(() => undefined);
    const deposited = result.deposited.length;
    const skipped = result.skipped.length;
    const failed = result.failed.length;
    // S14: a 'no-pq-kem' skip says "needs a security upgrade", never "no key" (contactUpdateSendMessage).
    const { message: copyMessage } = contactUpdateSendMessage(result);
    const waiting = people.length - dropped.size;
    const message = deposited === 0 && waiting > 0 ? `Not sent yet to ${waiting}. Keep svrnty open to finish.` : copyMessage;
    if (deposited === 0) {
      return { ok: false, reason: 'not-delivered', message };
    }
    const waitingPeople = people.filter((person) => !accepted.has(person) && !dropped.has(person));
    return { ok: true, status: 'sent', deposited, skipped, failed, owedPeople: people, owedAcceptedPeople: [...accepted], owedWaitingPeople: waitingPeople, owedTotal: people.length, owedInitial: waitingPeople.length, owedMethod: req.kind, owedValue: value, message };
  };

  if (!identity) return null;

  return (
    <div style={{ ...s.outerWrap, padding: '4px 0 12px' }}>
      <div style={s.identityPanel}>
        {plaintextImportNote && (
          <div
            role="status"
            data-testid="plaintext-import-note"
            style={{
              background: 'rgba(78, 205, 196, 0.08)',
              border: '1px solid rgba(78, 205, 196, 0.28)',
              borderRadius: 12,
              padding: '14px 16px',
              marginBottom: 16,
              maxWidth: 440,
              width: '100%',
            }}
          >
            <p style={{ margin: 0, color: SE.text, fontSize: 13, lineHeight: 1.5 }}>
              {plaintextImportNote}
            </p>
            <button
              type="button"
              onClick={() => setPlaintextImportNote(null)}
              style={{
                background: 'transparent',
                border: 'none',
                color: SE.dim,
                fontFamily: SE.fontSans,
                fontSize: 12,
                cursor: 'pointer',
                textDecoration: 'underline',
                textUnderlineOffset: 2,
                padding: 0,
                marginTop: 8,
              }}
            >
              Dismiss
            </button>
          </div>
        )}
        <OwedStillPending key={identity.identity.fingerprint} ownerFingerprint={identity.identity.fingerprint} />
        <SovereignIdentityCard
          name={ownerFace.displayName || identity.identity.name}
          fingerprint={identity.identity.fingerprint}
          handle={ownerFace.handle}
          note={ownerFace.note}
          lensName={ownerCardShut ? undefined : ownerFace.lensName}
          closedLine={ownerCardShut ? (mayStartOver(OWNER_CARD_ROW, identity.identity.fingerprint) ? OWNER_DATA_COPY.lensesCantOpenStartOver : OWNER_DATA_COPY.lensesCantOpen) : undefined}
          methods={ownerFaceMethods}
          lenses={ownerBag.lenses.map((l) => ({
            id: l.id,
            name: l.name,
            isDefault: l.id === ownerBag.defaultLensId,
          }))}
          selectedLensId={activeLensId}
          onSelectLens={setActiveLensId}
          onEditLenses={() => setVaultOpen(true)}
          email={identity.identity.email}
          signal={localMethods.signal}
          site={localMethods.site}
          hasPqKeys={!!hasPqKeys}
          onRevise={(kind) => { void refreshAudience().finally(() => setReviseKind(kind)); }}
          onExportVcf={handleExportOwnVcf}
          onShareIdentity={() => { void handleShareIdentityFromCard(); }}
          extraActions={(close) => (
            <>
              <CardMenuItem
                testId="full-backup-open"
                label={backupFlash ? 'Vault downloaded' : 'Full Backup (Encrypted)'}
                onClick={() => {
                  setShowVaultExportDialog(true);
                  close();
                }}
              />
              {/* Keys made from the words and a second secret go into no file; the dialog refuses them too. */}
              {!marksSecret(identity) && (
                <CardMenuItem
                  label="Download Keys"
                  onClick={() => {
                    setPendingExportAuth('keys');
                    close();
                  }}
                />
              )}
              <CardMenuItem
                label="Export Contacts"
                onClick={() => {
                  setPendingExportAuth('contacts');
                  close();
                }}
              />
              {SET_PASSPHRASE_ENTRY_ENABLED && (
                <CardMenuItem
                  label={passphraseFlash ? 'Passphrase set' : 'Set Passphrase'}
                  onClick={() => {
                    setShowPassphraseDialog(true);
                    close();
                  }}
                />
              )}
              <CardMenuItem
                label="Lenses & vault"
                onClick={() => {
                  setVaultOpen(true);
                  close();
                }}
              />
            </>
          )}
        />
        {shareError ? (
          <p style={{ color: 'var(--se-danger)', fontSize: 12, textAlign: 'center' }}>{shareError}</p>
        ) : null}
        {shareBusy ? (
          <p style={{ color: 'var(--se-muted)', fontSize: 12, textAlign: 'center' }}>Preparing share…</p>
        ) : null}
        <ContactShareDialog
          open={showShareIdentity}
          onClose={() => setShowShareIdentity(false)}
          exchangePackage={sharePackage}
          fingerprint={identity.identity.fingerprint}
        />

        <ContactMethodReviseDialog
          open={reviseKind !== null}
          kind={reviseKind ?? 'email'}
          initialValue={
            reviseKind === 'signal'
              ? localMethods.signal || ''
              : reviseKind === 'site'
                ? localMethods.site || ''
                : identity.identity.email || ''
          }
          ownerFingerprint={identity.identity.fingerprint}
          contacts={audience}
          onClose={() => setReviseKind(null)}
          onLocalSave={async (kind, value) => {
            const fp = identity.identity.fingerprint as string;
            if (kind === 'email') {
              const next = await saveOwnerEmail(fp, value, identity, { load: loadIdentity, store: storeIdentity });
              setIdentity(next);
              onIdentityUpdate?.(next);
              return;
            }
            const nextMethods = saveLocalMethods(fp, {
              [kind]: value,
            });
            setLocalMethods(nextMethods);
            setOwnerBag(openOwnerCard(fp, identity.identity.email) ?? emptyOwnerCard());
          }}
          sendFn={handleContactMethodSend}
        />

        {existingIdentity && identity?.identity?.fingerprint ? (
          <OldBackupReminder
            fingerprint={identity.identity.fingerprint}
            dismissed={oldBackupDismissed}
            onDismiss={dismissOldBackupNotice}
            onMakeBackup={() => setShowVaultExportDialog(true)}
            reloadKey={backupWrittenTick}
          />
        ) : null}

        <CardMorePanel
          open={vaultOpen}
          onOpenChange={setVaultOpen}
          label="Lenses & vault"
          testId="identity-vault-toggle"
        >
          <OwnerCardStudio
            fingerprint={identity.identity.fingerprint}
            email={identity.identity.email}
            selectedLensId={activeLensId}
            onSelectedLensIdChange={setActiveLensId}
            onBagChange={setOwnerBag}
            onEmailChange={async (value) => {
              const fp = identity.identity.fingerprint as string;
              const next = await saveOwnerEmail(fp, value, identity, { load: loadIdentity, store: storeIdentity });
              setIdentity(next);
              onIdentityUpdate?.(next);
            }}
          />
          {appLockPrefs && onAppLockPrefsChange && (
            <AppLockSettingsPanel
              prefs={appLockPrefs}
              onChange={onAppLockPrefsChange}
              onLockNow={onLockNow}
            />
          )}
          {identity.identity.fingerprint && (
            <BiometricSettingsPanel
              fingerprint={identity.identity.fingerprint}
              compact
            />
          )}
          <MailNotificationsSettingsPanel />
          {identity?.identity?.fingerprint ? <TrustMapSettings ownerFingerprint={identity.identity.fingerprint} /> : null}
          {identity?.identity?.fingerprint ? <HeldMessagesMount ownerFingerprint={identity.identity.fingerprint} /> : null}
          {identity?.identity?.fingerprint ? <RelayHoldsMount ownerFingerprint={identity.identity.fingerprint} /> : null}
        </CardMorePanel>

        {identity?.identity?.fingerprint ? <DeliverySettings ownerFingerprint={identity.identity.fingerprint} /> : null}
        {identity ? <RelaySettings /> : null}

        {/* Passphrase Dialog */}
        {showPassphraseDialog && (
          <div style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.55)',
            display: 'flex',
            justifyContent: 'center',
            alignItems: 'center',
            zIndex: 50,
          }} onClick={() => setShowPassphraseDialog(false)}>
            <div
              role="dialog"
              aria-label="Set passphrase"
              style={{
              background: SE.surfaceSolid,
              border: `1px solid ${SE.border}`,
              borderRadius: '16px',
              padding: '32px',
              maxWidth: '380px',
              width: '100%',
              margin: '20px',
              boxShadow: 'var(--se-glass-shadow)',
              color: SE.text,
            }} onClick={e => e.stopPropagation()}>
              <h3 style={{
                fontFamily: SE.fontSans,
                fontSize: '1.15rem',
                fontWeight: 500,
                letterSpacing: '-0.02em',
                color: SE.text,
                marginBottom: '20px',
                textAlign: 'center' as const,
              }}>
                {passphraseSuccess ? 'Passphrase Set' : 'Set Passphrase'}
              </h3>
              {passphraseSuccess ? (
                <p style={{ textAlign: 'center' as const, color: SE.accent, fontFamily: SE.fontSans, fontSize: '13px' }}>
                  Your identity is now protected.
                </p>
              ) : (
                <>
                  <input
                    type="password"
                    placeholder="New passphrase"
                    value={newPassphrase}
                    onChange={e => { setNewPassphrase(e.target.value); setPassphraseError(''); }}
                    autoFocus
                    style={{
                      width: '100%',
                      background: SE.inputBg,
                      border: `1px solid ${SE.border}`,
                      borderRadius: '8px',
                      padding: '12px 14px',
                      color: SE.text,
                      fontSize: '14px',
                      fontFamily: SE.fontSans,
                      outline: 'none',
                      marginBottom: '12px',
                      boxSizing: 'border-box' as const,
                    }}
                  />
                  <input
                    type="password"
                    placeholder="Confirm passphrase"
                    value={confirmPassphrase}
                    onChange={e => { setConfirmPassphrase(e.target.value); setPassphraseError(''); }}
                    style={{
                      width: '100%',
                      background: SE.inputBg,
                      border: `1px solid ${SE.border}`,
                      borderRadius: '8px',
                      padding: '12px 14px',
                      color: SE.text,
                      fontSize: '14px',
                      fontFamily: SE.fontSans,
                      outline: 'none',
                      marginBottom: '8px',
                      boxSizing: 'border-box' as const,
                    }}
                  />
                  {passphraseError && (
                    <p style={{ color: SE.danger, fontSize: '12px', fontFamily: SE.fontSans, marginBottom: '8px' }}>{passphraseError}</p>
                  )}
                  <button
                    type="button"
                    className="ember-act"
                    data-flash={passphraseSuccess ? 'ok' : undefined}
                    onClick={handleSetPassphrase}
                    disabled={!newPassphrase || !confirmPassphrase}
                    style={{
                      width: '100%',
                      background: 'color-mix(in srgb, var(--se-accent) 12%, transparent)',
                      border: `1px solid ${SE.borderLit}`,
                      borderRadius: '8px',
                      padding: '12px',
                      color: SE.accent,
                      fontSize: '12px',
                      fontFamily: SE.fontSans,
                      letterSpacing: '1px',
                      cursor: 'pointer',
                      marginTop: '8px',
                    }}
                  >
                    {passphraseSuccess ? 'PASSPHRASE SET' : 'SET PASSPHRASE'}
                  </button>
                </>
              )}
            </div>
          </div>
        )}

        {/* Export Dialogs — CUR-4 auth gate + vault packer */}
        <ExportAuthGate
          open={pendingExportAuth !== null}
          fingerprint={identity?.identity?.fingerprint || ''}
          exportLabel={
            pendingExportAuth === 'keys'
              ? 'your private keys'
              : 'your contacts backup'
          }
          onClose={() => setPendingExportAuth(null)}
          onAuthenticated={() => {
            const kind = pendingExportAuth;
            setPendingExportAuth(null);
            if (kind === 'keys') setShowKeyExportDialog(true);
            if (kind === 'contacts') setShowExportDialog(true);
          }}
          onSessionLocked={() => {
            window.location.reload();
          }}
        />
        <VaultExportDialog
          open={showVaultExportDialog}
          onClose={() => setShowVaultExportDialog(false)}
          fingerprint={identity?.identity?.fingerprint || ''}
          onDownloaded={() => {
            setBackupFlash(true);
            setTimeout(() => setBackupFlash(false), 2000);
            setBackupWrittenTick((n) => n + 1);
          }}
          onSessionLocked={() => {
            window.location.reload();
          }}
        />
        <SecureExportDialog
          open={showExportDialog}
          onClose={() => setShowExportDialog(false)}
          identityFingerprint={identity?.identity?.fingerprint || ''}
        />
        <PrivateKeyExportDialog
          open={showKeyExportDialog}
          onClose={() => setShowKeyExportDialog(false)}
          identityFingerprint={identity?.identity?.fingerprint || ''}
        />
      </div>
    </div>
  );
}

function Spinner() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" style={{ animation: 'spin 1s linear infinite' }}>
      <path d="M21 12a9 9 0 1 1-6.219-8.56" />
      <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
    </svg>
  );
}

// --- Inline styles (constellation aesthetic) ---

const s: Record<string, React.CSSProperties> = {
  outerWrap: {
    display: 'flex',
    justifyContent: 'center',
    padding: '20px 0',
  },
  // --- Gate ---
  gateOuter: {
    position: 'relative' as const,
    maxWidth: '540px',
    width: '100%',
    minHeight: '480px',
  },
  gatePanel: {
    position: 'relative' as const,
    zIndex: 1,
    background: SE.surfaceSolid,
    backdropFilter: 'blur(20px)',
    border: `1px solid ${SE.borderLit}`,
    borderRadius: '16px',
    padding: '48px 40px',
    width: '100%',
    boxShadow: 'var(--se-glass-shadow)',
  },
  gateTitle: {
    fontSize: '1.75rem',
    fontWeight: 500,
    fontFamily: SE.fontSans,
    color: SE.text,
    letterSpacing: '-0.04em',
    textTransform: 'lowercase' as const,
    marginBottom: '10px',
    textShadow: '0 0 40px rgba(249, 168, 37, 0.18)',
  },
  gateSub: {
    fontSize: '0.95rem',
    fontFamily: SE.fontSans,
    fontWeight: 400,
    fontStyle: 'normal' as const,
    color: SE.muted,
    lineHeight: '1.5',
    marginBottom: '0',
  },
  doorContainer: {
    display: 'flex',
    flexDirection: 'column' as const,
    gap: '12px',
    marginBottom: '24px',
  },
  doorBtn: {
    display: 'flex',
    flexDirection: 'column' as const,
    alignItems: 'center',
    padding: '28px 24px',
    background: SE.surface,
    border: `1px solid ${SE.border}`,
    borderRadius: '12px',
    cursor: 'pointer',
    transition: 'all 0.3s ease',
    textAlign: 'center' as const,
  },
  doorTitle: {
    fontSize: '15px',
    fontWeight: 500,
    fontFamily: SE.fontSans,
    color: SE.accent,
    letterSpacing: '-0.02em',
    marginBottom: '8px',
  },
  doorDesc: {
    fontSize: '12px',
    fontFamily: SE.fontSans,
    fontWeight: 400,
    color: 'rgba(201, 162, 113, 0.7)',
    lineHeight: '1.6',
    maxWidth: '280px',
  },
  // --- Shared ---
  createPanel: {
    background: SE.surfaceSolid,
    backdropFilter: 'blur(20px)',
    border: `1px solid ${SE.borderLit}`,
    borderRadius: '16px',
    padding: '40px',
    maxWidth: '460px',
    width: '100%',
    boxShadow: 'var(--se-glass-shadow)',
  },
  backBtn: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
    background: 'none',
    border: 'none',
    color: SE.dim,
    fontSize: '12px',
    cursor: 'pointer',
    padding: '0',
    marginBottom: '20px',
    fontFamily: SE.fontMono,
    letterSpacing: '0.5px',
  },
  hero: {
    textAlign: 'center' as const,
    marginBottom: '32px',
  },
  shieldIcon: {
    width: '120px',
    height: '120px',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    margin: '0 auto 18px',
  },
  keyIcon: {
    width: '72px',
    height: '72px',
    borderRadius: '50%',
    background: 'rgba(200, 168, 78, 0.08)',
    border: '1px solid rgba(200, 168, 78, 0.2)',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    margin: '0 auto 20px',
    boxShadow: '0 0 30px rgba(200, 168, 78, 0.06)',
  },
  heroTitle: {
    fontSize: '1.35rem',
    fontWeight: 500,
    fontFamily: SE.fontSans,
    color: SE.text,
    letterSpacing: '-0.03em',
    marginBottom: '10px',
    textShadow: '0 0 30px rgba(249, 168, 37, 0.12)',
  },
  heroSub: {
    fontSize: '13px',
    fontFamily: SE.fontSans,
    fontWeight: 400,
    color: 'rgba(201, 162, 113, 0.75)',
    lineHeight: '1.7',
    maxWidth: '340px',
    margin: '0 auto',
  },
  field: {
    marginBottom: '20px',
  },
  label: {
    display: 'block',
    fontSize: '10px',
    fontFamily: SE.fontSans,
    color: 'rgba(201, 162, 113, 0.55)',
    letterSpacing: '2px',
    textTransform: 'uppercase' as const,
    marginBottom: '8px',
    fontWeight: 400,
  },
  input: {
    width: '100%',
    background: SE.inputBg,
    border: `1px solid ${SE.border}`,
    borderRadius: '8px',
    padding: '12px 16px',
    color: SE.text,
    fontSize: '14px',
    fontFamily: SE.fontMono,
    outline: 'none',
    transition: 'border-color 0.3s',
    boxSizing: 'border-box' as const,
  },
  hint: {
    fontSize: '11px',
    color: SE.dim,
    marginTop: '6px',
  },
  primaryBtn: {
    width: '100%',
    background: 'rgba(249, 168, 37, 0.12)',
    border: '1px solid rgba(249, 168, 37, 0.35)',
    borderRadius: '8px',
    padding: '14px 20px',
    color: '#f9a825',
    fontSize: '12px',
    fontWeight: 500,
    fontFamily: "'Space Grotesk', system-ui, sans-serif",
    letterSpacing: '2px',
    textTransform: 'uppercase' as const,
    cursor: 'pointer',
    transition: 'all 0.3s',
    marginTop: '8px',
    boxShadow: '0 0 20px rgba(249, 168, 37, 0.06)',
  },
  restoreBtn: {
    width: '100%',
    background: 'rgba(78, 205, 196, 0.12)',
    border: '1px solid rgba(78, 205, 196, 0.35)',
    borderRadius: '8px',
    padding: '14px 20px',
    color: '#4ecdc4',
    fontSize: '13px',
    fontWeight: 600,
    fontFamily: "'JetBrains Mono', monospace",
    letterSpacing: '1px',
    cursor: 'pointer',
    transition: 'all 0.2s',
    marginTop: '8px',
  },
  outlineBtn: {
    width: '100%',
    background: 'transparent',
    border: '1px solid rgba(200, 168, 78, 0.2)',
    borderRadius: '8px',
    padding: '14px 20px',
    color: 'rgba(255,255,255,0.4)',
    fontSize: '12px',
    fontWeight: 400,
    fontFamily: "'Space Grotesk', system-ui, sans-serif",
    letterSpacing: '1px',
    cursor: 'pointer',
    transition: 'all 0.3s',
    marginTop: '8px',
  },
  uploadBtn: {
    width: '100%',
    display: 'flex',
    flexDirection: 'column' as const,
    alignItems: 'center',
    gap: '12px',
    background: 'rgba(10, 10, 15, 0.5)',
    border: '2px dashed rgba(78, 205, 196, 0.2)',
    borderRadius: '12px',
    padding: '32px 20px',
    color: '#4ecdc4',
    fontSize: '13px',
    fontFamily: "'JetBrains Mono', monospace",
    cursor: 'pointer',
    transition: 'all 0.2s',
  },
  fileInfo: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    background: 'rgba(78, 205, 196, 0.06)',
    border: '1px solid rgba(78, 205, 196, 0.15)',
    borderRadius: '8px',
    padding: '12px 16px',
    marginTop: '12px',
  },
  fileName: {
    fontSize: '12px',
    color: '#4ecdc4',
    fontFamily: "'JetBrains Mono', monospace",
  },
  fileSize: {
    fontSize: '11px',
    color: '#6a6558',
  },
  // --- Vault Info Card ---
  vaultInfoCard: {
    background: 'rgba(10, 10, 15, 0.5)',
    border: '1px solid rgba(78, 205, 196, 0.12)',
    borderRadius: '12px',
    padding: '20px',
    marginBottom: '20px',
  },
  vaultInfoRow: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: '8px 0',
    borderBottom: '1px solid rgba(180, 160, 100, 0.06)',
  },
  vaultInfoLabel: {
    fontSize: '9px',
    color: '#6a6558',
    letterSpacing: '1.5px',
    fontWeight: 600,
  },
  vaultInfoValue: {
    fontSize: '13px',
    color: '#e0dcd0',
  },
  safeWordSection: {
    marginTop: '16px',
    padding: '16px',
    background: 'rgba(200, 168, 78, 0.06)',
    border: '1px solid rgba(200, 168, 78, 0.15)',
    borderRadius: '8px',
    textAlign: 'center' as const,
  },
  safeWordValue: {
    fontSize: '20px',
    fontWeight: 600,
    color: '#c8a84e',
    fontFamily: "'JetBrains Mono', monospace",
    letterSpacing: '2px',
    margin: '12px 0 8px',
  },
  safeWordHint: {
    fontSize: '11px',
    color: '#8a8070',
    lineHeight: '1.5',
    margin: 0,
  },
  // --- Trust Warning ---
  trustWarning: {
    display: 'flex',
    gap: '12px',
    background: 'rgba(200, 168, 78, 0.06)',
    border: '1px solid rgba(200, 168, 78, 0.2)',
    borderRadius: '10px',
    padding: '14px 16px',
    marginBottom: '20px',
  },
  // --- Eye toggle ---
  eyeBtn: {
    position: 'absolute' as const,
    right: '12px',
    top: '50%',
    transform: 'translateY(-50%)',
    background: 'none',
    border: 'none',
    cursor: 'pointer',
    padding: '4px',
  },
  btnInner: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '8px',
  },
  footer: {
    fontSize: '9px',
    fontFamily: "'JetBrains Mono', monospace",
    fontWeight: 300,
    color: 'rgba(255,255,255,0.15)',
    textAlign: 'center' as const,
    marginTop: '28px',
    lineHeight: '1.7',
    letterSpacing: '0.5px',
  },
  error: {
    background: 'rgba(154, 90, 90, 0.1)',
    border: '1px solid rgba(154, 90, 90, 0.25)',
    borderRadius: '8px',
    padding: '12px 16px',
    color: '#d47a7a',
    fontSize: '13px',
    marginBottom: '16px',
  },
  // --- Identity view ---
  identityPanel: {
    maxWidth: '520px',
    width: '100%',
    margin: '0 auto',
  },
  idCard: {
    background: 'rgba(10, 14, 12, 0.92)',
    backdropFilter: 'blur(20px)',
    border: '1px solid rgba(249, 168, 37, 0.1)',
    borderRadius: '16px',
    padding: '32px',
    boxShadow: '0 4px 60px rgba(0, 0, 0, 0.5), 0 0 80px rgba(249, 168, 37, 0.03), inset 0 1px 0 rgba(255,255,255,0.03)',
  },
  idHeader: {
    display: 'flex',
    alignItems: 'center',
    gap: '14px',
    marginBottom: '24px',
  },
  statusDot: {
    width: '10px',
    height: '10px',
    borderRadius: '50%',
    flexShrink: 0,
  },
  idName: {
    fontSize: '1.15rem',
    fontWeight: 500,
    fontFamily: SE.fontSans,
    color: SE.text,
    letterSpacing: '-0.02em',
    margin: 0,
  },
  idEmail: {
    fontSize: '12px',
    color: '#8a8070',
    margin: 0,
  },
  statusBadge: {
    marginLeft: 'auto',
    fontSize: '10px',
    fontWeight: 600,
    letterSpacing: '1.5px',
    padding: '4px 10px',
    borderRadius: '4px',
    border: '1px solid',
  },
  fpSection: {
    marginBottom: '20px',
  },
  fpValue: {
    fontFamily: "'JetBrains Mono', monospace",
    fontSize: '11px',
    letterSpacing: '1.5px',
    color: '#a09880',
    background: 'rgba(10, 10, 15, 0.5)',
    border: '1px solid rgba(180, 160, 100, 0.1)',
    borderRadius: '6px',
    padding: '10px 14px',
    wordBreak: 'break-all' as const,
  },
  cryptoTags: {
    display: 'flex',
    flexWrap: 'wrap' as const,
    gap: '6px',
  },
  tag: {
    fontSize: '9px',
    fontWeight: 600,
    letterSpacing: '1px',
    color: '#4ecdc4',
    background: 'rgba(78, 205, 196, 0.08)',
    border: '1px solid rgba(78, 205, 196, 0.15)',
    borderRadius: '4px',
    padding: '3px 8px',
  },
  verifySection: {
    background: 'rgba(15, 15, 25, 0.6)',
    border: '1px solid rgba(180, 160, 100, 0.1)',
    borderRadius: '12px',
    padding: '24px',
    marginTop: '16px',
  },
  sectionTitle: {
    fontSize: '10px',
    fontFamily: "'Space Grotesk', system-ui, sans-serif",
    color: '#f9a825',
    letterSpacing: '3px',
    fontWeight: 500,
    marginBottom: '16px',
  },
  verifyText: {
    fontSize: '13px',
    color: '#8a8070',
    marginBottom: '16px',
    lineHeight: '1.5',
  },
  verifiedBanner: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    background: 'rgba(249, 168, 37, 0.06)',
    border: '1px solid rgba(249, 168, 37, 0.15)',
    borderRadius: '10px',
    padding: '14px 20px',
    marginTop: '16px',
    fontSize: '13px',
    fontFamily: "'Space Grotesk', system-ui, sans-serif",
    color: '#f9a825',
    boxShadow: '0 0 30px rgba(249, 168, 37, 0.04)',
  },
};
