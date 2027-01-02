"use client";

// CUR-4 · L4 vault export UI — Solar Ember.
// Fleet crypto only: createVaultContents + packVault + downloadVault.
// ⛔ Does NOT invent KDF/encrypt — packVault is team-owned (v4 dual-envelope).

import React, { useEffect, useRef, useState } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Download, Eye, EyeOff, RefreshCw, ShieldCheck } from 'lucide-react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { ExportAuthGate } from './ExportAuthGate';
import { vaultExportFailureMessage } from './vault-export-copy';
import { FILE_KEY_REPAIR, KEYLESS_EXPORT, VAULT_EXPORT_NO_FILE_KEY } from './vault-export-copy';
import { FileKeyRepair } from './FileKeyRepair';
import { marksSecret } from '@/lib/identity/keys-from';
import { VAULT_EXPORT_SLOW, VAULT_EXPORT_SLOW_AFTER_MS } from './vault-export-copy';
import { startSlowNotice } from './slow-notice';
import { MIN_PASSPHRASE_LENGTH } from '@/lib/crypto/kdf';
import { PASSPHRASE_LOSS_NOTICE_BACKUP } from '@/lib/identity/passphrase-loss-notice';

// #588 (Flint's SHOULD b; Hypatia's words): shown BEFORE the file is saved, only when a trust key may be held but cannot be read, because then the backup
// silently lacks it. It does not appear when no trust key exists yet (nothing is lost) and it does not block the export.
export const BEACON_KEY_UNREADABLE_NOTICE =
  "This backup doesn't include your trust key, because it couldn't be read on this device. Your contacts are included. "
  + "If you restore from this backup, the trusts you've made would need to be made again.";

// PLACEHOLDER WORDING, pending review: nothing can create the passes this is about yet, so no shipped path reaches it. Shown BEFORE the file is saved, only when the passes other people
// issued to this owner may be held but cannot be read, because then the backup silently lacks them. It does not appear when none are held and it does not block the export.
export const OUTBOUND_PASSES_UNREADABLE_NOTICE =
  "This backup doesn't include the access passes other people gave you, because they couldn't be read on this device. Your contacts are included.";

// Shown BEFORE the file is saved, when one of the link records cannot be read: then none of them goes in (client-store.ts readLinksForVault). It says more than the notice above and replaces it.
export const LINKS_LEFT_OUT_NOTICE =
  "This backup doesn't include your links with other people, because part of them couldn't be read on this device. Your contacts are included. "
  + "If you restore from this file on a new phone, anyone you're linked with will need to link with you again.";

// Shown BEFORE the file is saved, when who waits at the Gate, the saved choices or the open invites cannot be read: then none of the three goes in (client-store.ts readLinksForVault).
export const GATE_LEFT_OUT_NOTICE =
  "This backup doesn't include the people waiting at your Gate or your open invites, because part of them couldn't be read on this device. Your contacts are included. "
  + "If you restore from this file on a new phone, you'll need to invite those people again.";

// Shown BEFORE the file is saved, only when the owner's blocks and removed contacts cannot be put in it (an unreadable record or list, or one too large to carry), because then the backup
// silently lacks them. It does not appear when there is nothing to carry and it does not block the export. The words are the reviewed copy: they name neither cause (it can be either), name
// both lists, and say that a restored device starts private, so nothing here implies exposure.
export const SUPPRESSION_LEFT_OUT_NOTICE =
  "This backup doesn't include your list of blocked and removed people, because it couldn't be added to the file. Your contacts are included. "
  + "If you restore from this backup, you'll need to block or remove those people again; until then, the restored device stays private.";

// Shown BEFORE the file is saved, only when the blocks are carried but one or more old entries in the list could not be: an entry that is not a person id AND is not covered by a contact the
// restore will accept, so nothing on a restored device would block that person. An entry whose contact IS in the backup and WILL restore says nothing (that contact comes back blocked by its own
// flag). It does not block the export, and it never shows beside the left-out notice: when the whole list is left out that notice is the true one, and the two would contradict each other.
// The words are the reviewed copy (n = 1 and n >= 2). They give no cause on purpose: the entry may have no contact at all, or a contact that will not restore, and the restore screen names the latter.
export function refusedBlocksNotice(n: number): string {
  return (n === 1 ? "One block couldn't be added to this backup. " : `${n} blocks couldn't be added to this backup. `)
    + (n === 1 ? "If you restore from this backup, that person won't be blocked on the restored device; " : "If you restore from this backup, those people won't be blocked on the restored device; ")
    + "if they contact you again, you can block them then.";
}

export interface VaultExportDialogProps {
  open: boolean;
  onClose: () => void;
  fingerprint: string;
  /** Bounce to lock screen if auth gate locks the session. */
  onSessionLocked?: () => void;
  /** After the file starts downloading — parent can flash the trigger. */
  onDownloaded?: () => void;
}

type Step = 'auth' | 'unread' | 'passphrase' | 'done'; // unread: this identity's kind couldn't be told, so nothing is asked and no file is made

export function VaultExportDialog({
  open,
  onClose,
  fingerprint,
  onSessionLocked,
  onDownloaded,
}: VaultExportDialogProps) {
  const [step, setStep] = useState<Step>('auth');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [show, setShow] = useState(false);
  const [loading, setLoading] = useState(false);
  const [slow, setSlow] = useState(false); // the "still encrypting" line: only when the work is still running a few seconds in
  const [error, setError] = useState<string | null>(null);
  const [beaconUnreadable, setBeaconUnreadable] = useState(false);
  const [outboundUnreadable, setOutboundUnreadable] = useState(false);
  const [linksLeftOut, setLinksLeftOut] = useState(false);
  const [gateLeftOut, setGateLeftOut] = useState(false);
  const [suppressionLeftOut, setSuppressionLeftOut] = useState(false);
  const [refusedBlocks, setRefusedBlocks] = useState(0);
  const round = useRef(0); // one for each time the dialog was closed
  const work = useRef<AbortController | null>(null); // the backup being made: closing the dialog ends it
  const [keyless, setKeyless] = useState(false); // the file of this identity holds no key: other lines are true for it

  const [repaired, setRepaired] = useState(false); // the key that locks the backups was missing here, and the words have just made it again
  const match = password === confirm;
  const strongEnough = password.length >= MIN_PASSPHRASE_LENGTH;

  const reset = () => {
    round.current++;
    work.current?.abort();
    work.current = null;
    setStep('auth');
    setPassword('');
    setConfirm('');
    setShow(false);
    setLoading(false);
    setSlow(false);
    setError(null);
    setBeaconUnreadable(false);
    setOutboundUnreadable(false);
    setLinksLeftOut(false);
    setGateLeftOut(false);
    setKeyless(false);
    setRepaired(false);
    setSuppressionLeftOut(false);
    setRefusedBlocks(0);
  };

  const showFailure = (err: unknown) => {
    setError(vaultExportFailureMessage(err));
  };

  // The kind is known before the next step shows, so nobody reads a line that isn't true for them. A read that fails, or finds no usable identity, is never taken
  // for "the file holds keys": the next step doesn't come, and the next opening reads again.
  const toPassphrase = async () => {
    const mine = round.current;
    let kind = false;
    let failure: unknown = null;
    try {
      const identity = await (await import('@/lib/identity/client-store')).loadIdentity(fingerprint);
      if (!identity) throw new Error('No usable identity record to back up');
      kind = marksSecret(identity);
    } catch (err) {
      failure = err;
    }
    if (round.current !== mine) return; // closed meanwhile: the next opening asks for the unlock passphrase again
    if (failure !== null) {
      showFailure(failure);
      setStep('unread');
      return;
    }
    setKeyless(kind);
    setStep('passphrase');
  };

  const handleClose = () => {
    reset();
    onClose();
  };

  // Look once the passphrase step is showing (the file is not saved until Export is pressed). A failed look is doubt, so it shows the notice.
  useEffect(() => {
    if (step !== 'passphrase' || !fingerprint) return;
    let cancelled = false;
    import('@/lib/identity/client-store')
      .then((m) => m.readBeaconKeyRecord(fingerprint))
      .then((r) => { if (!cancelled) setBeaconUnreadable(r.state === 'unreadable'); })
      .catch(() => { if (!cancelled) setBeaconUnreadable(true); });
    return () => { cancelled = true; };
  }, [step, fingerprint]);

  // The same look for the passes other people issued to this owner: a failed look is doubt, so it shows the notice; "none held" does not.
  useEffect(() => {
    if (step !== 'passphrase' || !fingerprint) return;
    let cancelled = false;
    import('@/lib/identity/client-store')
      .then(async (m) => [await m.readOutboundGatePasses(fingerprint), await m.readLinksForVault(fingerprint)] as const)
      .then(([r, l]) => { if (cancelled) return; setOutboundUnreadable(r.state === 'unreadable'); setLinksLeftOut(l.links_left_out === true); setGateLeftOut(l.gate_left_out === true); })
      .catch(() => { if (!cancelled) { setLinksLeftOut(true); setGateLeftOut(true); } });
    return () => { cancelled = true; };
  }, [step, fingerprint]);

  // The same look for the blocks: a failed look is doubt, so it shows the notice; "nothing to carry" does not.
  useEffect(() => {
    if (step !== 'passphrase' || !fingerprint) return;
    let cancelled = false;
    import('@/lib/identity/client-store')
      // The same repair the export runs, so the notice describes the record the export will actually read. Its outcome does not change the notice (a failed look is doubt).
      .then(async (m) => { await m.repairSuppressionRecord(fingerprint).catch(() => undefined); return Promise.all([m.readSuppressionCarryStatus(fingerprint), m.readRefusedBlockCount(fingerprint)]); })
      .then(([r, refused]) => { if (!cancelled) { setSuppressionLeftOut(r === 'left-out'); setRefusedBlocks(r === 'carried' ? refused : 0); } })
      .catch(() => { if (!cancelled) setSuppressionLeftOut(true); });
    return () => { cancelled = true; };
  }, [step, fingerprint]);

  const handleExport = async () => {
    if (!fingerprint || !strongEnough || !match) return;
    // Cancel is Cancel: from here on, whatever this backup still does after a wait asks first whether its window is still the one that started it.
    const mine = round.current;
    const here = () => round.current === mine;
    const ctl = new AbortController();
    work.current = ctl;
    setLoading(true);
    setError(null);
    setRepaired(false);
    const stopSlow = startSlowNotice((on) => { if (here()) setSlow(on); }, VAULT_EXPORT_SLOW_AFTER_MS);
    let lockParts: Awaited<ReturnType<typeof import('@/lib/identity/client-store').readFileLockParts>> = null;
    try {
      const { exportAll, readVaultBook, loadPQKeys, getBeaconKeyRecord, readLinksForVault, exportSuppressionCarry, repairSuppressionOrRefuse, readFileLockParts } = await import(
        '@/lib/identity/client-store'
      );
      // A blocked contact missing from the suppression record is added BEFORE the sealed export reads it. If that repair itself fails the export REFUSES: a backup that silently
      // lacks a block is worse than no backup. (An unreadable or absent record is not an error here: the existing left-out notice already covers it.)
      await repairSuppressionOrRefuse(fingerprint);
      // For an identity whose keys need the second secret: the envelope and the key that lock a file without keys. Else null, and the file is as before.
      lockParts = await readFileLockParts(fingerprint);
      const backup = await exportAll(fingerprint, !lockParts, 'defer-book');
      const { contacts, identityMembers } = await readVaultBook(fingerprint);
      backup.contacts = contacts;
      // The owner's suppression record and removed list go ONLY in this password-sealed vault (never in exportAll's plaintext output); left out when it cannot be read whole.
      const suppression = await exportSuppressionCarry(fingerprint);
      const pqKeys = lockParts ? null : await loadPQKeys(fingerprint);

      // #588: carry the beacon key record when the identity has one (none exists until trust is first needed, so today this adds nothing).
      const beaconKey = lockParts ? null : await getBeaconKeyRecord(fingerprint);
      // The passes other people issued to this owner ride this passphrase-sealed vault only (never exportAll). An unreadable list is left out and the notice above says so; none held adds nothing.
      // The links (passes both ways, pair keys, second sets) and the mailbox root are read as of one moment; if one cannot be read, none of them goes in. Who waits at the Gate comes with them, as one member of its own.
      const linkMembers = await readLinksForVault(fingerprint);
      const vaultKeys = {
        classical: backup.keys || { privateKey: '', passphrase: '' },
        pq: pqKeys || null,
        ...(beaconKey ? { beacon: beaconKey } : {}),
        ...linkMembers,
        ...identityMembers,
      };

      // Same loose graph shape ContactManagement already packs — fleet packVault
      // reads identity/keys/recovery; graph edges are carried for restore fidelity.
      const trustGraph = {
        edges: backup.contacts.map((c: any) => ({
          source: fingerprint,
          target: c.fingerprint,
          trust_level: c.trust_level || 'unverified',
          added_at: c.added_at,
          metadata: {
            name: c.name,
            email: c.email,
            public_key: c.public_key,
            ...c.metadata,
          },
        })),
        contacts: backup.contacts,
        // task #714 R2a: the global delivery-receipt default rides the vault so a restore keeps it (absent when it could not be read).
        delivery_receipts_default: backup.delivery_receipts_default,
        ...(suppression ? { suppression } : {}),
      };

      const { createVaultContents, packVault, downloadVault } = await import(
        '@/lib/sync/vault'
      );
      const contents = createVaultContents(
        backup.identity,
        vaultKeys,
        trustGraph as any,
        { safeWord: '' },
        backup.vault || null, // the one exportAll read and judged: no second read
      );
      const { v5Body } = await import('@/lib/sync/vault-v5-body');
      const { packV5 } = await import('@/lib/sync/vault-v5');
      const packed = lockParts
        ? await packV5(v5Body(contents), lockParts.envelope, password, lockParts.fileKey, ctl.signal)
        : await packVault(contents, password, ctl.signal);
      if (!here()) return; // the last look, with no wait between it and the file
      downloadVault(packed);
      // A new sealed vault backup has just been written, so the "restored from an older backup" reminder is done. This is the ONE place that clears it (restored-from-old-backup.ts):
      // not a button, not the plaintext or legacy export paths. Before onDownloaded, so the screen that looks again finds it gone. A failed clear leaves the reminder, which is shown again.
      try {
        const { clearRestoredFromOldBackup } = await import('@/lib/identity/client-store');
        await clearRestoredFromOldBackup(fingerprint);
      } catch { /* the backup is made; a reminder that stays is shown again, never lost */ }
      if (here()) setStep('done');
      onDownloaded?.(); // the file is written, whether or not the window is still open
    } catch (err) {
      if (here()) showFailure(err); // closed: nobody is waiting for an answer, and a cancelled backup is no failure
    } finally {
      lockParts?.fileKey.fill(0); // always, whatever the window does
      stopSlow();
      if (here()) { work.current = null; setLoading(false); } // a window opened since shows its own work
    }
  };

  if (!open) return null;

  // Step 1 — export-behind-auth
  if (step === 'auth') {
    return (
      <ExportAuthGate
        open={open}
        fingerprint={fingerprint}
        exportLabel="your full identity vault (.svrnty)"
        onClose={handleClose}
        onAuthenticated={() => void toPassphrase()}
        onSessionLocked={onSessionLocked}
      />
    );
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) handleClose();
      }}
    >
      <DialogContent
        className="sm:max-w-md"
        style={{
          background: E.surfaceSolid,
          color: E.text,
          border: `1px solid ${E.border}`,
          fontFamily: E.fontSans,
        }}
        data-testid="vault-export-dialog"
      >
        <DialogHeader>
          <DialogTitle style={{ color: E.text, fontFamily: E.fontSans }}>
            {step === 'done' ? 'Vault downloaded' : 'Encrypt your vault'}
          </DialogTitle>
          <DialogDescription style={{ color: E.muted }}>
            {step === 'done'
              ? keyless ? KEYLESS_EXPORT.after : 'Store the .svrnty file somewhere safe. Restore needs this encryption password (or your recovery code for password-free recovery on v4).'
              : step === 'unread' ? null : keyless ? KEYLESS_EXPORT.before : 'Choose an encryption password (12+ characters). This protects keys, contacts, and trust — remember it for restore. It is not your recovery code.'}
          </DialogDescription>
          <p data-testid="passphrase-loss-notice-backup" style={{ color: E.dim, fontSize: 12, lineHeight: 1.5, margin: '8px 0 0' }}>
            {PASSPHRASE_LOSS_NOTICE_BACKUP}
          </p>
        </DialogHeader>

        {error && (
          <Alert variant="destructive">
            <AlertTitle>Export failed</AlertTitle>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {error === VAULT_EXPORT_NO_FILE_KEY && fingerprint && (
          <FileKeyRepair fingerprint={fingerprint} onRepaired={() => { setError(null); setRepaired(true); }} />
        )}
        {repaired && <p role="status" className="text-sm" data-testid="file-key-repaired">{FILE_KEY_REPAIR.done}</p>}

        {step === 'passphrase' && (
          <div className="space-y-4 py-2">
            {beaconUnreadable && (
              <Alert data-testid="beacon-key-unreadable-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {BEACON_KEY_UNREADABLE_NOTICE}
                </AlertDescription>
              </Alert>
            )}
            {linksLeftOut && (
              <Alert data-testid="links-left-out-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {LINKS_LEFT_OUT_NOTICE}
                </AlertDescription>
              </Alert>
            )}
            {gateLeftOut && (
              <Alert data-testid="gate-left-out-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {GATE_LEFT_OUT_NOTICE}
                </AlertDescription>
              </Alert>
            )}
            {outboundUnreadable && !linksLeftOut && (
              <Alert data-testid="outbound-passes-unreadable-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {OUTBOUND_PASSES_UNREADABLE_NOTICE}
                </AlertDescription>
              </Alert>
            )}
            {suppressionLeftOut && (
              <Alert data-testid="suppression-left-out-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {SUPPRESSION_LEFT_OUT_NOTICE}
                </AlertDescription>
              </Alert>
            )}
            {refusedBlocks > 0 && (
              <Alert data-testid="refused-blocks-notice" style={{ borderColor: E.borderLit }}>
                <AlertDescription className="text-sm" style={{ color: E.text }}>
                  {refusedBlocksNotice(refusedBlocks)}
                </AlertDescription>
              </Alert>
            )}
            <Alert
              style={{
                background: 'color-mix(in srgb, var(--se-accent) 10%, var(--se-surface-solid))',
                borderColor: E.borderLit,
              }}
            >
              <ShieldCheck className="h-4 w-4" style={{ color: E.accent }} />
              <AlertDescription className="text-sm" style={{ color: E.text }}>
                {keyless ? KEYLESS_EXPORT.sealed : <>
                  Encryption uses the fleet vault packer (Argon2id · AES-256-GCM · v4).
                  Without this encryption password, the daily body of the file cannot open.
                </>}
              </AlertDescription>
            </Alert>

            <div className="space-y-2">
              <Label htmlFor="vault-export-pass" style={{ color: E.muted }}>
                Encryption password (min {MIN_PASSPHRASE_LENGTH})
              </Label>
              <div className="flex gap-2">
                <Input
                  id="vault-export-pass"
                  type={show ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={`At least ${MIN_PASSPHRASE_LENGTH} characters`}
                  autoFocus
                  data-testid="vault-export-passphrase"
                  style={{
                    background: E.inputBg,
                    borderColor: E.border,
                    color: E.text,
                  }}
                />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setShow(!show)}
                  aria-label={show ? 'Hide' : 'Show'}
                >
                  {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </Button>
              </div>
            </div>

            <div className="space-y-2">
              <Label htmlFor="vault-export-confirm" style={{ color: E.muted }}>
                Confirm encryption password
              </Label>
              <Input
                id="vault-export-confirm"
                type={show ? 'text' : 'password'}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Confirm encryption password"
                data-testid="vault-export-confirm"
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && strongEnough && match) void handleExport();
                }}
                style={{
                  background: E.inputBg,
                  borderColor: E.border,
                  color: E.text,
                }}
              />
              {confirm && !match && (
                <p className="text-xs" style={{ color: E.danger }}>
                  Passwords do not match
                </p>
              )}
            </div>
          </div>
        )}

        {step === 'done' && (
          <Alert
            style={{
              background: 'color-mix(in srgb, var(--se-ok) 12%, var(--se-surface-solid))',
              borderColor: E.border,
            }}
          >
            <Download className="h-4 w-4" style={{ color: E.ok }} />
            <AlertDescription style={{ color: E.text }}>
              {keyless ? KEYLESS_EXPORT.done : <>
                Your encrypted vault downloaded. Remember this encryption password —
                and keep your recovery code somewhere you&apos;ll still have if you lose it.
              </>}
            </AlertDescription>
          </Alert>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={handleClose}>
            {step === 'done' ? 'Close' : 'Cancel'}
          </Button>
          {step === 'passphrase' && (
            <Button
              id="fullBackupBtn"
              className="ember-act"
              data-flash={loading ? 'busy' : undefined}
              data-testid="vault-export-download"
              onClick={() => void handleExport()}
              disabled={loading || !strongEnough || !match}
              style={{
                background: 'color-mix(in srgb, var(--se-accent) 18%, transparent)',
                color: E.accent,
                border: `1px solid ${E.borderLit}`,
                opacity: loading || !strongEnough || !match ? 0.5 : 1,
                fontFamily: E.fontSans,
              }}
            >
              {loading ? (
                <>
                  <RefreshCw className="h-4 w-4 mr-2 animate-spin" />
                  Encrypting…
                </>
              ) : (
                <>
                  <Download className="h-4 w-4 mr-2" />
                  Download encrypted vault
                </>
              )}
            </Button>
          )}
        </DialogFooter>
        <p data-testid="vault-export-slow" aria-live="polite" className="text-sm" style={{ margin: 0, padding: slow ? '0 24px 16px' : 0, fontFamily: E.fontSans }}>
          {slow ? VAULT_EXPORT_SLOW : ''}
        </p>
      </DialogContent>
    </Dialog>
  );
}
