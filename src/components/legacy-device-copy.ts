// src/components/legacy-device-copy.ts: every line a screen shows about a device whose key record is still the old plaintext form.
// Copy row 377 (377a-j), frozen. None of these says "secure", "safe" or "encrypted" as a claim, implies copies made before are now protected, or names key rotation as a
// user action. The strength rule, its error and the mismatch line are genesis's own (SoverentityFrontend), reused byte for byte (a test pins them equal).

export const LEGACY_DEVICE_COPY = Object.freeze({
  /** 377a the set step's title. */
  setTitle: 'Set a passphrase for this device',
  /** 377b why. True only on 'legacy-only' (the key record is plaintext); a 'mixed' device goes to the existing lock screen instead. */
  setWhy: "Your keys on this device aren't protected by a passphrase yet. Set one to protect them.",
  /** 377c the bound: from now on, not before. */
  setBound: "This protects your keys from now on. It can't reach copies made before, and the old unprotected version can stay in this browser's files for a while.",
  /** 377d fields and button. No skip control. */
  newPlaceholder: 'New passphrase',
  confirmPlaceholder: 'Confirm passphrase',
  setButton: 'Set passphrase',
  /** 377e the joiner: the peer branch and the shard keep, on a legacy-only device. */
  joinerNeedsPassphrase: 'This device needs a passphrase before it can add anyone or keep a piece. Set one first.',
  /** 377e/f/g the button that opens the set step. */
  openSetStep: 'Set a passphrase',
  /** 377f the export gate, legacy-only. */
  exportNeedsPassphrase: 'Set a passphrase for this device before exporting.',
  /** 377g /msg, legacy-only (the keys exist; they are plaintext: "missing the keys" would be false). */
  msgNeedsPassphrase: 'This device needs a passphrase before it can send messages. Set one first.',
  /** 377h the set step finished the key but not every heal: the key is sealed and opens; the next unlock tries the rest. */
  notFinished: "Your passphrase is set. svrnty couldn't finish updating everything on this device; it will try again the next time you unlock.",
  /** 377i-1 the set step refused where a retry can help (a write changed under it, or the read-back did not open): nothing of the owner changed, the session is locked.
   *  377i-2 (the device is not legacy-only any more) has NO line: the screen routes to its existing lock screen, as 'mixed' does at start. */
  setRefused: "Your passphrase wasn't set, and nothing was changed. Try again.",
  /** 379b: the set step's commit landed, then the device could not be put back (LegacyDeviceRefused 'changed-after-seal': another writer's row in its place, a stray
   *  manifest removal that stands, a put-back that lost its compare or threw). The key row now is the step's own (no passphrase opens it; restore of this identity is
   *  refused in this browser by the restore domain guard) or another writer's (its passphrase may open it). It does not say why. Shown ONCE, on the lock view the screen
   *  routes to: the user's one chance to hear it, later lock screens cannot tell. */
  setNotReturned: "The passphrase you just chose didn't take, and svrnty couldn't put this device back the way it was. If a passphrase you know opens this identity now, use it. If none does, it can't be unlocked in this browser; if you have a copy, restore it in another browser.",
  /** 377j the one control after 377h: the app opens, as after success. */
  continueButton: 'Continue',
});

/** Genesis's own rule and lines (SoverentityFrontend handleCreateIdentity), reused: the minimum is the same 12 the store refuses below. */
export const GENESIS_PASSPHRASE_RULE = Object.freeze({
  minLength: 12,
  tooShort: 'Unlock passphrase required (min 12 characters)',
  mismatch: 'Passphrases do not match',
  meterLabel: 'Unlock strength',
});

/** The genesis rule as one pure check: the line to show, or null when the pair may be submitted. */
export function setStepError(passphrase: string, confirm: string): string | null {
  if (!passphrase || passphrase.length < GENESIS_PASSPHRASE_RULE.minLength) return GENESIS_PASSPHRASE_RULE.tooShort;
  if (passphrase !== confirm) return GENESIS_PASSPHRASE_RULE.mismatch;
  return null;
}
