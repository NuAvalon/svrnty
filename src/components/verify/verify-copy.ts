// Guided-verify chrome strings. Recipe lines stay verbatim from TRUST_RECIPE_COPY.
// The mismatch line interpolates only a bounded owner-local name — never scan text.

const CONTROL_AND_BIDI =
  /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g;

const NAME_MAX = 64;

export function boundVerifyName(raw: string | null | undefined): string {
  const nfc = String(raw ?? '').normalize('NFC');
  const stripped = nfc.replace(CONTROL_AND_BIDI, '').trim();
  if (!stripped) return '';
  return stripped.length > NAME_MAX ? stripped.slice(0, NAME_MAX) : stripped;
}

// The Verify entry on a contact card and the one line the sheet shows when it was opened by tapping Trust.
export const VERIFY_ENTRY_COPY = {
  verify: 'Verify',
  verified: 'Verified',
  beforeTrust: 'Before you Trust them, make sure this key is theirs.',
} as const;

export const VERIFY_SHEET_COPY = {
  title: 'Verify',
  scanTheirQr: 'Scan their QR',
  scanAgain: 'Scan again',
  checkedWithThem: "I've checked this code with them, and it's them.",
  confirmOther: 'Confirm',
  notYet: 'Not yet',
  close: 'Close',
  keysChanged: (name: string) =>
    `${name}'s keys changed while you were comparing, so nothing was marked Verified. Compare the new number.`,
  mismatch: (name: string) => {
    const n = boundVerifyName(name);
    return n
      ? `this isn't the key you have for ${n} — do not verify`
      : "this isn't the key you have — do not verify";
  },
} as const;
