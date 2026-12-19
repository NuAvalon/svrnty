// src/lib/invite/minted-code.ts
// The shape of a link code the relay MINTS (src/lib/relay/grow-store.ts, where the relay mints a code: CODE_LENGTH characters from ALPHABET, unchanged since the first commit). A joiner reply names its code in invite_nonce; text that is not
// of this shape is not a code and never reaches the issued-code lookups (a stranger's "__proto__" is nine characters with underscores: it is not one). minted-code.test.ts pins both constants against the relay's source.

export const MINTED_CODE_ALPHABET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
export const MINTED_CODE_LENGTH = 6;

const SHAPE = new RegExp(`^[${MINTED_CODE_ALPHABET}]{${MINTED_CODE_LENGTH}}$`);

export function isMintedInviteCode(code: unknown): code is string {
  return typeof code === 'string' && SHAPE.test(code);
}
