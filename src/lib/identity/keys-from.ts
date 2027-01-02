// src/lib/identity/keys-from.ts
// The mark on an identity row that says what its keys are made from: the recovery words alone (no mark), or the words and the secret S in the
// recovery envelope ('words+secret'). It is no secret, but it goes on no card and to no server. It lets a phone notice that a backup without the
// envelope would have no way back by the words.

export const WORDS_AND_SECRET = 'words+secret';
export type KeysFrom = 'words' | typeof WORDS_AND_SECRET;

type Marked = { keys_from?: unknown; identity?: unknown } | null | undefined;
const nested = (data: Marked): { keys_from?: unknown } | undefined =>
  data?.identity !== null && typeof data?.identity === 'object' ? (data.identity as { keys_from?: unknown }) : undefined;

/**
 * Does this identity data carry the mark? Any value counts, also one we don't know: the careful side. A raw identity file is wrapped one level
 * down when it is imported (SoverentityFrontend), so the mark is looked for there too.
 */
export function marksSecret(data: Marked): boolean {
  return data?.keys_from !== undefined || nested(data)?.keys_from !== undefined;
}

/**
 * Are this identity's keys made from its recovery words, alone or with the second secret? The one place that asks for the older mark: a file may
 * have lost it, and the newer one says the same. Such an identity never has recovery pieces, and no mailbox root but the one its words make.
 */
export function madeFromWords(data: object | null | undefined): boolean {
  return Boolean((data as { seed_derived?: unknown } | null | undefined)?.seed_derived) || marksSecret(data as Marked);
}

/**
 * The data to store, with the mark set or removed. Who decides:
 *  - `decided`: a sign-up, or a restore in which the words have just opened the envelope. Only they know.
 *  - everybody else: the row that is here keeps its answer, whatever the file says; with no readable row here the file's mark counts.
 * A file could otherwise leave the mark out, or plant it on somebody whose keys come from the words alone.
 */
export function withKeysFrom<T extends object>(data: T, here: Marked, decided?: KeysFrom): T {
  const readable = Boolean((here?.identity as { fingerprint?: unknown } | undefined)?.fingerprint);
  // The older mark stays too: a file that leaves it out would take it off the row, and a second such file could then replace the mailbox root.
  const seeded = (x: unknown): boolean => Boolean((x as { seed_derived?: unknown } | null | undefined)?.seed_derived);
  if (decided === undefined && readable && seeded(here) && !seeded(data)) data = { ...data, seed_derived: true };
  const secret = decided !== undefined ? decided === WORDS_AND_SECRET : marksSecret(here) || (!readable && marksSecret(data as Marked));
  if (!secret && !marksSecret(data as Marked)) return data; // as before there was a mark
  const out = { ...data } as T & { keys_from?: unknown; identity?: unknown };
  delete out.keys_from;
  if (nested(out)?.keys_from !== undefined) {
    const inner = { ...(out.identity as object) } as { keys_from?: unknown };
    delete inner.keys_from;
    out.identity = inner;
  }
  if (secret) out.keys_from = WORDS_AND_SECRET;
  return out;
}
