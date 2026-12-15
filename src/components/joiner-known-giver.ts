// src/components/joiner-known-giver.ts
// The joiner's last step for a giver who is ALREADY in the book. Whether the person is blocked has to be READ from the book, and that read can fail (any one unreadable contact row fails it).
// A failed read is its own answer, "unknown", and it gates like "blocked": nothing is deposited, and only the words on the screen differ. The deposit goes out for one answer only, a SUCCESSFUL
// "not-blocked", decided here from the value computed in this call, never from React state (state set in the same call is not visible yet). The screen always finishes, so a key replace that
// already happened is told. Pure: the book reader and the admission check are handed in.

export type GiverBlockedState = 'blocked' | 'not-blocked' | 'unknown';

/** What the book says about this giver. Any failure (the read throws, the check throws, the book is not a list) and any answer that is not a boolean is 'unknown'; only a successful read with a boolean answer can say 'blocked' or 'not-blocked'. */
export async function giverBlockedState(
  readBook: () => Promise<readonly unknown[]>,
  admits: (rows: readonly unknown[], row: unknown) => Promise<boolean>,
  existing: unknown,
): Promise<GiverBlockedState> {
  try {
    const rows = await readBook();
    if (!Array.isArray(rows)) return 'unknown';
    const admitted = await admits(rows, existing);
    return admitted === true ? 'not-blocked' : admitted === false ? 'blocked' : 'unknown';   // the blocked words need an answer that SAYS blocked: anything that is not a boolean is "unknown"
  } catch {
    return 'unknown';
  }
}

export interface KnownGiverTail {
  readBook: () => Promise<readonly unknown[]>;
  admits: (rows: readonly unknown[], row: unknown) => Promise<boolean>;
  existing: unknown;
  /** put the state on the screen (display only) */
  show: (state: GiverBlockedState) => void;
  /** the return-channel deposit; called only for a successful 'not-blocked' read */
  deposit: () => void;
  /** finish the screen; always called */
  done: () => void;
}

/** Read, show, deposit only on 'not-blocked', finish. Returns the state it decided. */
export async function runKnownGiverTail(d: KnownGiverTail): Promise<GiverBlockedState> {
  const state = await giverBlockedState(d.readBook, d.admits, d.existing);
  d.show(state);
  if (state === 'not-blocked') d.deposit();
  d.done();
  return state;
}
