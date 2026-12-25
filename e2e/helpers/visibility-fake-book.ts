// An in-memory contact book for the visibility-switch specs. It stands in for the two store calls and the one server call the switch makes, so a spec can make
// a read fail, answer late, or fail only after a write. Everything between the screen and these three calls is the real code.

export interface FakeRow {
  id: string;
  owner: string;
  fingerprint: string;
  name: string;
  trust_level: string;
  trusted: boolean;
  blocked: boolean;
  metadata: { notes: string; share_settings: Record<string, unknown> };
}

export interface ServerCall {
  senderFp: string;
  consent: { trusted: boolean; openVisibility: boolean; blocked: boolean; perContactPrivate: boolean };
}

export const book = {
  rows: [] as FakeRow[],
  /** How many writes were stored. */
  writes: 0,
  server: [] as ServerCall[],
  failReads: false,
  /** Reads fail once something has been stored: "saved, but it can't be read back". */
  failReadsAfterWrite: false,
  failWrites: false,
  /** The next read takes its answer now and gives it only when released. */
  holdNextRead: false,
  held: [] as Array<() => void>,
  /** People whose phone is linked to the owner's (isLinked answers true for them). */
  linked: [] as string[],
};

export function releaseHeldReads(): void {
  for (const go of book.held.splice(0)) go();
}

export async function getContactByFingerprint(owner: string, fingerprint: string): Promise<FakeRow | null> {
  if (book.failReads || (book.failReadsAfterWrite && book.writes > 0)) throw new Error('fake book: this read fails');
  const row = book.rows.find((r) => r.owner === owner && r.fingerprint === fingerprint);
  const answer = row ? structuredClone(row) : null;
  if (book.holdNextRead) {
    book.holdNextRead = false;
    await new Promise<void>((go) => { book.held.push(go); });
  }
  return answer;
}

export async function isLinked(_owner: string, peer: string): Promise<boolean> {
  return book.linked.includes(peer);
}

export async function updateContactIf(id: string, decide: (held: FakeRow) => Partial<FakeRow> | null): Promise<{ applied: boolean }> {
  if (book.failWrites) throw new Error('fake book: this write fails');
  const row = book.rows.find((r) => r.id === id);
  if (!row) return { applied: false };
  const patch = decide(structuredClone(row));
  if (patch === null) return { applied: false };
  Object.assign(row, patch);
  book.writes += 1;
  return { applied: true };
}

export async function reconcileAllowedOnConsentChange(call: ServerCall): Promise<{ skipped: 'dark' }> {
  book.server.push({ senderFp: call.senderFp, consent: call.consent });
  return { skipped: 'dark' };
}
