// src/lib/sync/owed-live.ts
// The live side of the owed contact-method updates queue: durable compare-and-swap row writes, the round lock,
// fresh recipient/card reads, one newly-signed update per attempt, and the first-send settlement. The ordering and
// backoff rules themselves are pure in ../contacts/owed-updates.ts. No names, ids, values or relay bodies are logged.

import {
  OWED_REFUSALS_STOP_ROUND,
  buildOwedDelta,
  emptyOwedUpdatesRow,
  answerOwedPendingAsk,
  finishOwedRound,
  markOwedTrying,
  markRelayTried,
  mergeOwedSend,
  movePersonToEnd,
  owedPersonMayGoOut,
  owedQueueBudgetWaitMs,
  owedRoundOrder,
  recordOwedAttempt,
  removeOwedEntries,
  removeOwedPeople,
  settleOwedTrying,
  storedRetryTimeDue,
  keepSendingOwedValue,
  type OwedAskChoice,
  type OwedMethodValue,
  type OwedPerson,
  type OwedUpdatesRow,
} from '../contacts/owed-updates';
import { canonicalPersonId } from '../trust/person-id';
import { derivedIdOfStoredRow } from '../trust/admit-person';
import { admitContact } from '../trust/admit-contact';
import { recipientGateFromBook } from './contact-update-gate';
import { sendGate } from './live-gate';
import { sendContactUpdate, type ContactUpdateOwner, type ContactUpdateRecipient, type SendContactUpdateResult } from './send-contact-update';
import {
  getActiveFingerprint,
  getAllContacts,
  isSessionUnlocked,
  loadIdentity,
  loadKey,
  loadPQKeys,
  openSessionStamp,
  readOwedUpdates,
  readOwnerDataRow,
  bumpIdentityCardVersion,
  updateOwedUpdates,
  updateOwedUpdatesForSend,
  OwedRowNotCheckable,
  KeyEpochMoved,
  type ContactRecord,
} from '../identity/client-store';
import { pqSigningSecretForSend } from '../identity/pq-signing-secret';
import { methodValueProblem } from '../contacts/method-send-delta';
import { withCardVersionLock, type LockManagerLike } from '../identity/card-version-lock';
import { parseLocalMethods } from '@/components/identity/local-methods';

export interface OwedRoundReport {
  kind: 'busy' | 'unreadable' | 'done' | 'interrupted';
  tried: number;
  accepted: number;
  refused: number;
}

type OwedRowDecision<R> = { row: OwedUpdatesRow; result: R } | { result: R; unchanged?: true };

/** One compare-and-swap row update. An absent row starts empty; an unreadable row is left untouched while the screen treats the queue as empty. */
export async function mutateOwedRow<R>(ownerFingerprint: string, decide: (row: OwedUpdatesRow) => OwedRowDecision<R>): Promise<{ result: R; unreadable: boolean }> {
  type Out = { result: R | undefined; unreadable: boolean };
  const out = await updateOwedUpdates(ownerFingerprint)<Out>((held) => {
    // Forget, Keep sending, Stop sending, settlement and every background mutation leave unreadable bytes exactly as they are.
    // Only prepareOwedSend may replace them, through updateOwedUpdatesForSend's proven-key/exact-bytes path.
    if (held.state === 'unreadable') return { result: { result: undefined, unreadable: true } };
    const base = held.state === 'ok' ? held.value : emptyOwedUpdatesRow();
    const decision = decide(base);
    if ('row' in decision) return { write: decision.row, result: { result: decision.result, unreadable: false } };
    return { result: { result: decision.result, unreadable: false } };
  });
  return { result: out.result as R, unreadable: out.unreadable };
}

/** Read the queue for UI: absent is an empty row; unreadable stays distinct. */
export function readOwedUpdatesForUi(ownerFingerprint: string): Promise<Awaited<ReturnType<typeof readOwedUpdates>>> {
  return readOwedUpdates(ownerFingerprint);
}

/**
 * The people in the book now who are not blocked, by the person their keys make: duplicate rows can carry different stored spellings, and one
 * blocked row excludes the person. Null = the book could not be read.
 */
export async function admittedPeopleNow(ownerFingerprint: string): Promise<Set<string> | null> {
  try {
    const blockedBy = new Map<string, boolean>();
    for (const row of await getAllContacts(ownerFingerprint)) {
      const person = await derivedIdOfStoredRow(row);
      if (person) blockedBy.set(person, (blockedBy.get(person) ?? false) || !admitContact(row));
    }
    return new Set([...blockedBy].filter(([, blocked]) => !blocked).map(([person]) => person));
  } catch {
    return null;
  }
}

/** Record a Send in the queue BEFORE the first deposits. Atomic with other sends; never read-then-replace. */
export async function prepareOwedSend(ownerFingerprint: string, input: { method: string; value: string; people: readonly string[]; at?: string }): Promise<{ unreadable: boolean; dropped: string[]; refused?: 'uncheckable' }> {
  const at = input.at ?? new Date().toISOString();
  try {
    const out = await updateOwedUpdatesForSend(ownerFingerprint, (held) => {
      const base = held.state === 'ok' ? held.value : emptyOwedUpdatesRow(); // unreadable was proven exact sealed bytes by the storage layer; never merely absent or locked
      const merged = mergeOwedSend(base, { method: input.method, value: input.value, people: input.people, at });
      return { write: merged.row, result: { dropped: merged.dropped, unreadable: held.state === 'unreadable' } };
    });
    return { unreadable: out.unreadable, dropped: out.dropped };
  } catch (e) {
    if (e instanceof OwedRowNotCheckable || e instanceof KeyEpochMoved || (e instanceof Error && e.message.startsWith('Session locked'))) {
      return { unreadable: true, dropped: [], refused: 'uncheckable' };
    }
    throw e;
  }
}

/**
 * Remove an accepted person's owed entries. If that removes the person altogether, rotate the remaining circular order so the
 * person after them stays next even though the cursor id itself has left the row. This is how a reload can still start
 * behind the last person tried; Block/Remove/forget removals deliberately do NOT rotate because they are not round progress.
 */
function removeAcceptedOwedEntries(row: OwedUpdatesRow, input: { method: string; value: string; people: readonly string[] }): OwedUpdatesRow {
  const person = input.people[0];
  const index = row.people.findIndex((p) => p.person === person);
  const out = removeOwedEntries(row, input).row;
  if (index < 0 || out.people.some((p) => p.person === person)) return out;
  const succession = [...row.people.slice(index + 1), ...row.people.slice(0, index)].map((p) => p.person);
  const byId = new Map(out.people.map((p) => [p.person, p]));
  const ordered = succession.map((id) => byId.get(id)).filter((p): p is OwedPerson => p !== undefined);
  return { ...out, people: ordered };
}

function exactMethodsStillHeld(row: OwedUpdatesRow, person: OwedPerson): Record<string, OwedMethodValue> {
  const held = row.people.find((p) => p.person === person.person);
  const out: Record<string, OwedMethodValue> = {};
  if (!held) return out;
  for (const [method, owed] of Object.entries(person.methods)) {
    const current = held.methods[method];
    if (current?.value === owed.value) out[method] = current;
  }
  return out;
}

function removeExactOwedMethods(row: OwedUpdatesRow, person: OwedPerson, methods: Record<string, OwedMethodValue>): OwedUpdatesRow {
  let next = row;
  for (const [method, owed] of Object.entries(methods)) {
    next = removeAcceptedOwedEntries(next, { method, value: owed.value, people: [person.person] });
  }
  return next;
}

/** Settle the first batch after its relay answers. Accepted people leave; refused people are marked tried, moved to the end and given the round outcome. */
export async function settleInitialOwedSend(ownerFingerprint: string, input: {
  people: readonly string[];
  method: string;
  value: string;
  accepted: ReadonlySet<string>;
  refused: ReadonlySet<string>;
  /** Those of `refused` whose deposit ended without a clear answer. */
  unanswered?: ReadonlySet<string>;
  /** Those the send reports as skipped: no letter was built for them. */
  notSent?: ReadonlySet<string>;
  dropped?: ReadonlySet<string>;
  now?: string;
  random?: () => number;
}): Promise<{ accepted: string[]; refused: string[] }> {
  const now = input.now ?? new Date().toISOString();
  const people = input.people.map((p) => canonicalPersonId(p)).filter((p): p is string => p !== null);
  const settled = await mutateOwedRow(ownerFingerprint, (row) => {
    let next = input.dropped && input.dropped.size > 0 ? removeOwedPeople(row, [...input.dropped]) : row;
    const refused: string[] = [];
    const outcomeAccepted: string[] = [];
    const outcomeRefused: string[] = [];
    let lastTried: string | null = null;
    for (const person of people) {
      const held = next.people.find((p) => p.person === person);
      const exact = held?.methods[input.method]?.value === input.value;
      if (!exact) continue; // Forget or a newer change settled first: a late answer writes no outcome and cannot resurrect the id.
      if (input.accepted.has(person)) {
        next = removeAcceptedOwedEntries(recordOwedAttempt(next, now), { method: input.method, value: input.value, people: [person] });
        outcomeAccepted.push(person);
        lastTried = person;
      } else if (input.refused.has(person)) {
        next = movePersonToEnd(markRelayTried(recordOwedAttempt(next, now), person, now), person);
        next = settleOwedTrying(next, person, { [input.method]: { value: input.value, at: now } }, input.unanswered?.has(person) ? 'unanswered' : 'refused');
        refused.push(person);
        outcomeRefused.push(person);
        lastTried = person;
      } else {
        next = settleOwedTrying(next, person, { [input.method]: { value: input.value, at: now } }, input.notSent?.has(person) ? 'not-sent' : 'unanswered'); // in no set at all: nobody can say that no letter left
      }
    }
    next = finishOwedRound(next, { refused, unanswered: refused.filter((person) => input.unanswered?.has(person)), someoneAccepted: outcomeAccepted.length > 0, lastTried, now, random: input.random });
    return { row: next, result: { accepted: outcomeAccepted, refused: outcomeRefused } };
  });
  return settled.result ?? { accepted: [], refused: [] };
}

/** Remove one person's whole queue entry in the same atomic row update family as Block/Remove. */
export async function removeOwedPerson(ownerFingerprint: string, person: string): Promise<void> {
  const canonical = canonicalPersonId(person);
  if (!canonical) return;
  await mutateOwedRow(ownerFingerprint, (row) => ({ row: removeOwedPeople(row, [canonical]), result: undefined }));
}

/** "Forget who I told": clear the exact method/value entries for everybody the live row still owes that value to, never another change. Unreadable bytes are left untouched. */
export async function forgetOwedEntries(ownerFingerprint: string, input: { method: string; value: string; people?: readonly string[] }): Promise<{ unreadable: boolean }> {
  const out = await mutateOwedRow(ownerFingerprint, (row) => {
    // The audience is decided inside the row update, not from a history copy read before it. After a Forget
    // whose history write landed but whose owed write failed, the retry has an empty
    // history audience, and the exact entries still in this row are the durable witness that finishes the job.
    // Same-value entries are this change's entries: history already treats every line of one method+value as one audience.
    const stillOwed = row.people
      .filter((p) => p.methods[input.method]?.value === input.value)
      .map((p) => p.person);
    const removed = removeOwedEntries(row, { method: input.method, value: input.value, people: [...new Set([...(input.people ?? []), ...stillOwed])] });
    return { row: removed.row, result: undefined };
  });
  return { unreadable: out.unreadable };
}

/** A relay answer that clearly did not take the deposit. No answer, a timeout, 408 and every 5xx are not: the relay may have stored it before it failed. */
export function isClearRefusal(status: number | string): boolean {
  return typeof status === 'number' && status >= 400 && status < 500 && status !== 408;
}

export type OwedAnswerWriteResult =
  | { ok: true }
  | { ok: false; reason: 'too-long' | 'locked' | 'unreadable' | 'failed' };

function owedAnswerWriteFailure(e: unknown): OwedAnswerWriteResult {
  return { ok: false, reason: !isSessionUnlocked() || (e instanceof Error && /Session locked/i.test(e.message)) ? 'locked' : 'failed' };
}

/** Keep sending one owed value while the card shows `cardValue`. The stored pair is exact: a third card value stops permission again. */
export async function keepSendingOwed(ownerFingerprint: string, input: { method: string; owedValue: string; cardValue: string }): Promise<OwedAnswerWriteResult> {
  const problem = methodValueProblem(input.method, input.cardValue);
  if (problem === 'too-long') return { ok: false, reason: 'too-long' };
  if (problem !== null) return { ok: false, reason: 'failed' };
  if (!isSessionUnlocked()) return { ok: false, reason: 'locked' };
  try {
    const out = await mutateOwedRow(ownerFingerprint, (row) => ({ row: keepSendingOwedValue(row, input), result: undefined }));
    return out.unreadable ? { ok: false, reason: 'unreadable' } : { ok: true };
  } catch (e) {
    return owedAnswerWriteFailure(e);
  }
}

/** Stop sending one owed value to everybody still waiting for it. */
export async function stopSendingOwed(ownerFingerprint: string, input: { method: string; owedValue: string }): Promise<OwedAnswerWriteResult> {
  return stopSendingOwedValues(ownerFingerprint, { method: input.method, owedValues: [input.owedValue] });
}

/** Stop several values of one method in ONE row write, so a refused write leaves every answer exactly as it was. */
export async function stopSendingOwedValues(ownerFingerprint: string, input: { method: string; owedValues: readonly string[] }): Promise<OwedAnswerWriteResult> {
  if (!isSessionUnlocked()) return { ok: false, reason: 'locked' };
  try {
    const out = await mutateOwedRow(ownerFingerprint, (row) => {
      let next = row;
      for (const owedValue of input.owedValues) next = removeOwedEntries(next, { method: input.method, value: owedValue }).row;
      return { row: next, result: undefined };
    });
    return out.unreadable ? { ok: false, reason: 'unreadable' } : { ok: true };
  } catch (e) {
    return owedAnswerWriteFailure(e);
  }
}

/** Answer the still-pending question for exactly the people it counted. Stop removes their entries of that value; the other two only move the next question. */
export async function answerOwedPending(ownerFingerprint: string, input: { method: string; value: string; people: readonly string[]; choice: OwedAskChoice | 'stop'; nowMs?: number }): Promise<OwedAnswerWriteResult> {
  if (!isSessionUnlocked()) return { ok: false, reason: 'locked' };
  const { choice } = input;
  try {
    const out = await mutateOwedRow(ownerFingerprint, (row) => ({
      row: choice === 'stop'
        ? removeOwedEntries(row, { method: input.method, value: input.value, people: input.people }).row
        : answerOwedPendingAsk(row, { method: input.method, value: input.value, people: input.people, choice, nowMs: input.nowMs ?? Date.now() }),
      result: undefined,
    }));
    return out.unreadable ? { ok: false, reason: 'unreadable' } : { ok: true };
  } catch (e) {
    return owedAnswerWriteFailure(e);
  }
}

const memoryLocks = new Map<string, Promise<unknown>>();

function lockManager(injected?: LockManagerLike): LockManagerLike | null {
  if (injected) return injected;
  const nav = typeof navigator !== 'undefined' ? (navigator as { locks?: LockManagerLike }).locks : undefined;
  return nav ?? null;
}

export { withCardVersionLock };

/** Blocking round exclusion for the first batch. It waits for a round already in progress, then holds the same lock until its own answers are settled; it never waits out backoff inside the lock. */
export async function withInitialOwedSendLock<T>(ownerFingerprint: string, fn: () => Promise<T>, injected?: LockManagerLike): Promise<T> {
  const name = `svrnty:owed-round:${ownerFingerprint}`;
  const locks = lockManager(injected);
  if (locks) return locks.request(name, fn);
  const prior = memoryLocks.get(name) ?? Promise.resolve();
  const run = prior.catch(() => undefined).then(fn);
  const tracked = run.finally(() => {
    if (memoryLocks.get(name) === tracked) memoryLocks.delete(name);
  });
  memoryLocks.set(name, tracked);
  return run;
}

/** Non-blocking round lock: a second tab observes busy and does not run a concurrent round. */
async function withOwedRoundLock<T>(ownerFingerprint: string, fn: () => Promise<T>, injected?: LockManagerLike): Promise<T | { kind: 'busy' }> {
  const name = `svrnty:owed-round:${ownerFingerprint}`;
  const locks = lockManager(injected);
  if (locks) {
    return locks.request(name, { ifAvailable: true }, async (lock) => lock ? fn() : { kind: 'busy' as const });
  }
  if (memoryLocks.has(name)) return { kind: 'busy' };
  const run = fn().finally(() => {
    if (memoryLocks.get(name) === run) memoryLocks.delete(name);
  });
  memoryLocks.set(name, run);
  return run;
}

/** Bump and persist card_version under the version lock. The store performs ONE readwrite transaction and changes no other identity field. */
export async function nextCardVersionLocked(ownerFingerprint: string, io?: {
  locks?: LockManagerLike;
  bump?: typeof bumpIdentityCardVersion;
}): Promise<{ version: number; record: NonNullable<Awaited<ReturnType<typeof loadIdentity>>> }> {
  return withCardVersionLock(ownerFingerprint, async () => {
    const record = await (io?.bump ?? bumpIdentityCardVersion)(ownerFingerprint);
    if (!record) throw new Error('active identity is not stored');
    const version = typeof record.card_version === 'number' ? record.card_version : 0;
    return { version, record };
  }, io?.locks);
}

/** Run `fn` after taking a fresh card version, before the version lock is released. The owed round re-reads its durable row in this window. */
export async function withNextCardVersion<T>(ownerFingerprint: string, fn: (version: number, record: NonNullable<Awaited<ReturnType<typeof loadIdentity>>>) => Promise<T>, io?: {
  locks?: LockManagerLike;
  bump?: typeof bumpIdentityCardVersion;
}): Promise<T> {
  return withCardVersionLock(ownerFingerprint, async () => {
    const record = await (io?.bump ?? bumpIdentityCardVersion)(ownerFingerprint);
    if (!record) throw new Error('active identity is not stored');
    const version = typeof record.card_version === 'number' ? record.card_version : 0;
    return fn(version, record);
  }, io?.locks);
}

type DerivedIdCache = Map<string, string | null>;

/** The key-derived id is a pure function of the key material. Memoizing that calculation never keeps keys or relay answers stale. */
async function derivedIdCached(row: ContactRecord, cache?: DerivedIdCache): Promise<string | null> {
  if (!cache) return derivedIdOfStoredRow(row);
  const material = [row.public_key, row.pq_kem_public_key, row.pq_sig_public_key].map((x) => typeof x === 'string' ? x : '').join('\0');
  if (!material) return derivedIdOfStoredRow(row);
  if (cache.has(material)) return cache.get(material) ?? null;
  const derived = await derivedIdOfStoredRow(row);
  cache.set(material, derived);
  return derived;
}

/** The one recipient row used for a person: derived-id match, fresh keys, one deposit per person. */
export async function recipientForPerson(book: readonly ContactRecord[], person: string, derivedIds?: DerivedIdCache): Promise<ContactUpdateRecipient | null> {
  const canonical = canonicalPersonId(person);
  if (!canonical) return null;
  let fallback: ContactUpdateRecipient | null = null;
  for (const row of book) {
    if ((await derivedIdCached(row, derivedIds)) !== canonical) continue;
    const candidate = {
      fingerprint: canonical,
      publicKeyArmored: typeof row.public_key === 'string' ? row.public_key : '',
      pqKemPublicKey: typeof row.pq_kem_public_key === 'string' ? row.pq_kem_public_key : undefined,
    };
    if (candidate.publicKeyArmored && candidate.pqKemPublicKey) return candidate;
    if (!fallback || (!fallback.publicKeyArmored && candidate.publicKeyArmored) || (!fallback.pqKemPublicKey && candidate.pqKemPublicKey)) fallback = candidate;
  }
  return fallback;
}

/** Resolve a send selection to canonical people, collapsing duplicate rows of one person into one recipient. */
export async function resolveOwedAudience(book: readonly ContactRecord[], selected: readonly string[]): Promise<{ people: string[]; recipients: ContactUpdateRecipient[] }> {
  const wanted = new Set(selected.map((x) => canonicalPersonId(x)).filter((x): x is string => x !== null));
  const byPerson = new Map<string, ContactRecord>();
  for (const row of book) {
    const stored = canonicalPersonId(row.fingerprint);
    const person = await derivedIdOfStoredRow(row);
    if (!person || (!wanted.has(person) && !(stored !== null && wanted.has(stored)))) continue;
    const held = byPerson.get(person);
    const score = (r: ContactRecord) => (typeof r.public_key === 'string' && r.public_key ? 1 : 0) + (typeof r.pq_kem_public_key === 'string' && r.pq_kem_public_key ? 2 : 0);
    if (!held || score(row) > score(held)) byPerson.set(person, row);
  }
  const people = [...byPerson.keys()];
  const recipients = people.map((person) => {
    const row = byPerson.get(person)!;
    return {
      fingerprint: person,
      publicKeyArmored: typeof row.public_key === 'string' ? row.public_key : '',
      pqKemPublicKey: typeof row.pq_kem_public_key === 'string' ? row.pq_kem_public_key : undefined,
    };
  });
  return { people, recipients };
}

/**
 * The people a Send may put in the durable row. A missing classical or PQ recipient key means nothing can go out: that person is not queued,
 * not counted in n, and never reaches the version step. The composer still receives the full resolved audience so its existing skip words remain honest.
 */
export function partitionOwedAudience(
  resolved: { people: readonly string[]; recipients: readonly ContactUpdateRecipient[] },
  admit: ReturnType<typeof recipientGateFromBook>,
): { people: string[]; skipped: Array<{ fingerprint: string; reason: 'blocked' | 'no-public-key' | 'no-pq-kem' }> } {
  const recipientByPerson = new Map(resolved.recipients.map((recipient) => [recipient.fingerprint, recipient]));
  const sendable = (person: string) => {
    const recipient = recipientByPerson.get(person);
    return !!recipient?.publicKeyArmored && !!recipient.pqKemPublicKey;
  };
  const people = resolved.people.filter((person) => admit(person) && sendable(person));
  const peopleSet = new Set(people);
  const skipped = resolved.people.filter((person) => !peopleSet.has(person)).map((person) => {
    const recipient = recipientByPerson.get(person);
    const reason = !admit(person) ? 'blocked' as const : !recipient?.publicKeyArmored ? 'no-public-key' as const : 'no-pq-kem' as const;
    return { fingerprint: person, reason };
  });
  return { people, skipped };
}

async function productionCardValue(ownerFingerprint: string, method: string): Promise<string> {
  if (method === 'email') {
    const identity = await loadIdentity(ownerFingerprint);
    return typeof identity?.identity?.email === 'string' ? identity.identity.email : '';
  }
  if (method === 'site' || method === 'signal') {
    const held = await readOwnerDataRow(ownerFingerprint, 'local-methods', parseLocalMethods);
    if (held.state !== 'ok') return '';
    return typeof held.value[method] === 'string' ? held.value[method]! : '';
  }
  return '';
}

export interface OwedRoundPorts {
  readRow(): Promise<Awaited<ReturnType<typeof readOwedUpdates>>>;
  mutateRow<R>(decide: (row: OwedUpdatesRow) => OwedRowDecision<R>): Promise<{ result: R; unreadable: boolean }>;
  book(): Promise<ContactRecord[]>;
  cardValue(method: string): Promise<string>;
  owner(): Promise<ContactUpdateOwner | null>;
  nextVersion(): Promise<number>;
  /** Test/production seam: run work after the version is taken but before the version lock is released. */
  withVersion?<R>(fn: (version: number) => Promise<R>): Promise<R>;
  send(change: { version: number; delta: Record<string, unknown> }, owner: ContactUpdateOwner, recipient: ContactUpdateRecipient, admit: ReturnType<typeof recipientGateFromBook>): Promise<SendContactUpdateResult>;
  now(): number;
  sleep(ms: number): Promise<void>;
  random(): number;
  sessionAlive(): boolean;
  roundLock<T>(fn: () => Promise<T>): Promise<T | { kind: 'busy' }>;
  budget?(): Promise<void>;
  outcome?(event: { kind: 'accepted' | 'refused'; person: OwedPerson }): Promise<void>;
}

/**
 * Run one queue round. Every attempt reads the book and the card fresh, signs a NEW update with a NEW card_version,
 * and is decided by the relay answer. A lock/identity switch during the deposit discards the late answer and writes nothing.
 */
export async function runOwedRound(ownerFingerprint: string, ports: OwedRoundPorts): Promise<OwedRoundReport> {
  const locked = await ports.roundLock(async () => {
    const sessionStamp = openSessionStamp();
    const alive = () => ports.sessionAlive() && openSessionStamp() === sessionStamp;
    const budget = ports.budget ?? (async () => undefined);
    const processed = new Set<string>();
    const derivedIds: DerivedIdCache = new Map();
    const refusedThisRound: string[] = [];
    const unansweredThisRound: string[] = [];
    const localFailedThisRound: string[] = [];
    const roundCardValues = new Map<string, string>();
    const roundCardFailures = new Set<string>();
    let tried = 0;
    let accepted = 0;
    let lastTried: string | null = null;
    let consecutiveRefusals = 0;
    let interrupted = false;
    let unreadable = false;

    const isoNow = () => new Date(ports.now()).toISOString();
    const cardValueOnce = async (method: string): Promise<string> => {
      if (roundCardValues.has(method)) return roundCardValues.get(method)!;
      if (roundCardFailures.has(method)) throw new Error('card value unreadable');
      try {
        const value = await ports.cardValue(method);
        roundCardValues.set(method, value);
        return value;
      } catch (e) {
        roundCardFailures.add(method);
        throw e;
      }
    };

    for (;;) {
      if (!alive()) { interrupted = true; break; }
      const read = await ports.readRow();
      if (read.state === 'unreadable') { unreadable = true; break; }
      const row = read.state === 'ok' ? read.value : emptyOwedUpdatesRow();
      const nowMs = ports.now();

      if (row.queue_next_at && !storedRetryTimeDue(row.queue_next_at, nowMs, 'queue')) break; // never wait inside the round lock: the next poll starts this work when it is due
      if (owedQueueBudgetWaitMs(row, nowMs) > 0) break; // the rolling-minute budget is a durable wait, not a lock held open

      const order = owedRoundOrder(row, nowMs, processed);
      if (order.length === 0) break;
      let person = order[0];
      processed.add(person.person);

      // Permission is cheaper than the book: a value the card currently forbids is skipped without
      // opening the whole book once per waiting person. Card values themselves are read once per round.
      const cardValues = new Map<string, string>();
      let cardReadable = true;
      for (const method of Object.keys(person.methods)) {
        try {
          cardValues.set(method, await cardValueOnce(method));
        } catch {
          cardReadable = false;
          break;
        }
      }
      if (!cardReadable || !owedPersonMayGoOut(person, (method) => cardValues.get(method) ?? '')) continue;

      // The admission gate is fresh for everybody who really can go out. Only those people pay for a book read.
      let book: ContactRecord[];
      try {
        book = await ports.book();
      } catch {
        break; // an unreadable book decides nothing and loses nothing
      }
      const admit = recipientGateFromBook(book);
      if (!admit(person.person)) {
        await ports.mutateRow((current) => ({ row: removeOwedPeople(current, [person.person]), result: undefined }));
        continue;
      }

      const recipient = await recipientForPerson(book, person.person, derivedIds);
      if (!recipient) continue;
      // A missing classical or PQ message key is known BEFORE a version is taken. Such a person is not queued today; a legacy row entry leaves rather than burning a version every poll.
      if (!recipient.publicKeyArmored || !recipient.pqKemPublicKey) {
        await ports.mutateRow((current) => ({ row: removeOwedPeople(current, [person.person]), result: undefined }));
        continue;
      }
      let owner: ContactUpdateOwner | null = null;
      try {
        owner = await ports.owner();
      } catch {
        owner = null;
      }
      if (!owner) continue;

      await budget();
      if (!alive()) { interrupted = true; break; }

      let result: SendContactUpdateResult | null = null;
      try {
        const withVersion = ports.withVersion ?? (<R,>(fn: (version: number) => Promise<R>): Promise<R> => ports.nextVersion().then(fn));
        const attempted = await withVersion(async (version) => {
          if (!alive()) return { interrupted: true as const };
          const reread = await ports.readRow();
          if (reread.state === 'unreadable') return { unreadable: true as const };
          const currentRow = reread.state === 'ok' ? reread.value : emptyOwedUpdatesRow();
          const currentPerson = currentRow.people.find((p) => p.person === person.person);
          if (!currentPerson || Object.keys(currentPerson.methods).length === 0) return { empty: true as const };
          const firstReadPerson = person;
          person = currentPerson; // the value signed below is what the durable row holds NOW, never the older value this round first read
          const currentCardValues = new Map<string, string>();
          try {
            for (const method of Object.keys(currentPerson.methods)) {
              // An unchanged owed value already answered keeps its one round card read. A method or VALUE that arrived while
              // this round waited on the book, owner, budget or version is read now, inside the same lock that sends it.
              if (roundCardValues.has(method) && firstReadPerson.methods[method]?.value === currentPerson.methods[method]?.value) {
                currentCardValues.set(method, roundCardValues.get(method)!);
              } else {
                const value = await ports.cardValue(method);
                roundCardValues.set(method, value);
                roundCardFailures.delete(method);
                currentCardValues.set(method, value);
              }
            }
          } catch {
            return { permissionStopped: true as const };
          }
          if (!owedPersonMayGoOut(currentPerson, (method) => currentCardValues.get(method) ?? '')) return { permissionStopped: true as const };
          // The mark is durable before the deposit leaves: if the app stops now, the row still says that this try may have arrived.
          const marked = await ports.mutateRow<'marked' | 'changed'>((current) => {
            const exact = exactMethodsStillHeld(current, currentPerson);
            const now = current.people.find((p) => p.person === currentPerson.person);
            if (!now || Object.keys(exact).length !== Object.keys(currentPerson.methods).length || Object.keys(now.methods).length !== Object.keys(exact).length) return { result: 'changed' };
            return { row: markOwedTrying(current, currentPerson.person, exact), result: 'marked' };
          });
          if (marked.unreadable) return { unreadable: true as const };
          if (marked.result === 'changed') return { empty: true as const }; // the row moved on meanwhile: the next poll starts from what it holds now
          if (!alive()) return { interrupted: true as const };
          const sent = await ports.send({ version, delta: buildOwedDelta(currentPerson.methods) }, owner, recipient, admit);
          return { sent };
        });
        if ('interrupted' in attempted) { interrupted = true; break; }
        if ('unreadable' in attempted) { unreadable = true; break; }
        if ('empty' in attempted) continue;
        if ('permissionStopped' in attempted) continue;
        result = attempted.sent;
      } catch {
        // Composer/signing/key failure: no relay answer, but a card version was burned for this real attempt.
        // As on the accepted/refused roads, a session that changed during the attempt writes nothing.
        if (!alive()) { interrupted = true; break; }
        // Give the person their own backoff in this write itself: an interrupted or unreadable road later in the round
        // cannot skip it and make the next 1.5s poll burn another version.
        await ports.mutateRow((current) => {
          const exact = exactMethodsStillHeld(current, person);
          if (Object.keys(exact).length === 0) return { result: undefined };
          const moved = settleOwedTrying(movePersonToEnd(markRelayTried(current, person.person, isoNow()), person.person), person.person, exact, 'not-sent');
          return {
            row: finishOwedRound(moved, { refused: [], localFailed: [person.person], someoneAccepted: false, lastTried: person.person, now: isoNow(), random: ports.random }),
            result: undefined,
          };
        });
        localFailedThisRound.push(person.person);
        tried += 1;
        lastTried = person.person;
        continue;
      }
      if (!alive()) { interrupted = true; break; }

      const wasAccepted = result.deposited.length > 0;
      const wasRefused = result.failed.length > 0;
      const wasBlocked = result.skipped.some((s) => s.fingerprint === person.person && s.reason === 'blocked');
      if (wasAccepted) {
        const settled = await ports.mutateRow((current) => {
          const exact = exactMethodsStillHeld(current, person);
          if (Object.keys(exact).length === 0) return { result: exact };
          return { row: removeExactOwedMethods(recordOwedAttempt(current, isoNow()), person, exact), result: exact };
        });
        if (Object.keys(settled.result ?? {}).length > 0) await ports.outcome?.({ kind: 'accepted', person: { ...person, methods: settled.result ?? {} } });
        accepted += 1;
        tried += 1;
        lastTried = person.person;
        consecutiveRefusals = 0;
      } else if (wasRefused) {
        const ended = result.failed.every((f) => isClearRefusal(f.status)) ? 'refused' as const : 'unanswered' as const;
        const settled = await ports.mutateRow((current) => {
          const exact = exactMethodsStillHeld(current, person);
          if (Object.keys(exact).length === 0) return { result: exact };
          const moved = movePersonToEnd(markRelayTried(recordOwedAttempt(current, isoNow()), person.person, isoNow()), person.person);
          return { row: settleOwedTrying(moved, person.person, exact, ended), result: exact };
        });
        if (ended === 'unanswered') unansweredThisRound.push(person.person);
        if (Object.keys(settled.result ?? {}).length > 0) await ports.outcome?.({ kind: 'refused', person: { ...person, methods: settled.result ?? {} } });
        refusedThisRound.push(person.person);
        tried += 1;
        lastTried = person.person;
        consecutiveRefusals += 1;
        if (consecutiveRefusals >= OWED_REFUSALS_STOP_ROUND) break;
      } else if (wasBlocked) {
        await ports.mutateRow((current) => ({ row: removeOwedPeople(current, [person.person]), result: undefined }));
      } else if (result.skipped.some((skip) => skip.fingerprint === person.person && skip.reason === 'encrypt-failed')) {
        await ports.mutateRow((current) => {
          const exact = exactMethodsStillHeld(current, person);
          if (Object.keys(exact).length === 0) return { result: undefined };
          const moved = settleOwedTrying(movePersonToEnd(markRelayTried(current, person.person, isoNow()), person.person), person.person, exact, 'not-sent');
          return {
            row: finishOwedRound(moved, { refused: [], localFailed: [person.person], someoneAccepted: false, lastTried: person.person, now: isoNow(), random: ports.random }),
            result: undefined,
          };
        });
        localFailedThisRound.push(person.person);
        tried += 1;
        lastTried = person.person;
      }
      // Other local skips produced no relay answer: no tries, no history, no movement.
    }

    if (interrupted) return { kind: 'interrupted' as const, tried, accepted, refused: refusedThisRound.length };
    if (unreadable) return { kind: 'unreadable' as const, tried, accepted, refused: refusedThisRound.length };

    if (refusedThisRound.length > 0 || localFailedThisRound.length > 0 || lastTried !== null) {
      await ports.mutateRow((current) => ({
        row: finishOwedRound(current, {
          refused: refusedThisRound,
          unanswered: unansweredThisRound,
          someoneAccepted: accepted > 0,
          lastTried,
          now: isoNow(),
          random: ports.random,
        }),
        result: undefined,
      }));
    }
    return { kind: 'done' as const, tried, accepted, refused: refusedThisRound.length };
  });
  return typeof locked === 'object' && locked !== null && 'kind' in locked && locked.kind === 'busy'
    ? { kind: 'busy', tried: 0, accepted: 0, refused: 0 }
    : locked as OwedRoundReport;
}

/** The production owner signer: the same unlocked key material the direct send uses. */
export async function owedOwnerSigner(ownerFingerprint: string): Promise<ContactUpdateOwner | null> {
  const key = await loadKey(ownerFingerprint);
  if (!key) return null;
  let pqSigningSecretKey: Uint8Array | undefined;
  try {
    pqSigningSecretKey = pqSigningSecretForSend(await loadPQKeys(ownerFingerprint));
  } catch {
    pqSigningSecretKey = undefined;
  }
  return { fingerprint: ownerFingerprint, epoch: 0, privateKeyArmored: key.privateKey, passphrase: key.passphrase, pqSigningSecretKey };
}

/** Production ports for one round. Everything outside this adapter stays test-fakeable. */
export function productionOwedRoundPorts(ownerFingerprint: string, opts: Partial<OwedRoundPorts> = {}): OwedRoundPorts {
  return {
    readRow: () => readOwedUpdates(ownerFingerprint),
    mutateRow: (decide) => mutateOwedRow(ownerFingerprint, decide),
    book: () => getAllContacts(ownerFingerprint),
    cardValue: (method) => productionCardValue(ownerFingerprint, method),
    owner: () => owedOwnerSigner(ownerFingerprint),
    nextVersion: async () => (await nextCardVersionLocked(ownerFingerprint)).version,
    withVersion: (fn) => withNextCardVersion(ownerFingerprint, (version) => fn(version)),
    send: (change, owner, recipient, admit) => sendContactUpdate(change, owner, [recipient], admit, sendGate()),
    now: () => Date.now(),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    random: () => Math.random(),
    sessionAlive: () => true,
    roundLock: (fn) => withOwedRoundLock(ownerFingerprint, fn),
    ...opts,
  };
}

/** Run one round against production storage/signing. Called by the live-book poll and after sends. */
export async function pumpOwedUpdates(ownerFingerprint: string, hooks: Pick<Partial<OwedRoundPorts>, 'outcome'> = {}): Promise<OwedRoundReport> {
  const active = await getActiveFingerprint();
  if (active !== ownerFingerprint || !openSessionStamp()) return { kind: 'interrupted', tried: 0, accepted: 0, refused: 0 };
  return runOwedRound(ownerFingerprint, productionOwedRoundPorts(ownerFingerprint, hooks));
}
