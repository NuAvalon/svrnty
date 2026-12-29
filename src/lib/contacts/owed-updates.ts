// src/lib/contacts/owed-updates.ts
// The pure model of the owed contact-method updates queue. Storage, signing and depositing live elsewhere; this file only
// decides what the durable row means and how its order, backoff, keep-sending and still-pending answers change. Nobody is ever given up
// by themselves: an entry ends by the relay's yes, a block or removal, Forget who I told, or the sender's own choice. No names are ever
// held here: `person` is the full canonical id the person's keys give.

// Row class rule: owner work queue: holds an owner's pending choice; empty with a line when unreadable; never in the held set;
// in no backup; owner and row name sealed in; deleted with the identity and by Forget who I told.

import { canonicalPersonId } from '../trust/person-id';
import { buildMethodDelta, type MethodDelta } from './method-send-delta';
import { RETRY_ASK_AGAIN_DAYS, RETRY_REMIND_DAYS } from '../messaging/retry-policy';

/** Placeholder deposit budget for THIS queue only. A later shared counter joins it with waiting-message retries. */
export const QUEUE_PER_MINUTE = 4;

export const OWED_BACKOFF_MIN_MS = 30_000;
/** The longest step between two tries for one PERSON: about once a day, for as long as they are owed something. */
export const OWED_PERSON_BACKOFF_MAX_MS = 24 * 60 * 60 * 1000;
/** The longest step of the SHARED pause after rounds in which nobody got through. Short, so everybody goes on soon after an outage ends. */
export const OWED_QUEUE_BACKOFF_MAX_MS = 60 * 60 * 1000;
/** Which of the two waits a stored time is. The row says it by the field: `next_try_at` is the person's, `queue_next_at` the shared one. */
export type OwedWaitKind = 'person' | 'queue';
export const OWED_REFUSALS_STOP_ROUND = 3;
export const OWED_JITTER_FRACTION = 0.25;

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const METHOD = /^[a-z][a-z0-9-]{0,31}$/;
/** The writer and reader share this one cap. It is deliberately above any ordinary contact book; a Send above it is refused before a row write. */
export const OWED_MAX_PEOPLE = 9000;
const MAX_PEOPLE = OWED_MAX_PEOPLE;
const MAX_METHODS_PER_PERSON = 32;
const MAX_VALUE_LEN = 512;

export interface OwedMethodValue {
  /** The value chosen on Send — never read back out of the card. */
  value: string;
  /** When that Send chose it (ISO time). */
  at: string;
  /** The card value for which the owner answered "Keep sending" to this owed value. Absent = no such answer. */
  keep_for?: string;
  /**
   * Whether an earlier try may have delivered this value without this phone knowing. 'no' = every try so far was clearly refused, or none was made;
   * 'trying' = a try is under way (or was, when the app stopped); 'maybe' = a try ended without a clear answer, which no later refusal undoes.
   * Absent = a row from before this member existed, which can't say and is read as 'maybe'.
   */
  reached?: OwedReached;
  /** The owner's last answer to the still-pending question about THIS value, and when it may be asked again. Absent = not answered: the queue goes on. */
  asked?: { choice: OwedAskChoice; again_at: string };
}

export type OwedReached = 'no' | 'trying' | 'maybe';
/** The two answers that are stored. Stopping is not one of them: it removes the entries. */
export type OwedAskChoice = 'keep' | 'remind';

export interface OwedPerson {
  /** Full canonical person id (64 lower-case hex), never a name and never a contact-row id. */
  person: string;
  /** method -> the value still owed. */
  methods: Record<string, OwedMethodValue>;
  /** First time this person became continuously owed something in this row. */
  first_at: string;
  /** A relay deposit has been attempted for them at least once. Untried people go first. */
  ever_tried: boolean;
  /** Tries that count personally (see finishOwedRound). Accepted people leave the row, so they need no count. */
  tries: number;
  /** Refusals that count for this person's backoff (see finishOwedRound). */
  counted_refusals: number;
  /** ISO time before which this person is not due, or null. */
  next_try_at: string | null;
}

export interface OwedUpdatesRow {
  v: 1;
  people: OwedPerson[];
  /** The person behind whom the next round starts. Kept even if that person has since left the row. */
  after: string | null;
  /** Consecutive rounds in which nobody got through. Drives the queue-level backoff. */
  queue_failures: number;
  /** ISO time before which the whole queue is paused, or null. */
  queue_next_at: string | null;
  /** Recent relay POST times, newest last; only the small rolling-minute budget window is kept. */
  attempted_at: string[];
}

export const emptyOwedUpdatesRow = (): OwedUpdatesRow => ({ v: 1, people: [], after: null, queue_failures: 0, queue_next_at: null, attempted_at: [] });

const iso = (x: unknown): x is string => typeof x === 'string' && ISO_TIME.test(x);
const personId = (x: unknown): x is string => canonicalPersonId(x) !== null;
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

function parseMethodValue(x: unknown): OwedMethodValue | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const m = x as Record<string, unknown>;
  const keys = Object.keys(m);
  if (!keys.includes('value') || !keys.includes('at') || keys.some((k) => k !== 'value' && k !== 'at' && k !== 'keep_for' && k !== 'reached' && k !== 'asked')) return null;
  if (typeof m.value !== 'string' || m.value.length > MAX_VALUE_LEN || !iso(m.at)) return null;
  const out: OwedMethodValue = { value: m.value, at: m.at };
  if (m.keep_for !== undefined) {
    if (typeof m.keep_for !== 'string' || m.keep_for.length > MAX_VALUE_LEN) return null;
    out.keep_for = m.keep_for;
  }
  if (m.reached !== undefined) {
    if (m.reached !== 'no' && m.reached !== 'trying' && m.reached !== 'maybe') return null;
    out.reached = m.reached;
  }
  if (m.asked !== undefined) {
    if (!m.asked || typeof m.asked !== 'object' || Array.isArray(m.asked)) return null;
    const a = m.asked as Record<string, unknown>;
    if (Object.keys(a).length !== 2 || (a.choice !== 'keep' && a.choice !== 'remind') || !iso(a.again_at)) return null;
    out.asked = { choice: a.choice, again_at: a.again_at };
  }
  return out;
}

/** Strict reader for the sealed row. Null = unreadable. Extra keys are refused rather than carried forward blindly. */
export function parseOwedUpdatesRow(x: unknown): OwedUpdatesRow | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const r = x as Record<string, unknown>;
  const keys = Object.keys(r);
  if (keys.length !== 6 || !keys.includes('v') || !keys.includes('people') || !keys.includes('after') || !keys.includes('queue_failures') || !keys.includes('queue_next_at') || !keys.includes('attempted_at')) return null;
  if (r.v !== 1 || !Array.isArray(r.people) || r.people.length > MAX_PEOPLE) return null;
  if (r.after !== null && !personId(r.after)) return null;
  if (typeof r.queue_failures !== 'number' || !Number.isInteger(r.queue_failures) || r.queue_failures < 0) return null;
  if (r.queue_next_at !== null && !iso(r.queue_next_at)) return null;
  if (!Array.isArray(r.attempted_at) || r.attempted_at.length > 8 || !r.attempted_at.every(iso)) return null;
  const people: OwedPerson[] = [];
  const seen = new Set<string>();
  for (const raw of r.people) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const p = raw as Record<string, unknown>;
    const pkeys = Object.keys(p);
    if (pkeys.length !== 7 || !pkeys.includes('person') || !pkeys.includes('methods') || !pkeys.includes('first_at') || !pkeys.includes('ever_tried') || !pkeys.includes('tries') || !pkeys.includes('counted_refusals') || !pkeys.includes('next_try_at')) return null;
    if (!personId(p.person) || seen.has(p.person as string) || !iso(p.first_at) || typeof p.ever_tried !== 'boolean') return null;
    if (typeof p.tries !== 'number' || !Number.isInteger(p.tries) || p.tries < 0) return null;
    if (typeof p.counted_refusals !== 'number' || !Number.isInteger(p.counted_refusals) || p.counted_refusals < 0) return null;
    if (p.next_try_at !== null && !iso(p.next_try_at)) return null;
    if (!p.methods || typeof p.methods !== 'object' || Array.isArray(p.methods)) return null;
    const entries = Object.entries(p.methods as Record<string, unknown>);
    if (entries.length === 0 || entries.length > MAX_METHODS_PER_PERSON) return null;
    const methods: Record<string, OwedMethodValue> = {};
    for (const [method, value] of entries.sort(([a], [b]) => a.localeCompare(b))) {
      if (!METHOD.test(method)) return null;
      const parsed = parseMethodValue(value);
      if (!parsed) return null;
      methods[method] = parsed;
    }
    seen.add(p.person as string);
    people.push({ person: p.person as string, methods, first_at: p.first_at, ever_tried: p.ever_tried, tries: p.tries, counted_refusals: p.counted_refusals, next_try_at: p.next_try_at });
  }
  return { v: 1, people, after: r.after as string | null, queue_failures: r.queue_failures, queue_next_at: r.queue_next_at as string | null, attempted_at: r.attempted_at as string[] };
}

export function owedPeopleCount(row: OwedUpdatesRow): number {
  return row.people.length;
}

/** Compose every method one person is owed into ONE signed delta. Messengers share the handles map. */
export function buildOwedDelta(methods: Record<string, OwedMethodValue>): MethodDelta {
  const out: MethodDelta = {};
  for (const method of Object.keys(methods).sort()) {
    const one = buildMethodDelta(method, methods[method].value);
    if (one.handles && typeof one.handles === 'object' && !Array.isArray(one.handles)) {
      out.handles = { ...((out.handles as Record<string, string> | undefined) ?? {}), ...(one.handles as Record<string, string>) };
    } else {
      Object.assign(out, one);
    }
  }
  return out;
}

function withPeople(row: OwedUpdatesRow, people: OwedPerson[]): OwedUpdatesRow {
  return { ...row, people };
}

function personWithMethods(p: OwedPerson, methods: Record<string, OwedMethodValue>): OwedPerson {
  return { ...p, methods };
}

/**
 * A Send of `method=value` to `people`: selected people are owed THIS value (replacing any older one for that method), while a person
 * owed an older value of that method and not selected now loses that older entry. Other methods they are owed are untouched.
 * The first deposits follow this write, so the value starts as 'trying'; the same value sent again keeps what an earlier try may have done.
 */
export function mergeOwedSend(row: OwedUpdatesRow, input: { method: string; value: string; people: readonly string[]; at: string }): { row: OwedUpdatesRow; dropped: string[] } {
  if (!METHOD.test(input.method) || !iso(input.at)) throw new Error('invalid owed send');
  const selected: string[] = [];
  for (const raw of input.people) {
    const person = canonicalPersonId(raw);
    if (!person) throw new Error('owed updates name full person ids only');
    if (!selected.includes(person)) selected.push(person);
  }
  const chosen = new Set(selected);
  const fresh = (before?: OwedMethodValue): OwedMethodValue => ({
    value: input.value,
    at: input.at,
    reached: before && before.value === input.value && before.reached !== 'no' ? 'maybe' : 'trying',
  });
  const dropped: string[] = [];
  const next: OwedPerson[] = [];
  for (const p of row.people) {
    const methods = { ...p.methods };
    let freshValue = false;
    if (chosen.has(p.person)) {
      methods[input.method] = fresh(methods[input.method]);
      freshValue = true;
    } else if (methods[input.method] && methods[input.method].value !== input.value) {
      delete methods[input.method];
      dropped.push(p.person);
    }
    if (Object.keys(methods).length > 0) {
      // A newly sent value starts its own waiting time: the old refusal backoff of the value it replaces must not carry over.
      next.push(freshValue ? { ...personWithMethods(p, methods), first_at: input.at, counted_refusals: 0, next_try_at: null } : personWithMethods(p, methods));
    }
  }
  const already = new Set(next.map((p) => p.person));
  for (const person of selected) {
    if (already.has(person)) continue;
    next.push({
      person,
      methods: { [input.method]: fresh() },
      first_at: input.at,
      ever_tried: false,
      tries: 0,
      counted_refusals: 0,
      next_try_at: null,
    });
  }
  if (next.length > MAX_PEOPLE) throw new Error('too many people are owed this update; nothing was written');
  return { row: withPeople(row, next), dropped };
}

export function removeOwedPeople(row: OwedUpdatesRow, people: Iterable<string>): OwedUpdatesRow {
  const gone = new Set([...people].map((p) => canonicalPersonId(p)).filter((p): p is string => p !== null));
  return withPeople(row, row.people.filter((p) => !gone.has(p.person)));
}

/** Remove exact method+value entries (used by "Forget who I told" and "Stop sending it"). People with no method left leave the row. */
export function removeOwedEntries(row: OwedUpdatesRow, input: { method: string; value?: string; people?: readonly string[] }): { row: OwedUpdatesRow; removed: string[] } {
  const only = input.people ? new Set(input.people.map((p) => canonicalPersonId(p)).filter((p): p is string => p !== null)) : null;
  const removed: string[] = [];
  const next: OwedPerson[] = [];
  for (const p of row.people) {
    if (only && !only.has(p.person)) { next.push(p); continue; }
    const held = p.methods[input.method];
    if (!held || (input.value !== undefined && held.value !== input.value)) { next.push(p); continue; }
    const methods = { ...p.methods };
    delete methods[input.method];
    removed.push(p.person);
    if (Object.keys(methods).length > 0) next.push(personWithMethods(p, methods));
  }
  return { row: withPeople(row, next), removed };
}

/** People owed `method` who are NOT in the current send selection. This is L7's count. */
export function unselectedOwedCount(row: OwedUpdatesRow, method: string, selected: readonly string[]): number {
  return unselectedOwed(row, method, selected).length;
}

/** Whether an earlier try may have reached one of those people without this phone knowing. */
export function unselectedMayHaveIt(row: OwedUpdatesRow, method: string, selected: readonly string[]): boolean {
  return unselectedOwed(row, method, selected).some((p) => p.methods[method].reached !== 'no');
}

function unselectedOwed(row: OwedUpdatesRow, method: string, selected: readonly string[]): OwedPerson[] {
  const chosen = new Set(selected.map((p) => canonicalPersonId(p)).filter((p): p is string => p !== null));
  return row.people.filter((p) => p.methods[method] && !chosen.has(p.person));
}

/** Record one relay POST in the durable rolling-minute budget. Only the newest few are needed; no person or value is attached. */
export function recordOwedAttempt(row: OwedUpdatesRow, at: string): OwedUpdatesRow {
  return { ...row, attempted_at: [...row.attempted_at, at].slice(-8) };
}

/** How long before this queue may make another relay POST under QUEUE_PER_MINUTE, using only durable attempt times. */
export function owedQueueBudgetWaitMs(row: OwedUpdatesRow, nowMs: number): number {
  const recent = row.attempted_at.map((x) => Date.parse(x)).filter((x) => nowMs - x >= 0 && nowMs - x < 60_000).sort((a, b) => a - b);
  if (recent.length < QUEUE_PER_MINUTE) return 0;
  return Math.max(1, recent[0] + 60_000 - nowMs + 1);
}

export function movePersonToEnd(row: OwedUpdatesRow, person: string): OwedUpdatesRow {
  const i = row.people.findIndex((p) => p.person === person);
  if (i < 0) return row;
  return withPeople(row, [...row.people.filter((p) => p.person !== person), row.people[i]]);
}

/** Mark that a relay POST was attempted. Whether the refusal counts personally is decided only when the round outcome is known. */
export function markRelayTried(row: OwedUpdatesRow, person: string, at: string): OwedUpdatesRow {
  void at; // the attempt time is recorded by recordOwedAttempt; this mark only records that the relay was tried
  return withPeople(row, row.people.map((p) => p.person === person ? { ...p, ever_tried: true } : p));
}

/** Set the 'trying' mark on exactly these values before a deposit. A mark left over from a try that never ended becomes 'maybe'. */
export function markOwedTrying(row: OwedUpdatesRow, person: string, methods: Record<string, OwedMethodValue>): OwedUpdatesRow {
  return mapReached(row, person, methods, (now) => (now === 'no' ? 'trying' : 'maybe'));
}

/** End a try. Only a clear refusal, or a try that never left the phone, takes the 'trying' mark back; 'maybe' stays whatever comes later. */
export function settleOwedTrying(row: OwedUpdatesRow, person: string, methods: Record<string, OwedMethodValue>, ended: 'refused' | 'unanswered' | 'not-sent'): OwedUpdatesRow {
  return mapReached(row, person, methods, (now) => (now === 'trying' ? (ended === 'unanswered' ? 'maybe' : 'no') : now));
}

function mapReached(row: OwedUpdatesRow, person: string, methods: Record<string, OwedMethodValue>, change: (now: OwedReached) => OwedReached): OwedUpdatesRow {
  return withPeople(row, row.people.map((p) => {
    if (p.person !== person) return p;
    const next = { ...p.methods };
    for (const [method, owed] of Object.entries(methods)) {
      const held = next[method];
      if (held && held.value === owed.value) next[method] = { ...held, reached: change(held.reached ?? 'maybe') };
    }
    return personWithMethods(p, next);
  }));
}

const stepMs = (failures: number, kind: OwedWaitKind) =>
  Math.min(OWED_BACKOFF_MIN_MS * 2 ** Math.max(0, failures - 1), kind === 'person' ? OWED_PERSON_BACKOFF_MAX_MS : OWED_QUEUE_BACKOFF_MAX_MS);

/** The doubling wait with its own ceiling per kind, and +0–25% jitter, never content-keyed. */
export function jitteredBackoffMs(failures: number, kind: OwedWaitKind, random: () => number = Math.random): number {
  return Math.round(stepMs(failures, kind) * (1 + random() * OWED_JITTER_FRACTION));
}

/**
 * Apply the end-of-round outcome. A clear refusal says something about that one mailbox, so it always counts for the person. A try without an
 * answer says more about the relay or the network, so it counts for the person only when somebody else got through in the same round.
 * The shared pause grows only when nobody got through.
 */
export function finishOwedRound(row: OwedUpdatesRow, input: {
  /** Everybody whose deposit was tried and not accepted. */
  refused: readonly string[];
  /** Those of `refused` whose try ended without a clear answer. */
  unanswered?: readonly string[];
  /** Local compose/encrypt failures: personally backed off like a refusal, but never evidence about the relay or queue. */
  localFailed?: readonly string[];
  someoneAccepted: boolean;
  lastTried: string | null;
  now: string;
  random?: () => number;
}): OwedUpdatesRow {
  const random = input.random ?? Math.random;
  const nowMs = Date.parse(input.now);
  let next = { ...row, after: input.lastTried ?? row.after };
  const personalBackoff = new Set(input.localFailed ?? []);
  const unanswered = new Set(input.unanswered ?? []);
  for (const person of input.refused) if (input.someoneAccepted || !unanswered.has(person)) personalBackoff.add(person);
  if (personalBackoff.size > 0) {
    next = withPeople(next, next.people.map((p) => {
      if (!personalBackoff.has(p.person)) return p;
      const counted = p.counted_refusals + 1;
      return { ...p, tries: p.tries + 1, counted_refusals: counted, next_try_at: new Date(nowMs + jitteredBackoffMs(counted, 'person', random)).toISOString() };
    }));
  }
  if (input.refused.length > 0) {
    if (input.someoneAccepted) {
      next = { ...next, queue_failures: 0, queue_next_at: null };
    } else {
      const failures = next.queue_failures + 1;
      next = { ...next, queue_failures: failures, queue_next_at: new Date(nowMs + jitteredBackoffMs(failures, 'queue', random)).toISOString() };
    }
  } else if (input.someoneAccepted) {
    next = { ...next, queue_failures: 0, queue_next_at: null };
  }
  return next;
}

/** The longest wait each kind can legitimately store: its ceiling plus the upward-only jitter. A farther future time is a corrected clock, due now. */
export const OWED_MAX_STORED_WAIT_MS: Readonly<Record<OwedWaitKind, number>> = {
  person: Math.round(OWED_PERSON_BACKOFF_MAX_MS * (1 + OWED_JITTER_FRACTION)),
  queue: Math.round(OWED_QUEUE_BACKOFF_MAX_MS * (1 + OWED_JITTER_FRACTION)),
};

/** Whether a stored retry time is due now. Times beyond the longest possible wait of ITS kind count as due: they can only come from a clock that stood ahead. */
export function storedRetryTimeDue(at: string | null, nowMs: number, kind: OwedWaitKind): boolean {
  if (at === null) return true;
  const then = Date.parse(at);
  return then <= nowMs || then - nowMs > OWED_MAX_STORED_WAIT_MS[kind];
}

/** The order of one round: untried people first; tried people circularly behind `after`; only people due now. */
export function owedRoundOrder(row: OwedUpdatesRow, nowMs: number, already: ReadonlySet<string> = new Set()): OwedPerson[] {
  const due = (p: OwedPerson) => !already.has(p.person) && storedRetryTimeDue(p.next_try_at, nowMs, 'person');
  const untried = row.people.filter((p) => !p.ever_tried && due(p));
  const after = row.after ? row.people.findIndex((p) => p.person === row.after) : -1;
  const rotated = after >= 0 ? [...row.people.slice(after + 1), ...row.people.slice(0, after + 1)] : row.people;
  const tried = rotated.filter((p) => p.ever_tried && due(p));
  return [...untried, ...tried];
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Whether this person's tries have slowed to the longest step. */
export function owedPersonAtFloor(p: OwedPerson): boolean {
  return stepMs(p.counted_refusals, 'person') >= OWED_PERSON_BACKOFF_MAX_MS;
}

/** One still-pending question: a changed detail and the people it is about. */
export interface OwedPendingAsk {
  method: string;
  value: string;
  /** Everybody the question counts. An answer acts on exactly these people, never on somebody who joined later. */
  people: string[];
  /** Those of `people` an earlier try may have reached without this phone knowing. */
  mayHave: string[];
}

/**
 * The questions to show now, one per changed detail. It counts the people whose tries have slowed to the longest step and who are still in the
 * book and not blocked (`admitted`; null = the book could not be read, and then nothing is asked). An answer holds the question about that
 * value back until its time; a time farther ahead than an answer can set comes from a corrected clock and holds nothing back.
 */
export function owedPendingAsks(row: OwedUpdatesRow, nowMs: number, admitted: ReadonlySet<string> | null): OwedPendingAsk[] {
  if (!admitted) return [];
  const asks = new Map<string, OwedPendingAsk>();
  const answered = new Set<string>();
  for (const p of row.people) {
    if (!admitted.has(p.person)) continue;
    for (const [method, owed] of Object.entries(p.methods)) {
      const key = `${method}\0${owed.value}`;
      if (owed.asked) {
        const wait = Date.parse(owed.asked.again_at) - nowMs;
        if (wait > 0 && wait <= RETRY_ASK_AGAIN_DAYS * DAY_MS) answered.add(key);
      }
      if (!owedPersonAtFloor(p)) continue;
      const ask = asks.get(key) ?? { method, value: owed.value, people: [], mayHave: [] };
      ask.people.push(p.person);
      if (owed.reached !== 'no') ask.mayHave.push(p.person);
      asks.set(key, ask);
    }
  }
  return [...asks].filter(([key]) => !answered.has(key)).map(([, ask]) => ask).sort((a, b) => a.method.localeCompare(b.method));
}

/** Record Keep trying or Remind me on the people the question counted. The tries themselves don't change. */
export function answerOwedPendingAsk(row: OwedUpdatesRow, input: { method: string; value: string; people: readonly string[]; choice: OwedAskChoice; nowMs: number }): OwedUpdatesRow {
  const counted = new Set(input.people);
  const again_at = new Date(input.nowMs + (input.choice === 'keep' ? RETRY_ASK_AGAIN_DAYS : RETRY_REMIND_DAYS) * DAY_MS).toISOString();
  return withPeople(row, row.people.map((p) => {
    const held = p.methods[input.method];
    if (!counted.has(p.person) || !held || held.value !== input.value) return p;
    return personWithMethods(p, { ...p.methods, [input.method]: { ...held, asked: { choice: input.choice, again_at } } });
  }));
}

/** Whether this owed value may go out against the card value. The card can stop a value; it never supplies one. */
export function owedValueAllowed(owed: OwedMethodValue, cardValue: string): boolean {
  return cardValue === owed.value || owed.keep_for === cardValue;
}

/** First method/value whose card value matches neither the owed value nor the keep-sending pair. */
export function owedPermissionQuestion(row: OwedUpdatesRow, cardValues: (method: string) => string): { method: string; owedValue: string; people: number } | null {
  const byMethod = new Map<string, { owedValue: string; people: Set<string> }>();
  for (const p of row.people) {
    for (const [method, owed] of Object.entries(p.methods)) {
      if (owedValueAllowed(owed, cardValues(method))) continue;
      const held = byMethod.get(method) ?? { owedValue: owed.value, people: new Set<string>() };
      if (held.owedValue === owed.value) held.people.add(p.person);
      byMethod.set(method, held);
    }
  }
  const first = [...byMethod.entries()].sort(([a], [b]) => a.localeCompare(b))[0];
  return first ? { method: first[0], owedValue: first[1].owedValue, people: first[1].people.size } : null;
}

/** Answer "Keep sending" for every entry of method+owedValue. The pair includes the card value shown when the owner answered. */
export function keepSendingOwedValue(row: OwedUpdatesRow, input: { method: string; owedValue: string; cardValue: string }): OwedUpdatesRow {
  return withPeople(row, row.people.map((p) => {
    const held = p.methods[input.method];
    if (!held || held.value !== input.owedValue) return p;
    return personWithMethods(p, { ...p.methods, [input.method]: { ...held, keep_for: input.cardValue } });
  }));
}

/** Does every method this person is owed currently have permission to go out? */
export function owedPersonMayGoOut(p: OwedPerson, cardValues: (method: string) => string): boolean {
  return Object.entries(p.methods).every(([method, owed]) => owedValueAllowed(owed, cardValues(method)));
}

export interface OwedLiveCountInput {
  row: OwedUpdatesRow;
  /** The exact method/value this status belongs to; another change's row never moves these numbers. */
  method: string;
  value?: string;
  /** Canonical people in the first send's audience. */
  people: readonly string[];
  acceptedPeople?: readonly string[];
  /** People for whom a later retry outcome line records an accepting answer. */
  acceptedAnswerPeople?: readonly string[];
  waitingPeople?: readonly string[];
  total?: number;
  initial?: number;
  /** Canonical people still present and unblocked in the book. Null means the book could not be read, so no one is filtered out. */
  admittedPeople?: ReadonlySet<string> | null;
}

/**
 * The live Sent-to-a-of-n count. a and b come from exact people and exact row membership, never frozen first-batch totals;
 * a person blocked or removed leaves both sides because the caller's admitted set no longer holds them. a + b = n by construction.
 */
export function owedLiveCounts(input: OwedLiveCountInput): { accepted: number; waiting: number; total: number } {
  const admittedNow = (people: Iterable<string>) => {
    const unique = [...new Set(people)];
    return input.admittedPeople ? unique.filter((person) => input.admittedPeople!.has(person)) : unique;
  };
  const exactStillOwed = new Set(
    input.row.people
      .filter((p) => input.value !== undefined && p.methods[input.method]?.value === input.value)
      .map((p) => p.person),
  );
  const audience = admittedNow(input.people);
  const audienceSet = new Set(audience);
  // Only an accepting answer counts as sent. Row departure is ambiguous: stop/forget/give-up/newer-value/removal
  // all leave the row too, and those people leave n rather than being promoted into the numerator.
  const answeredAccepted = new Set(admittedNow([...(input.acceptedPeople ?? []), ...(input.acceptedAnswerPeople ?? [])]).filter((person) => audienceSet.has(person)));
  const waitingBasis = input.waitingPeople ? admittedNow(input.waitingPeople) : audience.filter((person) => !answeredAccepted.has(person));
  const waitingNow = input.value !== undefined
    ? waitingBasis.filter((person) => exactStillOwed.has(person) && !answeredAccepted.has(person)).length
    : waitingBasis.filter((person) => !answeredAccepted.has(person)).length;
  const acceptedNow = answeredAccepted.size;
  return { accepted: acceptedNow, waiting: waitingNow, total: acceptedNow + waitingNow };
}

export function copyRow(row: OwedUpdatesRow): OwedUpdatesRow {
  return clone(row);
}
