// src/lib/identity/reseal-people.ts
// The rows of ONE owner whose NAME is made from a person and the unlock password: Know rows, pair rows, stops, held key changes, and the two records that list such names inside.
// Pure: rows in, writes or a refusal out. It touches no store, and nothing calls it yet.
//
// A Know row, a pair row and a stop do NOT say whose they are, not even inside the seal. So everybody the owner's records know is given first, the OLD name of each is made, and a row is
// theirs when its name is. What matches nobody:
//   a Know row          is left out and counted: nobody would read it, and a list that is gone only makes the next one a full one
//   a pair row, a stop  REFUSES. A stop must not vanish, and under its old name nothing finds it any more
//   a confirmed request is left out and counted: "not confirmed" is the safe side
// A held key change says inside whose it is (`did`).

import { resealAnswer, type Opened } from './reseal-rules';

const KNOW = ['know-session', 'know-run', 'know-table', 'know-held', 'know-viewer'] as const;
export type KnowEntry = (typeof KNOW)[number];
export type PeopleEntry = KnowEntry | 'beacon-pair-rows' | 'beacon-latch-rows' | 'beacon-confirmed' | 'identity-hold-rows' | 'identity-hold-index';

/** A stored row: which entry of the table it is, the start of its key up to the name, and the name. The two records that lie under the owner's id alone have the name ''. */
export interface NamedRow { readonly entry: PeopleEntry; readonly prefix: string; readonly name: string; readonly value: unknown }
type MakeName = (person: string) => Promise<string>;
export interface PeopleNames { readonly know: MakeName; readonly pair: MakeName; readonly hold: MakeName }
export interface PeopleResealDeps {
  readonly old: PeopleNames;
  readonly fresh: PeopleNames;
  /** Opens under the OLD key. Throws only when it can't tell: that proves nothing about the row, and the whole change stops. */
  readonly open: (entry: PeopleEntry, key: string, raw: unknown) => Promise<{ is: 'opens'; value: unknown } | { is: Exclude<Opened, 'opens'> }>;
  /** Seals under the NEW key. */
  readonly seal: (entry: PeopleEntry, key: string, value: unknown) => Promise<unknown>;
}
type Counts = Readonly<Partial<Record<PeopleEntry, number>>>;
export type PeopleReseal =
  | { readonly ok: true; readonly writes: ReadonlyArray<{ key: string; value: unknown }>; readonly deletes: readonly string[]; readonly kept: Counts; readonly leftOut: Counts }
  /** `nobody`: the row opens, and no record of the owner says whose it is. */
  | { readonly ok: false; readonly refusedBy: PeopleEntry; readonly why: 'shut' | 'nobody' };

/** The input of the hold index's own check value (identity-hold-store.ts HOLD_NAMES_INPUT). */
const HOLD_NAMES_INPUT = 'identity-hold-names\u0000';
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const isKnow = (e: PeopleEntry): e is KnowEntry => (KNOW as readonly string[]).includes(e);
class Refused extends Error { constructor(readonly by: PeopleEntry, readonly why: 'shut' | 'nobody') { super(`refused by ${by}: ${why}`); } }

export async function resealPeopleRows(rows: readonly NamedRow[], people: Iterable<string>, deps: PeopleResealDeps): Promise<PeopleReseal> {
  const byKnow = new Map<string, string>();
  const byPair = new Map<string, string>();
  for (const person of new Set(people)) {
    byKnow.set(await deps.old.know(person), person);
    byPair.set(await deps.old.pair(person), person);
  }
  const writes = new Map<string, unknown>();
  const deletes: string[] = [];
  const kept: Partial<Record<PeopleEntry, number>> = {};
  const leftOut: Partial<Record<PeopleEntry, number>> = {};
  const count = (into: Partial<Record<PeopleEntry, number>>, e: PeopleEntry, n = 1) => { if (n > 0) into[e] = (into[e] ?? 0) + n; };
  const write = async (row: NamedRow, name: string, value: unknown) => {
    const key = row.prefix + name;
    if (writes.has(key)) throw new Error('people reseal: two rows would get one name');
    writes.set(key, await deps.seal(row.entry, key, value));
  };
  /** old row id -> new row id of every held key change, for the index that lists them. */
  const holds = new Map<string, string>();

  try {
    // The index comes last: it is written from what its rows became.
    for (const row of [...rows.filter((r) => r.entry !== 'identity-hold-index'), ...rows.filter((r) => r.entry === 'identity-hold-index')]) {
      const { entry } = row;
      const key = row.prefix + row.name;
      const read = await deps.open(entry, key, row.value);
      let opened: Opened = read.is;
      const value = read.is === 'opens' ? read.value : undefined;
      // A record that opens and isn't in a shape that can be made again inside counts as shut.
      if (opened === 'opens') {
        if (entry === 'beacon-pair-rows' && !(isObj(value) && value.pairId === row.name)) opened = 'shut';
        if (entry === 'identity-hold-rows' && !(isObj(value) && typeof value.did === 'string' && (await deps.old.hold(value.did)) === row.name)) opened = 'shut';
        if (entry === 'identity-hold-index' && !(isObj(value) && isObj(value.rows) && value.names === (await deps.old.hold(HOLD_NAMES_INPUT)) && Object.keys(value.rows).every((id) => holds.has(id)))) opened = 'shut';
      }
      const answer = resealAnswer(entry, opened);
      if (answer === 'keep') { count(kept, entry); continue; }
      if (answer === 'leave-out') { count(leftOut, entry); deletes.push(key); continue; }
      if (answer !== 'carry') throw new Refused(entry, 'shut');
      deletes.push(key);

      if (isKnow(entry)) {
        const person = byKnow.get(row.name);
        if (person === undefined) count(leftOut, entry);
        else await write(row, await deps.fresh.know(person), value);
      } else if (entry === 'beacon-pair-rows' || entry === 'beacon-latch-rows') {
        const cut = row.name.lastIndexOf(':') + 1; // a stop's name begins with who set it
        const person = byPair.get(row.name.slice(cut));
        if (person === undefined) throw new Refused(entry, 'nobody');
        const pairId = await deps.fresh.pair(person);
        await write(row, row.name.slice(0, cut) + pairId, entry === 'beacon-pair-rows' ? { ...(value as object), pairId } : value);
      } else if (entry === 'beacon-confirmed') {
        if (!isObj(value)) { await write(row, row.name, value); continue; } // not a list: sealed again as it is, or it would stay open to the old password
        const next: Record<string, unknown> = {};
        for (const [pairId, said] of Object.entries(value)) {
          const person = byPair.get(pairId);
          if (person === undefined) count(leftOut, entry);
          else next[await deps.fresh.pair(person)] = said;
        }
        await write(row, row.name, next);
      } else if (entry === 'identity-hold-rows') {
        const id = await deps.fresh.hold((value as { did: string }).did);
        holds.set(row.name, id);
        await write(row, id, value);
      } else {
        const index = value as { rows: Record<string, unknown> };
        await write(row, row.name, { ...index, names: await deps.fresh.hold(HOLD_NAMES_INPUT), rows: Object.fromEntries(Object.entries(index.rows).map(([id, r]) => [holds.get(id)!, r])) });
      }
    }
  } catch (e) {
    if (e instanceof Refused) return { ok: false, refusedBy: e.by, why: e.why };
    throw e;
  }
  return { ok: true, writes: [...writes].map(([key, value]) => ({ key, value })), deletes: deletes.filter((k) => !writes.has(k)), kept, leftOut };
}
