// src/lib/identity/reseal-carrier.ts
// The update carrier's rows of ONE owner, named and sealed again for a new unlock password. Pure: rows in, writes or a refusal out. It touches no store, and nothing calls it yet.
//
// Every name holds a generation made from the password, and most hold a tag of the person too, so no row can be carried as it is. What a name is about stands INSIDE the seal: a row whose
// contents don't give the name it lies under counts as one that doesn't open.
//
// Three things would go wrong in silence, and each has its rule here:
//  - THE DUE INDEX. An absent shard reads as "nothing is due", so a stop that is owed would never be sent. An entry keeps its time and moves to the shard of its NEW tag. For a shard that
//    doesn't open, every row that belongs to it is due at once.
//  - THE CANARY. Absent beside rows, or shut, it means "the key is in doubt": no reset may be decided then. A new one would end that doubt without an answer, so the change refuses.
//  - A RESET LOG that doesn't open is written full. Whose it is, only the carrier row beside it can say, and a reset deletes that row. Without it the change refuses: left out, the log
//    would give back resets that were used.

import { resealAnswer, type Opened } from './reseal-rules';

export interface StoredText { readonly key: string; readonly value: unknown }
export type CarrierEntry = 'carrier-row' | 'carrier-relink' | 'carrier-count' | 'carrier-resets' | 'carrier-owner' | 'carrier-canary' | 'carrier-restored' | 'carrier-due' | 'carrier-sent' | 'carrier-parting' | 'carrier-era';

export interface CarrierResealDeps {
  /** HMAC of a text under the owner's carrier key, 64 hex: the old key's and the new one's. */
  readonly oldTag: (text: string) => Promise<string>;
  readonly newTag: (text: string) => Promise<string>;
  /** Opens a stored text under the OLD key. Throws only when it can't tell; that proves nothing about the row, so the whole change stops. */
  readonly open: (aad: string, raw: unknown) => Promise<{ is: 'opens'; value: unknown } | { is: Exclude<Opened, 'opens'> }>;
  /** Seals under the NEW key. */
  readonly seal: (aad: string, value: unknown) => Promise<string>;
  readonly now: number;
}
export type CarrierReseal =
  | { readonly ok: true; readonly writes: ReadonlyArray<{ key: string; value: string }>; readonly deletes: readonly string[]; readonly leftOut: Readonly<Partial<Record<CarrierEntry, number>>>; readonly tightened: Readonly<Partial<Record<CarrierEntry, number>>> }
  | { readonly ok: false; readonly refusedBy: CarrierEntry };

const GEN_INPUT = '\u0000carrier-generation';
const RESETS_KEPT = 16;
const SHARD = /^[0-9a-f]$/;
const ROW_ID = /^([^\u0000]+):([0-9a-f]{32})$/; // the LAST colon: a key id holds none
const ONE_PER_OWNER: ReadonlySet<CarrierEntry> = new Set(['carrier-owner', 'carrier-canary', 'carrier-restored', 'carrier-sent', 'carrier-parting']);
const FAMILIES: readonly CarrierEntry[] = ['carrier-row', 'carrier-relink', 'carrier-count', 'carrier-resets', 'carrier-owner', 'carrier-canary', 'carrier-restored', 'carrier-due', 'carrier-sent', 'carrier-parting', 'carrier-era'];

const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const familyKey = (entry: CarrierEntry, owner: string) => `${entry.replace('-', '_')}:${owner}:`;
/** What the seal of a carrier row names: its own key, with the family written with a hyphen. */
const aadOf = (entry: CarrierEntry, key: string) => `${entry}:${key.slice(key.indexOf(':') + 1)}`;

class Refused extends Error { constructor(readonly by: CarrierEntry) { super(`refused by ${by}`); } }

export async function resealCarrierRows(owner: string, rows: readonly StoredText[], deps: CarrierResealDeps): Promise<CarrierReseal> {
  const oldGen = (await deps.oldTag(GEN_INPUT)).slice(0, 16);
  const newGen = (await deps.newTag(GEN_INPUT)).slice(0, 16);
  const writes = new Map<string, string>();
  const leftOut: Partial<Record<CarrierEntry, number>> = {};
  const tightened: Partial<Record<CarrierEntry, number>> = {};
  const count = (into: Partial<Record<CarrierEntry, number>>, entry: CarrierEntry) => { into[entry] = (into[entry] ?? 0) + 1; };

  /** What comes after the generation in a row's name, from what the row says about itself. null = it doesn't say it. */
  const suffixOf = async (entry: CarrierEntry, v: unknown, tag: (text: string) => Promise<string>): Promise<string | null> => {
    if (ONE_PER_OWNER.has(entry)) return '';
    if (!isObj(v)) return null;
    if (entry === 'carrier-row' || entry === 'carrier-resets') {
      const m = typeof v.id === 'string' ? ROW_ID.exec(v.id) : null;
      return m ? `:${await tag(m[1])}:${m[2]}` : null;
    }
    if (entry === 'carrier-count') return typeof v.keyId === 'string' ? `:${v.keyId}` : null;
    return typeof v.peer === 'string' && v.peer.length > 0 && !v.peer.includes('\u0000') ? `:${await tag(v.peer)}` : null; // relink, era
  };
  const write = async (entry: CarrierEntry, suffix: string, value: unknown) => {
    const key = `${familyKey(entry, owner)}${newGen}${suffix}`;
    if (writes.has(key)) throw new Error('carrier reseal: two rows would get one name');
    writes.set(key, await deps.seal(aadOf(entry, key), value));
  };

  const byFamily = new Map<CarrierEntry, StoredText[]>(FAMILIES.map((f) => [f, []]));
  for (const row of rows) {
    const entry = FAMILIES.find((f) => row.key.startsWith(familyKey(f, owner)));
    if (!entry) throw new Error('carrier reseal: a row that is not this owner\'s carrier row');
    byFamily.get(entry)!.push(row);
  }

  /** The row ids that stand in the carrier rows, each by its old `tag:keyId`. Filled first: the reset logs and the due index ask it. */
  const idAt = new Map<string, string>();
  const shutLogs: string[] = [];
  const due = new Map<string, number>(); // row id -> when it must be looked at again
  const shutShards: string[] = [];

  try {
    if (byFamily.get('carrier-row')!.length > 0 && byFamily.get('carrier-canary')!.length === 0) throw new Refused('carrier-canary');
    for (const entry of FAMILIES) {
      for (const { key, value: raw } of byFamily.get(entry)!) {
        const at = key.slice(familyKey(entry, owner).length);
        const read = await deps.open(aadOf(entry, key), raw);
        let opened: Opened = read.is;
        const value = read.is === 'opens' ? read.value : undefined;
        if (entry === 'carrier-due') {
          const digit = at.slice(oldGen.length + 1);
          const entries = isObj(value) && isObj(value.due) ? Object.values(value.due) : null;
          const sound = at === `${oldGen}:${digit}` && SHARD.test(digit) && isObj(value) && value.shard === parseInt(digit, 16) && entries !== null
            && entries.every((e) => isObj(e) && typeof e.id === 'string' && typeof e.at === 'number' && Number.isFinite(e.at));
          if (opened === 'opens' && !sound) opened = 'shut';
          const answer = resealAnswer(entry, opened);
          if (answer === 'refuse') throw new Refused(entry);
          if (answer === 'carry') for (const e of entries as Array<{ id: string; at: number }>) due.set(e.id, Math.min(e.at, due.get(e.id) ?? e.at)); // named twice: the earlier time
          else { shutShards.push(at.slice(-1)); count(tightened, entry); }
          continue;
        }
        if (opened === 'opens') {
          const was = await suffixOf(entry, value, deps.oldTag);
          if (was === null || at !== `${oldGen}${was}`) opened = 'shut';
        }
        const answer = resealAnswer(entry, opened);
        if (answer === 'carry') {
          await write(entry, (await suffixOf(entry, value, deps.newTag))!, value);
          if (entry === 'carrier-row') idAt.set(at.slice(oldGen.length + 1), (value as { id: string }).id);
        } else if (answer === 'leave-out') count(leftOut, entry);
        else if (answer === 'full') shutLogs.push(at);
        else throw new Refused(entry);
      }
    }

    for (const at of shutLogs) {
      const id = at.startsWith(`${oldGen}:`) ? idAt.get(at.slice(oldGen.length + 1)) : undefined;
      if (id === undefined) throw new Refused('carrier-resets');
      await write('carrier-resets', (await suffixOf('carrier-resets', { id }, deps.newTag))!, { v: 1, id, at: new Array(RESETS_KEPT).fill(deps.now) });
      count(tightened, 'carrier-resets');
    }

    const shards = new Map<string, Record<string, { id: string; at: number }>>();
    const known = new Set(idAt.values());
    for (const id of due.keys()) if (!known.has(id)) due.delete(id); // an entry whose row isn't there names nothing
    for (const [oldEntry, id] of idAt) if (shutShards.includes(oldEntry[0])) due.set(id, 0);
    for (const [id, at] of due) {
      const entryKey = (await suffixOf('carrier-row', { id }, deps.newTag))!.slice(1);
      shards.set(entryKey[0], { ...shards.get(entryKey[0]), [entryKey]: { id, at } });
    }
    for (const [digit, map] of shards) await write('carrier-due', `:${digit}`, { v: 1, shard: parseInt(digit, 16), due: map });
  } catch (e) {
    if (e instanceof Refused) return { ok: false, refusedBy: e.by };
    throw e;
  }
  return { ok: true, writes: [...writes].map(([key, value]) => ({ key, value })), deletes: rows.map((r) => r.key).filter((k) => !writes.has(k)), leftOut, tightened };
}
