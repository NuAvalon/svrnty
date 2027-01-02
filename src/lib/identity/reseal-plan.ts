// src/lib/identity/reseal-plan.ts
// A new unlock password: every row that hangs on the old one, sealed and named again. This file only PLANS. Rows and two sets of keys in, the writes and deletes of ONE transaction out, or a
// refusal. It touches no store, and nothing calls it yet.
//
// Every row that was read has exactly ONE end: overwritten, deleted (its contents stand under a new name, or it was left out and counted), or left byte for byte. closeTheCount() holds the
// plan to that; a row without an end, or with two, throws, and nothing is written.
//
// Which rows there are is never decided here: the table says it (sealed-stores.ts). A row the table doesn't know stops the change, because nobody can say whether it hangs on the password.
// An owner none of whose sealed rows opens is there under ANOTHER password: not touched, and the answer says so only as a number, for no line on a screen may name them.

import {
  blindFingerprint, buildOwnerKitAAD, CONTACT_ENC_VERSION, type ContactCryptoKeys, decryptContactRecord, decryptHeldShardRecord, deriveCarrierRowIdKey, deriveGateDocumentRowIdKey, deriveHoldRowIdKey,
  deriveKnowRowIdKey, deriveOwnerIndexKey, encryptContactRecord, encryptHeldShardRecord, HELD_SHARD_ENC_VERSION, OWNER_KIT_ENC_VERSION, type OwnerKitStore,
} from './contact-crypto';
import { queueSealedAs } from '../sync/inbox-queue';
import { beaconPairId } from '../trust/beacon-pair-id';
import { owedBody } from '../trust/know-owed';
import { canonicalPersonId } from '../trust/person-id';
import { resealBook } from './reseal-book';
import { type CarrierEntry, resealCarrierRows } from './reseal-carrier';
import { type PeopleEntry, type PeopleNames, resealPeopleRows } from './reseal-people';
import { type Opened, resealAnswer, type RESEAL_RULES } from './reseal-rules';
import { entriesOfRow, type StoredThing } from './sealed-stores';

type Row = Record<string, unknown>;
/** A row as it lies in the main database: its object store, its key there, and the row. */
export interface PlanRow { readonly store: string; readonly key: string; readonly row: Row }
export interface PasswordKeys { readonly session: CryptoKey; readonly names: ContactCryptoKeys }
export interface ResealInput {
  /** EVERY row of every object store of the main database. */
  readonly rows: readonly PlanRow[];
  readonly old: PasswordKeys;
  readonly fresh: PasswordKeys;
  /** The salt of the unlock password, as the key rows carry it. A change keeps it. */
  readonly salt: string;
  readonly now: number;
  /** What the seal of each one-row record names: OWNER_SEALED_SETTINGS and OWNER_SEALED_CACHES. */
  readonly records: ReadonlyArray<{ readonly name: string; readonly recordId: string }>;
  /** Every full id a contact stands for (personIdsOfRow). */
  readonly personIds: (contact: Row) => Promise<readonly string[]>;
  /** Whom the waiting document proves, or null when it proves nobody. */
  readonly personOfDocument: (value: unknown) => string | null;
  /** The name an invite's answers are sealed as, from the key of their row; null for a key this app doesn't write. */
  readonly meetAnswerSealedAs: (owner: string, key: string) => string | null;
}
type SealedEntry = keyof typeof RESEAL_RULES;
type Counts = Partial<Record<string, number>>;
export type ResealPlan =
  | {
    readonly ok: true;
    readonly writes: readonly PlanRow[];
    readonly deletes: ReadonlyArray<{ readonly store: string; readonly key: string }>;
    /** Sealed rows that didn't open. Their sealed bytes stay as they are; only a contact's index beside them is made new. */
    readonly kept: Counts;
    /** Rows that were never sealed. They stay as they are. */
    readonly neverSealed: Counts;
    readonly leftOut: Counts;
    readonly tightened: Counts;
    /** Sources of the list of people that couldn't be opened: with one of them here, a row may have been left out because its person wasn't known. */
    readonly peopleMissing: readonly string[];
    readonly damagedBooks: readonly string[];
    readonly owners: number;
    /** Identities on this device that are under another password. */
    readonly untouchedOwners: number;
    /** Ids that rows name as their owner and that are no identity on this device: nothing of theirs opens. */
    readonly strayOwners: number;
  }
  | { readonly ok: false; readonly refusedBy: string; readonly why: 'shut' | 'nobody' | 'no-marker' | 'unknown-row' };

class Refused extends Error { constructor(readonly by: string, readonly why: 'shut' | 'nobody' | 'no-marker' | 'unknown-row') { super(`refused by ${by}: ${why}`); } }

const KEY_STORES: Readonly<Record<string, string | null>> = { keys: 'privateKey', pq_keys: 'bundle', vaults: 'vault', shards: 'shards_data', device_mailbox: null, mailbox_auth: null };
const KEY_ROW_VERSION = 1;
const CARRIER: ReadonlySet<string> = new Set<CarrierEntry>(['carrier-row', 'carrier-relink', 'carrier-count', 'carrier-resets', 'carrier-owner', 'carrier-canary', 'carrier-restored', 'carrier-due', 'carrier-sent', 'carrier-parting', 'carrier-era']);
const PEOPLE: ReadonlySet<string> = new Set<PeopleEntry>(['know-session', 'know-run', 'know-table', 'know-held', 'know-viewer', 'beacon-pair-rows', 'beacon-latch-rows', 'beacon-confirmed', 'identity-hold-rows', 'identity-hold-index']);
/** Records whose value is JSON text, and what their seal names. The others hold an object. */
const TEXT_SEALS: Readonly<Record<string, (owner: string, key: string) => string>> = {
  'know-viewer-count': (o) => `know-viewer-count:${o}`,
  'know-token': (o) => `know-token:${o}`,
  'know-clock': (o) => `know-clock:${o}`,
  'know-owed': (o) => `know-owed:${o}`,
  'know-lap': (o) => `know-lap:${o}`,
  'own-document': (_o, k) => k,
  'gate-document-rows': (_o, k) => k,
  'gate-claim-rows': (_o, k) => `gate-claim:${k}`,
  'gate-claim-salt': () => 'gate-claim-salt:v1',
  'inbox-queue-state': () => queueSealedAs('state', 0),
  'inbox-queue-pages': (o, k) => queueSealedAs('page', Number(k.slice(`inq:${o}:`.length))),
};
const PEOPLE_SEALS: Readonly<Record<string, (owner: string, name: string) => string>> = {
  'know-session': (o, n) => `know-session:${o}:${n}`,
  'know-run': (o, n) => `know-run:${o}:${n}`,
  'know-table': (o, n) => `know-table:${o}:${n}`,
  'know-held': (o, n) => `know-held:${o}:${n}`,
  'know-viewer': (o, n) => `know-viewer:${o}:${n}`,
  'beacon-pair-rows': (o, n) => `beacon-pair:${o}:${n}`,
  'beacon-latch-rows': (o, n) => `beacon-latch:${o}:${n}`,
  'identity-hold-rows': (o, n) => `identity-hold:${o}:${n}`,
};
/** Records that name people, and where. */
const PEOPLE_IN: Readonly<Record<string, (v: unknown) => unknown[]>> = {
  suppression: (v) => (v as { persons: unknown[] }).persons,
  'removed-contacts': (v) => v as unknown[],
  'trust-grants': (v) => v as unknown[],
  'pair-keys': (v) => (v as Row[]).map((e) => e.peer),
  'second-sets': (v) => (v as Row[]).map((e) => e.peer),
  'gate-passes': (v) => (v as { passes: Row[] }).passes.map((e) => e.peer), // the book: its highest number beside the list
  'gate-outbound-passes': (v) => (v as Row[]).map((e) => e.peer),
};

const isObj = (x: unknown): x is Row => !!x && typeof x === 'object' && !Array.isArray(x);
const b64 = (b: Uint8Array) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));
/** In the form of a contact's index, and about nobody. */
const randomIndex = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const isNeverSealed = (row: Row) => row.enc_version === undefined && row.ciphertext === undefined;
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hmacHex = async (key: CryptoKey, text: string) => Array.from(new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text))), (x) => x.toString(16).padStart(2, '0')).join('');
/** Did the row itself refuse? Anything else (the engine failed, the key was gone) says nothing about it, and the change stops. */
const isShut = (e: unknown) => ['OperationError', 'InvalidCharacterError'].includes(String((e as { name?: unknown } | null)?.name)) || e instanceof SyntaxError;
type Read = { is: 'opens'; value: unknown } | { is: Exclude<Opened, 'opens'> };
const SHUT: Read = { is: 'shut' };
const attempt = async (f: () => Promise<unknown>): Promise<Read> => { try { return { is: 'opens', value: await f() }; } catch (e) { if (isShut(e)) return SHUT; throw e; } };

async function openPayload(key: CryptoKey, sealedAs: string, owner: string, raw: unknown, text: boolean): Promise<Read> {
  let p = raw;
  if (text) { if (typeof raw !== 'string') return SHUT; try { p = JSON.parse(raw); } catch { return SHUT; } }
  if (!isObj(p)) return SHUT;
  if (typeof p.enc_version === 'number' && p.enc_version > CONTACT_ENC_VERSION) return { is: 'newer' };
  if (typeof p.iv !== 'string' || typeof p.ciphertext !== 'string' || (p.enc_version !== undefined && p.enc_version !== CONTACT_ENC_VERSION)) return SHUT;
  const sealed = { iv: p.iv, ciphertext: p.ciphertext, enc_version: p.enc_version as number | undefined };
  return attempt(() => decryptContactRecord(key, sealedAs, owner, sealed));
}
async function sealPayload(key: CryptoKey, sealedAs: string, owner: string, value: unknown, text: boolean): Promise<unknown> {
  const p = await encryptContactRecord(key, sealedAs, owner, value);
  return text ? JSON.stringify(p) : p;
}

const aadOfKeyRow = (store: string, owner: string, version: unknown) => (version === OWNER_KIT_ENC_VERSION ? { additionalData: buildOwnerKitAAD(store as OwnerKitStore, owner) as BufferSource } : {});
const newestKeyRow = (store: string) => (store === 'vaults' || store === 'shards' ? OWNER_KIT_ENC_VERSION : KEY_ROW_VERSION);
/** A key row's contents stay the bytes they are: nothing here reads a key. */
async function openKeyRow(key: CryptoKey, store: string, owner: string, r: Row): Promise<Read> {
  const v = r.enc_version;
  if (typeof v === 'number' && v > newestKeyRow(store)) return { is: 'newer' };
  if ((v !== KEY_ROW_VERSION && v !== newestKeyRow(store)) || typeof r.salt !== 'string' || typeof r.iv !== 'string' || typeof r.ciphertext !== 'string') return SHUT;
  const { iv, ciphertext } = r as { iv: string; ciphertext: string };
  return attempt(async () => new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), ...aadOfKeyRow(store, owner, v) }, key, unb64(ciphertext))));
}

/** Whose row is it? The rest of the key for one row per owner; up to the next colon for a family. */
function ownerOf(thing: StoredThing, r: PlanRow): string | null {
  const at = thing.at;
  if (at.in === 'store') return String(at.store === 'contacts' ? r.row.owner_fingerprint : at.store === 'held_shards' ? r.row.holder_fingerprint : r.key);
  if (at.in === 'setting') return r.key.slice(at.prefix.length);
  if (at.in === 'family') return r.key.slice(at.prefix.length).split(':')[0];
  return null;
}

interface Mine { readonly thing: StoredThing; readonly r: PlanRow }

export async function planReseal(input: ResealInput): Promise<ResealPlan> {
  const { old, fresh } = input;
  const recordIds = new Map(input.records.map((x) => [x.name, x.recordId]));
  const at = (store: string, key: string) => `${store}\u0000${key}`;
  const writes = new Map<string, PlanRow>();
  const gone = new Map<string, { store: string; key: string }>();
  const asIs = new Set<string>();
  const kept: Counts = {}, neverSealed: Counts = {}, leftOut: Counts = {}, tightened: Counts = {};
  const peopleMissing = new Set<string>();
  const damagedBooks: string[] = [];
  const count = (into: Counts, name: string, n = 1) => { if (n > 0) into[name] = (into[name] ?? 0) + n; };
  const addAll = (into: Counts, from: Counts) => { for (const [k, n] of Object.entries(from)) count(into, k, n); };
  const write = (store: string, key: string, row: Row) => {
    if (writes.has(at(store, key))) throw new Error('reseal: two rows would get one name');
    writes.set(at(store, key), { store, key, row });
  };
  const drop = (r: { store: string; key: string }) => { gone.set(at(r.store, r.key), { store: r.store, key: r.key }); };
  const leave = (r: PlanRow) => { asIs.add(at(r.store, r.key)); };

  /** What the seal of a one-row record or a row of text names. null = a key this app doesn't write. */
  const sealOf = (name: string, owner: string, key: string): { as: string; text: boolean } | null => {
    if (name in TEXT_SEALS) {
      if (name === 'inbox-queue-pages' && !/^\d+$/.test(key.slice(`inq:${owner}:`.length))) return null;
      return { as: TEXT_SEALS[name](owner, key), text: true };
    }
    if (name === 'meet-answer-rows') { const as = input.meetAnswerSealedAs(owner, key); return as === null ? null : { as, text: false }; }
    const id = recordIds.get(name);
    if (id === undefined) throw new Error(`reseal: nothing says what the seal of '${name}' names`);
    return { as: id, text: false };
  };
  const peopleSealOf = (entry: PeopleEntry, owner: string, key: string) => (entry in PEOPLE_SEALS
    ? { as: PEOPLE_SEALS[entry](owner, key.slice(key.indexOf(':') + 1 + owner.length + 1)), text: true }
    : { as: sealOf(entry, owner, key)!.as, text: false });
  const openAny = async ({ thing, r }: Mine, owner: string): Promise<Read | null> => {
    if (thing.lost === undefined && !CARRIER.has(thing.name)) return null;
    if (r.store in KEY_STORES) {
      const read = await openKeyRow(old.session, r.store, owner, r.row);
      if (read.is === 'opens') keyBytes.push(read.value as Uint8Array);
      return read;
    }
    if (r.store === 'contacts') return isObj(r.row) && r.row.enc_version !== undefined ? openPayload(old.session, r.key, owner, r.row, false) : null;
    if (r.store === 'held_shards') return openHeld(r, owner);
    if (CARRIER.has(thing.name)) return openPayload(old.session, `${thing.name}:${r.key.slice(r.key.indexOf(':') + 1)}`, owner, r.row.value, true);
    const s = PEOPLE.has(thing.name) ? peopleSealOf(thing.name as PeopleEntry, owner, r.key) : sealOf(thing.name, owner, r.key);
    return s === null ? SHUT : openPayload(old.session, s.as, owner, r.row.value, s.text);
  };
  const openHeld = (r: PlanRow, owner: string): Promise<Read> | Read => {
    const { enc_version: v, iv, ciphertext } = r.row;
    if (typeof v === 'number' && v > HELD_SHARD_ENC_VERSION) return { is: 'newer' };
    if (v !== HELD_SHARD_ENC_VERSION || typeof iv !== 'string' || typeof ciphertext !== 'string') return SHUT;
    return attempt(() => decryptHeldShardRecord(old.session, r.key, owner, { iv, ciphertext, enc_version: v }));
  };

  /** What the key rows hold, in the clear. Wiped on every way out. */
  const keyBytes: Uint8Array[] = [];

  try {
    const byOwner = new Map<string, Mine[]>();
    for (const r of input.rows) {
      const things = entriesOfRow(r.store, r.key);
      if (things.length !== 1) throw new Refused(r.store, 'unknown-row');
      const thing = things[0];
      const sealed = thing.lost !== undefined || thing.special === 'made-again';
      const owner = sealed ? ownerOf(thing, r) : null;
      if (owner === null) { leave(r); continue; } // plain, or carried byte for byte
      byOwner.set(owner, [...(byOwner.get(owner) ?? []), { thing, r }]);
    }
    const marked = new Set(input.rows.filter((r) => r.store === 'settings' && r.key.startsWith('index_v2:')).map((r) => r.key.slice('index_v2:'.length)));

    const identities = new Set(input.rows.filter((r) => r.store === 'keys' || r.store === 'identities').map((r) => r.key));

    let owners = 0, untouchedOwners = 0, strayOwners = 0;
    for (const [owner, mine] of byOwner) {
      // Is this owner here under the old password? One row that opens says yes.
      const reads = new Map<Mine, Read | null>();
      for (const m of mine) reads.set(m, await openAny(m, owner));
      const all = [...reads.values()].filter((x): x is Read => x !== null);
      if (!all.some((x) => x.is === 'opens')) {
        const stray = !identities.has(owner);
        if (stray) strayOwners++;
        else if (all.length > 0) untouchedOwners++;
        for (const { r } of mine) {
          // A contact whose owner is no identity here (its owner field is damaged, say) may still have an index made from the OLD password: see "contacts that don't open" below.
          if (stray && r.store === 'contacts' && r.row.ciphertext !== undefined && typeof r.row.fingerprint === 'string') write('contacts', r.key, { ...r.row, fingerprint: randomIndex() });
          else leave(r);
        }
        continue;
      }
      owners++;
      if (!marked.has(owner)) throw new Refused('index-marker', 'no-marker');

      const keysOf = async (k: PasswordKeys) => {
        const [index, know, hold, gate, carrier] = await Promise.all([deriveOwnerIndexKey(k.names, owner), deriveKnowRowIdKey(k.names, owner), deriveHoldRowIdKey(k.names, owner), deriveGateDocumentRowIdKey(k.names, owner), deriveCarrierRowIdKey(k.names, owner)]);
        const people: PeopleNames = { know: (p) => hmacHex(know, p), pair: (p) => beaconPairId(index, p), hold: (p) => hmacHex(hold, p) };
        return { index, people, gate: (p: string) => hmacHex(gate, p), carrier: (t: string) => hmacHex(carrier, t) };
      };
      const [was, now] = await Promise.all([keysOf(old), keysOf(fresh)]);
      const people = new Set<string>();

      // ── the contact book ──
      const contacts = mine.filter((m) => m.r.store === 'contacts');
      const check = mine.find((m) => m.thing.name === 'contact-manifest');
      const book = await resealBook(owner, contacts.map((m) => m.r.row), check?.r.row.value, { session: old.session, index: was.index, manifest: old.names.manifestKey }, { session: fresh.session, index: now.index, manifest: fresh.names.manifestKey });
      if (!book.ok) throw new Refused(book.refusedBy, 'shut');
      const again = new Map(book.rows.map((row) => [String(row.id), row]));
      /** The index is unique in the store. A value two rows would share stays with the first; the other goes in without one, as in any other write of the book. */
      const indexed = new Set<string>();
      const shutContacts: PlanRow[] = [];
      for (const { r } of contacts) {
        const row = again.get(r.key);
        if (row === undefined) { if (isNeverSealed(r.row)) leave(r); else shutContacts.push(r); continue; }
        const { fingerprint: index, ...rest } = row;
        write('contacts', r.key, typeof index === 'string' && indexed.has(index) ? rest : row);
        if (typeof index === 'string') indexed.add(index);
      }
      if (contacts.length !== book.rows.length + book.kept + book.neverSealed) throw new Error('reseal: the contact book lost a row');
      count(kept, 'contacts', book.kept);
      count(neverSealed, 'contacts', book.neverSealed);
      if (book.check === null) { if (check) leave(check.r); }
      else write('settings', `contact_manifest:${owner}`, { ...check?.r.row, key: `contact_manifest:${owner}`, value: book.check });
      if (book.book === 'damaged') {
        damagedBooks.push(owner);
        if (book.kept > 0) peopleMissing.add('contacts');
        const mark = `contact_integrity:${owner}`; // the mark the app already reads (getContactBookIntegrity), in the same transaction as the book
        asIs.delete(at('settings', mark));
        write('settings', mark, { key: mark, value: 'corrupt' });
      }
      for (const c of book.opened) for (const id of await input.personIds(c)) people.add(id);
      // A contact that was never sealed is asked too, or a stop on that person would match nobody and refuse every change for good. A planted one gains nothing: a person on this list only
      // matches names made with the old key, so at most it keeps a stop that is there.
      for (const { r } of contacts) if (isNeverSealed(r.row)) for (const id of await input.personIds(r.row)) people.add(id);

      // ── rows that keep their name, and the waiting documents ──
      for (const m of mine) {
        const { thing, r } = m;
        const name = thing.name;
        if (r.store === 'contacts' || name === 'contact-manifest' || CARRIER.has(name) || PEOPLE.has(name)) continue;
        const plainField = KEY_STORES[r.store];
        if (isNeverSealed(r.row) && ((plainField && r.row[plainField]) || (r.store === 'held_shards' && isObj(r.row.shard)))) { leave(r); count(neverSealed, name); continue; } // never sealed: no password in it, and the next unlock seals it
        let read = reads.get(m)!;
        let person: string | null = null;
        if (name === 'gate-document-rows' && read.is === 'opens') {
          person = input.personOfDocument(read.value);
          if (person === null || `gate_document:${owner}:${await was.gate(person)}` !== r.key) read = SHUT;
        }
        let named: unknown[] | null = null;
        if (name in PEOPLE_IN) {
          try { named = read.is === 'opens' ? PEOPLE_IN[name](read.value) : null; } catch { named = null; }
          if (!Array.isArray(named)) named = null;
          if (named === null) peopleMissing.add(name);
          // It opens and isn't in the shape it should have. An owner's decision refuses then; anything else is sealed again as it is, for left alone it would stay open to the OLD password.
          if (named === null && read.is === 'opens' && resealAnswer(name as SealedEntry, 'shut') === 'refuse') read = SHUT;
          for (const p of named ?? []) { const id = canonicalPersonId(p); if (id !== null) people.add(id); }
        }
        const answer = resealAnswer(name as SealedEntry, read.is);
        if (answer === 'refuse') throw new Refused(name, 'shut');
        if (answer === 'keep') { leave(r); count(kept, name); continue; }
        if (answer === 'leave-out') { drop(r); count(leftOut, name); continue; }
        if (answer === 'owed') {
          const mark = Array.from(crypto.getRandomValues(new Uint8Array(16)), (x) => x.toString(16).padStart(2, '0')).join('');
          write('settings', r.key, { ...r.row, value: await sealPayload(fresh.session, sealOf(name, owner, r.key)!.as, owner, owedBody({ owed: true, mark }), true) });
          count(tightened, name);
          continue;
        }
        if (answer !== 'carry' || read.is !== 'opens') throw new Error(`reseal: no end for a row of '${name}'`);
        if (r.store in KEY_STORES) {
          const iv = crypto.getRandomValues(new Uint8Array(12));
          const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, ...aadOfKeyRow(r.store, owner, r.row.enc_version) }, fresh.session, read.value as BufferSource);
          write(r.store, r.key, { ...r.row, salt: input.salt, iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) });
        } else if (r.store === 'held_shards') {
          write(r.store, r.key, { ...r.row, ...(await encryptHeldShardRecord(fresh.session, r.key, owner, read.value)) });
        } else {
          const key = person === null ? r.key : `gate_document:${owner}:${await now.gate(person)}`;
          const s = sealOf(name, owner, key)!;
          if (key !== r.key) drop(r);
          write('settings', key, { ...r.row, key, value: await sealPayload(fresh.session, s.as, owner, read.value, s.text) });
        }
      }

      // ── contacts that don't open ──
      // What is sealed stays as it is. The index beside it is made from the OLD password: whoever holds a copy of the storage could test guesses of that password on it. So it is made new when
      // somebody the owner's records know has it, and random bytes take its place when nobody does.
      const shutIndexes = new Set(shutContacts.map((r) => r.row.fingerprint));
      const indexOf = new Map<unknown, string>();
      if (shutIndexes.size > 0) for (const person of people) { const before = await blindFingerprint(was.index, person); if (shutIndexes.has(before)) indexOf.set(before, await blindFingerprint(now.index, person)); }
      for (const r of shutContacts) {
        if (typeof r.row.fingerprint !== 'string') { leave(r); continue; }
        const known = indexOf.get(r.row.fingerprint);
        const index = known !== undefined && !indexed.has(known) ? known : randomIndex();
        indexed.add(index);
        write('contacts', r.key, { ...r.row, fingerprint: index });
      }

      // ── rows named after a person ──
      const ofPeople = mine.filter((m) => PEOPLE.has(m.thing.name));
      const p = await resealPeopleRows(ofPeople.map(({ thing, r }) => {
        const own = thing.at.in === 'family' ? `${thing.at.prefix}${owner}:` : r.key;
        return { entry: thing.name as PeopleEntry, prefix: own, name: r.key.slice(own.length), value: r.row.value };
      }), people, {
        old: was.people, fresh: now.people,
        open: (entry, key, raw) => { const s = peopleSealOf(entry, owner, key); return openPayload(old.session, s.as, owner, raw, s.text); },
        seal: (entry, key, value) => { const s = peopleSealOf(entry, owner, key); return sealPayload(fresh.session, s.as, owner, value, s.text); },
      });
      if (!p.ok) throw new Refused(p.refusedBy, p.why);

      // ── the update carrier ──
      const ofCarrier = mine.filter((m) => CARRIER.has(m.thing.name));
      const c = await resealCarrierRows(owner, ofCarrier.map(({ r }) => ({ key: r.key, value: r.row.value })), {
        oldTag: was.carrier, newTag: now.carrier, now: input.now,
        open: (as, raw) => openPayload(old.session, as, owner, raw, true),
        seal: async (as, value) => (await sealPayload(fresh.session, as, owner, value, true)) as string,
      });
      if (!c.ok) throw new Refused(c.refusedBy, 'shut');

      for (const w of [...p.writes, ...c.writes]) write('settings', w.key, { key: w.key, value: w.value });
      for (const key of [...p.deletes, ...c.deletes]) drop({ store: 'settings', key });
      let peopleKept = 0;
      for (const { r } of [...ofPeople, ...ofCarrier]) if (!writes.has(at(r.store, r.key)) && !gone.has(at(r.store, r.key))) { leave(r); peopleKept++; }
      if (peopleKept !== Object.values(p.kept).reduce((a, n) => a + n, 0)) throw new Error('reseal: a row named after a person has no end');
      addAll(kept, p.kept); addAll(leftOut, p.leftOut); addAll(leftOut, c.leftOut); addAll(tightened, c.tightened);
    }
    closeTheCount(input.rows.map((r) => at(r.store, r.key)), writes, gone, asIs);
    return { ok: true, writes: [...writes.values()], deletes: [...gone.values()], kept, neverSealed, leftOut, tightened, peopleMissing: [...peopleMissing], damagedBooks, owners, untouchedOwners, strayOwners };
  } catch (e) {
    if (e instanceof Refused) return { ok: false, refusedBy: e.by, why: e.why };
    throw e;
  } finally {
    for (const k of keyBytes) k.fill(0);
  }
}

/** Every row read has exactly one end, and nothing is written over a row that stays or is deleted. */
export function closeTheCount(read: readonly string[], writes: ReadonlyMap<string, unknown>, gone: ReadonlyMap<string, unknown>, asIs: ReadonlySet<string>): void {
  const known = new Set(read);
  if (known.size !== read.length) throw new Error('reseal: a row was read twice');
  for (const k of read) if (Number(writes.has(k)) + Number(gone.has(k)) + Number(asIs.has(k)) !== 1) throw new Error('reseal: a row has no end, or two');
  for (const k of [...gone.keys(), ...asIs]) if (!known.has(k)) throw new Error('reseal: an end for a row that was never read');
}
