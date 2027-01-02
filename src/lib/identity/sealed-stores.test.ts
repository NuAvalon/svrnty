// src/lib/identity/sealed-stores.test.ts
// The one table of what this app stores (sealed-stores.ts), held against the code in both directions: nothing stored without an entry, no entry without a store.
// BOUND: T1, T3, T4 and T6b read source text and the exported lists. A settings key put together at run time in another way escapes them. T2 asks the real functions.
// Run: npx tsx --test src/lib/identity/sealed-stores.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { entriesOfRow, STORED_THINGS, type StoredThing } from '@/lib/identity/sealed-stores';
import { deviceHoldsOwner, LEGACY_DEVICE_EXTRAS, listIdentities, OWNER_SEALED_CACHES, OWNER_SEALED_SETTINGS, snapshotOwnerRows } from '@/lib/identity/client-store';
import { CARRIER_STORE_KEY_FAMILIES } from '@/lib/carrier/carrier-store';
import { KNOW_INPUT_FAMILIES } from '@/lib/trust/know-owed';

const SRC = new URL('../../', import.meta.url).pathname;
const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
  const p = join(dir, f);
  if (statSync(p).isDirectory()) return f === 'node_modules' ? [] : files(p);
  return /\.(?:tsx?|mjs|js)$/.test(f) && !/\.test\.(?:tsx?|mjs|js)$/.test(f) ? [p] : [];
});
const code = (p: string) => readFileSync(p, 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
// What lies outside src/ and is shipped: the pages and the two files Next starts by itself.
const ROOT = join(SRC, '..');
const outside = [...files(join(ROOT, 'app')), join(ROOT, 'middleware.ts'), join(ROOT, 'instrumentation.ts')].map((p) => ({ p: `../${p.slice(ROOT.length).replace(/^\//, '')}`, text: code(p) }));
const sources = files(SRC).filter((p) => !p.endsWith('/sealed-stores.ts')).map((p) => ({ p: p.slice(SRC.length), text: code(p) }));
const store = sources.find((s) => s.p === 'lib/identity/client-store.ts')!.text;
const sorted = (xs: Iterable<string>) => [...xs].sort();

const prefixOf = (t: StoredThing): string | null => ('prefix' in t.at ? t.at.prefix : null);
const withPrefix = (p: string) => STORED_THINGS.filter((t) => prefixOf(t) === p);

test('T1 every record of the three lists in client-store.ts is in the table under the same name, as one sealed row per owner with the same key', () => {
  const OWNER = 'ab'.repeat(32);
  for (const l of [...OWNER_SEALED_SETTINGS, ...OWNER_SEALED_CACHES]) {
    const t = STORED_THINGS.find((x) => x.name === l.name);
    assert.ok(t, `${l.name} is in the table`);
    assert.equal(t.at.in, 'setting', `${l.name} is one row per owner`);
    assert.equal(`${prefixOf(t)}${OWNER}`, l.settingKey(OWNER), `${l.name}: the key`);
    assert.ok(t.lost, `${l.name} is a sealed entry`);
  }
  const keyStores = store.match(/const OWNER_KEY_STORES = \[([^\]]*)\]/);
  assert.ok(keyStores, 'the list of key stores is found');
  const names = [...keyStores[1].matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  assert.ok(names.length >= 6);
  for (const n of names) assert.ok(STORED_THINGS.some((t) => t.at.in === 'store' && t.at.store === n && t.lost), `${n} is a sealed store in the table`);
  for (const e of LEGACY_DEVICE_EXTRAS) assert.ok(STORED_THINGS.some((t) => t.name === e.name), `${e.name} is in the table`);
});

test('T3 every object store and every database of the app is in the table exactly once, and the table has no other', () => {
  const made = new Set(sources.flatMap((s) => [...s.text.matchAll(/createObjectStore\(\s*'([a-z_]+)'/g)].map((m) => `${s.p}|${m[1]}`)));
  const own = sorted([...made].filter((m) => m.startsWith('lib/identity/client-store.ts|')).map((m) => m.split('|')[1]).filter((n) => n !== 'settings'));
  assert.ok(own.length >= 9, 'the object stores are found');
  assert.deepEqual(sorted(STORED_THINGS.flatMap((t) => (t.at.in === 'store' ? [t.at.store] : []))), own);
  const openers = sorted(new Set([...sources, ...outside].filter((s) => /indexedDB\.open\(/.test(s.text)).map((s) => s.p)));
  assert.deepEqual(openers, ['components/biometric/biometric-seam.ts', 'lib/identity/client-store.ts', 'lib/messaging/store.ts'], 'another file that opens a database: put the database in the table, then the file here');
  const named = sorted(new Set(sources.flatMap((s) => [...s.text.matchAll(/const [A-Z_]*DB_NAME[A-Z_]* = '([a-z-]+)'/g)].map((m) => m[1])))).filter((n) => n !== 'svrnty');
  assert.deepEqual(sorted(STORED_THINGS.flatMap((t) => (t.at.in === 'database' ? [t.at.name] : []))), named);
});

// Words with a colon that are not the start of a settings key of the main database. Each was looked at; a new word belongs here only after the same look.
const NOT_A_ROW: Record<string, string> = {
  'adopt_floor:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'dead_letter:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'held_counts:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'notice_seen:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'reset_flag:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'send_again:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'thread_alias:': 'a row of the chat database (messaging/settings-row-keys.ts), which is one entry',
  'data:': 'a link scheme',
  'http:': 'a link scheme',
  'https:': 'a link scheme',
  'javascript:': 'a link scheme',
  'mailto:': 'a link scheme',
  'sms:': 'a link scheme',
  'tel:': 'a link scheme',
  'dropped:': 'a word of the hop trail',
  'held:': 'a word of the hop trail',
  'unparseable:': 'a word of the admit log',
  'handle:': 'a name held in memory only',
  'relink:': 'a name held in memory only',
  'reset:': 'a name held in memory only',
  'restored:': 'a name held in memory only',
  'tr:': 'the name of a lock',
  'point:': 'a reason of a refused proof',
  'know:': 'the start of a kind, inside a plan',
  'put:': 'a test kit',
  'read:': 'a test kit',
  'remove:': 'a test kit',
  'row:': 'a test kit',
  'meet:answer:': 'a record id (authenticated data); the rows are meet_answer:',
  'sealed:': 'a place in the restore snapshot',
  'spent:': 'a field inside issued_grow_notices_expired',
};

test('T4 every settings key the code makes belongs to one entry, and every entry is made by the code', () => {
  const found = new Map<string, string>();
  for (const s of sources.filter((x) => x.p.startsWith('lib/'))) {
    for (const m of s.text.matchAll(/[`'"]([a-z][a-z0-9_]{1,40}(?::[a-z]+)?:)(?:\$\{|[`'"])/g)) if (!found.has(m[1])) found.set(m[1], s.p);
  }
  const unknown = [...found].filter(([p]) => withPrefix(p).length === 0 && !(p in NOT_A_ROW));
  assert.deepEqual(unknown, [], 'a word with a colon that is neither in the table nor in NOT_A_ROW');
  for (const p of Object.keys(NOT_A_ROW)) assert.ok(found.has(p), `${p} is in NOT_A_ROW but nothing makes it`);
  const listed = new Set([...OWNER_SEALED_SETTINGS].map((l) => l.settingKey('')));
  for (const t of STORED_THINGS) {
    const p = prefixOf(t);
    if (p !== null) assert.ok(found.has(p) || listed.has(p), `${t.name}: nothing in the code makes ${p}`);
    if (t.at.in === 'device') assert.ok(store.includes(`'${t.at.key}'`), `${t.name}: nothing in the code names ${t.at.key}`);
  }
  for (const f of [...CARRIER_STORE_KEY_FAMILIES, ...KNOW_INPUT_FAMILIES]) assert.equal(withPrefix(f).length, 1, `${f} has one entry`);
});

test('T5a no row belongs to two entries: names and places are unique, and no prefix begins with another', () => {
  assert.equal(new Set(STORED_THINGS.map((t) => t.name)).size, STORED_THINGS.length);
  const starts = STORED_THINGS.flatMap((t) => prefixOf(t) ?? (t.at.in === 'device' ? [t.at.key] : []));
  for (const [i, a] of starts.entries()) for (const [j, b] of starts.entries()) assert.ok(i === j || !a.startsWith(b), `${a} begins with ${b}`);
});

// Every row that the app's own tests wrote, recorded on 2027-01-02 over every test file that uses a database (H = an owner or another made value). This file's own rows are left out.
// BOUND: a row no test ever wrote isn't here. NEVER_WRITTEN names the entries of that kind; for them only T4, the source text, stands behind the entry.
const SEEN_STORES = ['contacts', 'device_mailbox', 'held_shards', 'identities', 'keys', 'mailbox_auth', 'pq_keys', 'shards', 'vaults'];
const SEEN_SETTINGS = [
  'active_fingerprint', 'ask_once_not_now:H', 'atrest:codes:H', 'atrest:gate:H', 'beacon_confirmed:H', 'beacon_key:H', 'beacon_latch:H:local:H',
  'beacon_latch:H:remote:H', 'beacon_pair:H:H', 'beacon_seeds:H', 'carrier_canary:H:H', 'carrier_count:H:H:H', 'carrier_due:H:H:7',
  'carrier_due:H:H:d', 'carrier_due:H:H:f', 'carrier_owner:H:H', 'carrier_relink:H:H:H', 'carrier_row:H:H:H:H', 'carrier_sent:H:H',
  'consumed_answers:H', 'contact_integrity:H', 'contact_manifest:', 'contact_manifest:H', 'delivery_receipts:H', 'delivery_receipts_restored:H',
  'ended_invites:H', 'file_key:H', 'gate_document:H:H', 'gate_outbound:H', 'gate_passes:H', 'gc:H:H:H', 'gc:H:t:K1', 'gc_salt:H',
  'grow_gate_arrivals', 'held_affirms:H', 'held_answers:H', 'identity_hold:H:H', 'identity_hold_index:H', 'index_v2:H', 'index_v2_stall:H',
  'inq:H:H', 'inq_state:H', 'install:H', 'issued_grow_codes', 'issued_grow_notices_expired', 'key_encryption_salt', 'key_epoch', 'key_integrity:H',
  'know_clock:H', 'know_lap:H', 'know_owed:H', 'know_session:H:H', 'know_table:H:H', 'know_viewer:H:H', 'know_viewer_count:H', 'lens_book:H',
  'local_methods:H', 'meet_answer:H:mbx2_H', 'method_history:H', 'open_invites:H', 'owed_updates:H', 'owed_updates_aside:H:bad',
  'owed_updates_aside:H:p3b7644SqeIx3++x', 'own_document:H', 'owner_card:H', 'pair_keys:H', 'pending_visibility:H', 'pending_visibility_damaged:H',
  'proven_identities:H', 'removed_contacts:H', 'restore_mark:H', 'restored_from_old_backup:H', 'second_sets:H', 'set_aside:local-methods:H',
  'set_aside:method-history:H', 'set_aside:owner-card:H', 'suppression:H', 'suppression_pending:H', 'trust_grants:H', 'trust_line_resets:H',
  'trust_line_tables:H', 'unanswered_sets:H', 'visibility_default:H',
];
const NEVER_WRITTEN = ['carrier-era', 'carrier-parting', 'carrier-resets', 'carrier-restored', 'know-held', 'know-run', 'know-token'];

test('T5 every row the app was seen to write belongs to exactly one entry, and the entries without such a row are named', () => {
  const hit = new Set<string>();
  for (const [s, k] of [...SEEN_STORES.map((n) => [n, '']), ...SEEN_SETTINGS.map((key) => ['settings', key])]) {
    const e = entriesOfRow(s, k);
    assert.equal(e.length, 1, `${s} ${k}: one entry (${e.map((t) => t.name).join(', ')})`);
    hit.add(e[0].name);
  }
  assert.equal(entriesOfRow('settings', 'zz-nobody:H').length, 0, 'control: a row that is in no entry is seen');
  assert.deepEqual(sorted(STORED_THINGS.filter((t) => t.at.in !== 'database' && !hit.has(t.name)).map((t) => t.name)), NEVER_WRITTEN);
});

test('T7 the table only says: it imports nothing, calls nothing that reads or writes, and the only shipped files that use it are the two of the walk and the two of the password change', () => {
  // Three guards elsewhere let this one file name rows that only their own store may write (gate-claim-glue G35, know-clock-ports KC10, owner-data-start-over T7+). This is what they rely on.
  const table = code(join(SRC, 'lib/identity/sealed-stores.ts'));
  assert.ok(table.includes('STORED_THINGS'), 'the table is found');
  assert.doesNotMatch(table, /^\s*import\b|\bimport\(|\brequire\(|indexedDB|localStorage|\bawait\b|\basync\b|\.(?:put|add|delete|get|cas)\(/m);
  assert.ok(outside.length > 20, `control: app/ was walked (${outside.length})`);
  assert.deepEqual([...sources, ...outside].filter((s) => /sealed-stores(?:\.(?:ts|js))?['"`]/.test(s.text)).map((s) => s.p), ['lib/identity/client-store.ts', 'lib/identity/reseal-plan.ts', 'lib/identity/reseal-rules.ts', 'lib/identity/sealed-walk.ts'], 'another file that uses the table: look at the three guards first, then name it here');
  // Looked at for the walk: client-store.ts is the one file all three guards allow anyway, and sealed-walk.ts only joins two lists and reads no store.
  assert.doesNotMatch(code(join(SRC, 'lib/identity/sealed-walk.ts')), /indexedDB|localStorage|\bawait\b|\basync\b|\btx[A-Z]\w*\(|client-store/);
  // Looked at for the password change: both only get rows handed in and give rows back. Whatever calls them writes, and that is the caller's to show.
  for (const f of ['plan', 'rules', 'book', 'carrier', 'people']) assert.doesNotMatch(code(join(SRC, `lib/identity/reseal-${f}.ts`)), /indexedDB|localStorage|\btx[A-Z]\w*\(|\bopenDB\b|client-store/, `reseal-${f}.ts touches no store`);
});

test('T6 every entry has exactly one answer to "what if it can\'t be opened", and a strict one says which state', () => {
  for (const t of STORED_THINGS) {
    assert.equal([t.lost, t.plain, t.special].filter((x) => x !== undefined).length, 1, `${t.name}: one answer`);
    if (t.lost === 'strict') {
      assert.ok(t.strict, `${t.name}: the state`);
      if (t.strict === 'none possible') assert.ok(t.say, `${t.name}: what the person is told`);
    } else assert.equal('strict' in t, false, `${t.name}: a state without the class`);
    assert.ok(t.why.length > 0);
  }
});

test('T6b what the code marks as plain and what the table calls plain are the same rows', () => {
  const keyFns = new Map([...store.matchAll(/function (\w+)\([^)]*\)[^{]*\{\s*return `([a-z_0-9]+:)\$\{/g)].map((m) => [m[1], m[2]]));
  const marked = new Set<string>();
  for (const m of store.matchAll(/tx(?:Put|PutIfAbsent)\('settings',([^\n]*)\{ plain: true \}/g)) {
    const fixed = m[1].match(/key: '([a-z_]+)'/); const fn = m[1].match(/key: (\w+)\(/);
    const k = fixed?.[1] ?? (fn ? keyFns.get(fn[1]) : undefined);
    assert.ok(k, `the key of a plain write is found: ${m[1].slice(0, 80)}`);
    marked.add(k);
  }
  assert.ok(marked.size >= 5, `the plain writes are found (${marked.size})`);
  const plain = STORED_THINGS.filter((t) => t.plain).map((t) => prefixOf(t) ?? (t.at.in === 'device' ? t.at.key : t.name));
  for (const k of marked) assert.ok(plain.includes(k), `${k} is written plain: the table must say so`);
});

test('T6c a key that can come back says by which way, and nothing else says so', () => {
  const ways = Object.fromEntries(STORED_THINGS.flatMap((t) => (t.lost === 'remade' ? [[t.name, t.back]] : [])));
  assert.deepEqual(ways, {
    keys: 'envelope', pq_keys: 'envelope', 'file-key': 'envelope',
    vaults: 'no-second-secret', // the second secret stands only in it
    device_mailbox: 'words-identity', mailbox_auth: 'words-identity', // an identity from before the words made them drew both at random
    'beacon-key': 'file', // drawn at random for everybody (newBeaconKeyRecord)
  });
  for (const t of STORED_THINGS) if (t.lost !== 'remade') assert.equal('back' in t, false, `${t.name}: a way back without the class`);
});

// Every file that writes to localStorage or sessionStorage, and what it keeps there. None of it is sealed, and none is made from the password.
const DEVICE_SETTINGS: Record<string, string> = {
  'components/app-lock/app-lock-prefs.ts': 'the app lock\'s settings',
  'components/beta-messaging/beta-claimed-local.ts': 'a flag for each identity',
  'components/biometric/biometric-seam.ts': 'a flag for each identity: the wish to unlock with a finger or a face',
  'components/settings/relay-preference.ts': 'the relay\'s address',
  'components/ui-prefs/AppearanceProvider.tsx': 'the look',
  'components/ui/first-visit-hint.ts': 'hints that were seen',
  'lib/lenses/lens-grants.ts': 'not localStorage: its setItem writes the sealed row lens_book',
  'lib/notes/mail-notifications.ts': 'notices on or off',
};
test('T8 localStorage is not in the table, and every file that writes there is named', () => {
  const writes = /\bsetItem\s*\(|\b(?:local|session)Storage(?:\.(?!getItem|removeItem|setItem|length|key|clear)\w+\s*=[^=]|\[[^\]]*\]\s*=[^=])/;
  assert.deepEqual(sorted([...sources, ...outside].filter((s) => writes.test(s.text)).map((s) => s.p)), sorted(Object.keys(DEVICE_SETTINGS)));
});

// ---- the two walks over what a device holds (readHeldSet, snapshotOwnerRows), asked by what they do ----
const OWNER = 'cd'.repeat(32);
const rawDb = (): Promise<IDBDatabase> => new Promise((ok, no) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
const within = async (name: string, work: (s: IDBObjectStore) => void): Promise<void> => {
  const db = await rawDb();
  await new Promise<void>((ok, no) => { const tx = db.transaction(name, 'readwrite'); work(tx.objectStore(name)); tx.oncomplete = () => ok(); tx.onabort = () => no(tx.error); });
  db.close();
};
/** One row of this entry that no key opens: a settings row without a seal, or a store row with only its key and its owner. */
function junkRow(t: StoredThing): { store: string; key: string; row: Record<string, unknown> } | null {
  const at = t.at;
  if (at.in === 'database') return null;
  if (at.in === 'store') {
    const key = at.store === 'contacts' || at.store === 'held_shards' ? 'junk-id' : OWNER;
    return { store: at.store, key, row: key === OWNER ? { fingerprint: OWNER, junk: 1 } : { id: key, fingerprint: 'junk', owner_fingerprint: OWNER, holder_fingerprint: OWNER, enc_version: 'junk' } };
  }
  const key = at.in === 'device' ? at.key : at.in === 'named' ? `${at.prefix}row:${OWNER}` : at.in === 'family' ? `${at.prefix}${OWNER}:junk` : `${at.prefix}${OWNER}`;
  return { store: 'settings', key, row: { key, value: 'junk' } };
}

test('T2 the table says of every entry whether the two walks see it, and the walks say the same', async () => {
  await listIdentities(); // makes the database
  const empty = await snapshotOwnerRows(OWNER);
  assert.equal(await deviceHoldsOwner(OWNER), false, 'an empty device holds nobody');
  let members = 0; let pictured = 0;
  for (const t of STORED_THINGS) {
    const j = junkRow(t);
    if (!j) { assert.equal(t.held ?? t.snapshot, undefined, `${t.name}: another database is in neither walk`); continue; }
    await within(j.store, (s) => s.put(j.row));
    assert.equal(await deviceHoldsOwner(OWNER), t.held === 'member', `${t.name}: counted as held`);
    const now = await snapshotOwnerRows(OWNER);
    const changed = Object.keys(now).filter((k) => JSON.stringify(now[k]) !== JSON.stringify(empty[k]));
    assert.equal(changed.length, t.snapshot ? 1 : 0, `${t.name}: its place in the picture (${changed.join(', ')})`);
    if (t.held === 'member') members++;
    if (t.snapshot) pictured++;
    await within(j.store, (s) => s.delete(j.key));
    assert.deepEqual(await snapshotOwnerRows(OWNER), empty, `${t.name}: the device is empty again`);
  }
  assert.equal(pictured, Object.keys(empty).length, 'every place of the picture belongs to one entry');
  assert.ok(members >= 38, `the walk over what is held was really asked (${members})`);
});

test('T2b the three rows that are counted but never refuse are the ones the walk itself calls row-local', () => {
  assert.deepEqual(sorted(STORED_THINGS.filter((t) => t.held === 'row-local').map((t) => t.name)), ['atrest-codes', 'atrest-gate', 'gate-document-rows']);
  assert.match(store, /\.\.\.\(thing\.held === 'row-local' \? \{ rowLocal: true as const \} : \{\}\)/, 'the walk takes it from the table');
  assert.equal(store.split('rowLocal: true as const').length - 1, 1, 'and from nowhere else');
});

test('T2c what the unlock asks beside the held set is in the table, and not in the held set', () => {
  assert.deepEqual(sorted(LEGACY_DEVICE_EXTRAS.map((e) => e.name)), ['biometric', 'held_shards', 'notes-db']);
  for (const e of LEGACY_DEVICE_EXTRAS) assert.equal(STORED_THINGS.find((t) => t.name === e.name)?.held, undefined, e.name);
});
