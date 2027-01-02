// src/lib/identity/reseal-plan.test.ts
// The whole plan of a password change (reseal-plan.ts). One phone is built twice, by the code below: under the old password and under the new one. Planned over the first and carried out, it must
// be the second, row for row: the same names, and the same contents under the new key.
// BOUND: the rows are built here from the names and seals the stores use; that the STORES read a changed phone as before is a test of its own.
// Run: npx tsx --test src/lib/identity/reseal-plan.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildOwnerKitAAD, blindFingerprint, computeManifestMAC, decryptContactRecord, decryptHeldShardRecord, deriveCarrierRowIdKey, deriveContactCryptoKeys, deriveGateDocumentRowIdKey, deriveHoldRowIdKey, deriveKnowRowIdKey, deriveOwnerIndexKey, encryptContactRecord, encryptHeldShardRecord } from '@/lib/identity/contact-crypto';
import { beaconPairId } from '@/lib/trust/beacon-pair-id';
import { closeTheCount, planReseal, type PasswordKeys, type PlanRow, type ResealInput, type ResealPlan } from '@/lib/identity/reseal-plan';
import { RESEAL_RULES } from '@/lib/identity/reseal-rules';
import { entriesOfRow, STORED_THINGS } from '@/lib/identity/sealed-stores';

type Row = Record<string, unknown>;
const hex = (c: string) => c.repeat(64);
const ME = hex('a'), OTHER = hex('b');
const FRIEND = hex('1'), FILED = hex('2'), BY_KEYS = hex('3'), ONLY_PAIR_KEYS = hex('4'), ONLY_REMOVED = hex('5'), WAITING = hex('6'), HELD = hex('7');
const KEY_ID = 'c'.repeat(32), BOX = 'box1', NOW = 1_800_000_000_000;
const SALT = btoa('0123456789abcdef');
const enc = new TextEncoder();
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const mac = async (k: CryptoKey, t: string) => Buffer.from(await crypto.subtle.sign('HMAC', k, enc.encode(t))).toString('hex');

async function password(text: string): Promise<PasswordKeys> {
  const raw = await crypto.subtle.digest('SHA-256', enc.encode(`session ${text}`));
  return { session: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']), names: await deriveContactCryptoKeys(text, enc.encode('a salt of its own'), 1000) };
}

const RECORD_IDS: Record<string, string> = Object.fromEntries(STORED_THINGS.filter((t) => t.at.in === 'setting' && t.lost !== undefined).map((t) => [t.name, `record:${t.name}`]));
const TEXT: Record<string, (o: string, k: string) => string> = {
  'know-viewer-count': (o) => `know-viewer-count:${o}`, 'know-token': (o) => `know-token:${o}`, 'know-clock': (o) => `know-clock:${o}`, 'know-owed': (o) => `know-owed:${o}`, 'know-lap': (o) => `know-lap:${o}`,
  'own-document': (_o, k) => k, 'gate-claim-salt': () => 'gate-claim-salt:v1', 'inbox-queue-state': () => 'inbox-queue:v1:state:0',
};
/** What a one-row record holds: the ones that name people do so; any other just says its own name. */
const CONTENTS: Record<string, unknown> = {
  suppression: { global: false, groups: [], persons: [BY_KEYS] }, 'removed-contacts': [ONLY_REMOVED], 'trust-grants': [FRIEND], 'pair-keys': [{ peer: ONLY_PAIR_KEYS, key: hex('d') }],
  'second-sets': [], 'gate-passes': { hwm: 1, passes: [{ peer: FRIEND }] }, 'gate-outbound-passes': [{ peer: FRIEND }],
};
interface Built { store: string; key: string; row: Row; as?: string; text?: boolean; value?: unknown }

/** A phone with a row of EVERY sealed entry, under this password. */
async function phone(k: PasswordKeys, owner = ME, marker = true): Promise<Built[]> {
  const out: Built[] = [];
  const payload = async (key: string, as: string, value: unknown, text: boolean) => {
    const p = await encryptContactRecord(k.session, as, owner, value);
    out.push({ store: 'settings', key, row: { key, value: text ? JSON.stringify(p) : p }, as, text, value });
  };
  const keyRow = async (store: string, version: number) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = version === 2 ? { additionalData: buildOwnerKitAAD(store as 'vaults', owner) as BufferSource } : {};
    const value = JSON.stringify({ secret: store });
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, ...aad }, k.session, enc.encode(value));
    out.push({ store, key: owner, row: { fingerprint: owner, enc_version: version, salt: SALT, iv: b64(iv), ciphertext: b64(new Uint8Array(ct)) }, value });
  };
  for (const s of ['keys', 'pq_keys', 'device_mailbox', 'mailbox_auth', 'shards']) await keyRow(s, 1);
  await keyRow('vaults', 2);
  const piece = { owner_name: 'x', shard: { a: 1 } };
  out.push({ store: 'held_shards', key: `p-${owner[0]}`, row: { id: `p-${owner[0]}`, holder_fingerprint: owner, ...(await encryptHeldShardRecord(k.session, `p-${owner[0]}`, owner, piece)) }, value: piece });

  const index = await deriveOwnerIndexKey(k.names, owner);
  const entries = [];
  for (const c of [{ id: `c1-${owner[0]}`, fingerprint: FRIEND, version: 3 }, { id: `c2-${owner[0]}`, fingerprint: FILED, byKeys: BY_KEYS, version: 1 }]) {
    out.push({ store: 'contacts', key: c.id, row: { id: c.id, owner_fingerprint: owner, fingerprint: await blindFingerprint(index, c.fingerprint), ...(await encryptContactRecord(k.session, c.id, owner, c)) }, value: c });
    entries.push({ id: c.id, version: c.version });
  }
  out.push({ store: 'settings', key: `contact_manifest:${owner}`, row: { key: `contact_manifest:${owner}`, value: await computeManifestMAC(k.names.manifestKey, entries, entries.length) } });
  if (marker) out.push({ store: 'settings', key: `index_v2:${owner}`, row: { key: `index_v2:${owner}`, value: 2 } });

  const know = await deriveKnowRowIdKey(k.names, owner), hold = await deriveHoldRowIdKey(k.names, owner), gate = await deriveGateDocumentRowIdKey(k.names, owner), carrier = await deriveCarrierRowIdKey(k.names, owner);
  for (const t of STORED_THINGS) {
    if (t.at.in !== 'setting' || t.lost === undefined || ['beacon-confirmed', 'identity-hold-index'].includes(t.name)) continue;
    const key = `${t.at.prefix}${owner}`;
    if (t.name in TEXT) await payload(key, TEXT[t.name](owner, key), { says: t.name }, true);
    else await payload(key, RECORD_IDS[t.name], CONTENTS[t.name] ?? { says: t.name }, false);
  }
  for (const f of ['session', 'run', 'table', 'held', 'viewer']) { const n = await mac(know, FRIEND); await payload(`know_${f}:${owner}:${n}`, `know-${f}:${owner}:${n}`, { says: f }, true); }
  const pair = (p: string) => beaconPairId(index, p);
  for (const p of [FRIEND, ONLY_PAIR_KEYS]) { const n = await pair(p); await payload(`beacon_pair:${owner}:${n}`, `beacon-pair:${owner}:${n}`, { pairId: n, of: p }, true); }
  for (const p of [BY_KEYS, ONLY_PAIR_KEYS, ONLY_REMOVED]) { const n = `local:${await pair(p)}`; await payload(`beacon_latch:${owner}:${n}`, `beacon-latch:${owner}:${n}`, { v: 1, kind: 'removed' }, true); }
  await payload(`beacon_confirmed:${owner}`, RECORD_IDS['beacon-confirmed'], { [await pair(FRIEND)]: { at: 5 } }, false);
  const h = await mac(hold, HELD);
  await payload(`identity_hold:${owner}:${h}`, `identity-hold:${owner}:${h}`, { did: HELD, input: 1 }, true);
  await payload(`identity_hold_index:${owner}`, RECORD_IDS['identity-hold-index'], { names: await mac(hold, 'identity-hold-names\u0000'), rows: { [h]: 1 } }, false);
  const g = `gate_document:${owner}:${await mac(gate, WAITING)}`;
  await payload(g, g, { v: 1, about: WAITING }, true);
  await payload(`meet_answer:${owner}:${BOX}`, `meet:${BOX}`, { says: 'meet' }, false);
  await payload(`gc:${owner}:1:k`, `gate-claim:gc:${owner}:1:k`, { says: 'claim' }, true);
  await payload(`inq:${owner}:0000000012`, 'inbox-queue:v1:page:12', { says: 'page' }, true);

  const gen = (await mac(carrier, '\u0000carrier-generation')).slice(0, 16), tag = await mac(carrier, FRIEND), id = `${FRIEND}:${KEY_ID}`;
  const carry = (f: string, rest: string, value: unknown) => payload(`carrier_${f}:${owner}:${gen}${rest}`, `carrier-${f}:${owner}:${gen}${rest}`, value, true);
  await carry('row', `:${tag}:${KEY_ID}`, { id, owes: true });
  await carry('resets', `:${tag}:${KEY_ID}`, { v: 1, id, at: [1] });
  for (const f of ['relink', 'era']) await carry(f, `:${tag}`, { peer: FRIEND });
  await carry('count', `:${KEY_ID}`, { keyId: KEY_ID, n: 4 });
  for (const f of ['owner', 'sent', 'parting', 'restored', 'canary']) await carry(f, '', { says: f });
  await carry('due', `:${tag[0]}`, { v: 1, shard: parseInt(tag[0], 16), due: { [`${tag}:${KEY_ID}`]: { id, at: 77 } } });
  return out;
}

const A = password('the old one'), B = password('the new one'), C = password('somebody else');
const plain = (rows: Built[]): PlanRow[] => rows.map(({ store, key, row }) => ({ store, key, row: structuredClone(row) }));
const plan = async (rows: PlanRow[], more: Partial<ResealInput> = {}): Promise<ResealPlan> => planReseal({
  rows, old: await A, fresh: await B, salt: SALT, now: NOW, records: Object.entries(RECORD_IDS).map(([name, recordId]) => ({ name, recordId })),
  personIds: async (c) => [c.fingerprint, c.byKeys].filter((x): x is string => typeof x === 'string'),
  personOfDocument: (v) => (v as { about?: string }).about ?? null,
  meetAnswerSealedAs: (o, key) => `meet:${key.slice(`meet_answer:${o}:`.length)}`,
  ...more,
});
function carriedOut(rows: PlanRow[], p: ResealPlan): Map<string, Row> {
  assert.ok(p.ok, `planned, not refused: ${JSON.stringify(p)}`);
  const all = new Map(rows.map((r) => [`${r.store}|${r.key}`, r.row]));
  for (const d of p.deletes) all.delete(`${d.store}|${d.key}`);
  for (const w of p.writes) all.set(`${w.store}|${w.key}`, w.row);
  return all;
}
async function contentsOf(b: Built, row: Row, owner: string, k: PasswordKeys): Promise<unknown> {
  if (b.as !== undefined) return decryptContactRecord(k.session, b.as, owner, (b.text ? JSON.parse(row.value as string) : row.value) as { iv: string; ciphertext: string });
  if (b.store === 'contacts') return decryptContactRecord(k.session, b.key, owner, row as unknown as { iv: string; ciphertext: string });
  if (b.store === 'held_shards') return decryptHeldShardRecord(k.session, b.key, owner, row as unknown as { iv: string; ciphertext: string });
  const aad = row.enc_version === 2 ? { additionalData: buildOwnerKitAAD(b.store as 'vaults', owner) as BufferSource } : {};
  return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(row.iv as string), ...aad }, k.session, unb64(row.ciphertext as string)));
}
async function sameAs(got: Map<string, Row>, want: Built[], owner: string) {
  for (const b of want) {
    const row = got.get(`${b.store}|${b.key}`);
    assert.ok(row, `${b.store} ${b.key.split(':')[0]}: the row stands under its new name`);
    if (b.value === undefined) { assert.deepEqual(row, b.row, b.key.split(':')[0]); continue; }
    assert.deepEqual(await contentsOf(b, row, owner, await B), b.value, `${b.key.split(':')[0]}: the same contents under the new key`);
    await assert.rejects(contentsOf(b, row, owner, await A), `${b.key.split(':')[0]}: shut for the old key`);
    assert.equal(row.fingerprint, b.row.fingerprint, 'the blinded index is the new one');
    assert.equal(row.salt, b.row.salt);
    assert.equal(row.enc_version, b.row.enc_version, 'a key row keeps its form');
  }
}
const nameOf = (b: { store: string; key: string }) => entriesOfRow(b.store, b.key)[0].name;
const spoil = (r: PlanRow, how: (p: Row) => Row): PlanRow => {
  const v = r.row.value;
  if (r.store !== 'settings') return { ...r, row: how(r.row) };
  return { ...r, row: { ...r.row, value: typeof v === 'string' ? JSON.stringify(how(JSON.parse(v))) : how(v as Row) } };
};
const shut = (p: Row): Row => ({ ...p, ciphertext: btoa('x'.repeat(40)) });

test('P1 the phone holds a row of every sealed entry; after the change it is the phone of the new password, row for row', async () => {
  const before = await phone(await A);
  const sealed = STORED_THINGS.filter((t) => t.lost !== undefined || t.special === 'made-again').map((t) => t.name).sort();
  assert.deepEqual([...new Set(before.map(nameOf))].filter((n) => n !== 'index-marker').sort(), sealed);
  const rows = plain(before);
  const p = await plan(rows);
  const got = carriedOut(rows, p), want = await phone(await B);
  assert.deepEqual([...got.keys()].sort(), want.map((b) => `${b.store}|${b.key}`).sort());
  await sameAs(got, want, ME);
  assert.ok(p.ok);
  assert.deepEqual([p.kept, p.leftOut, p.tightened, p.peopleMissing, p.damagedBooks, p.owners, p.untouchedOwners], [{}, {}, {}, [], [], 1, 0]);
});

test('P2 two owners under one password both change; one under another password stays byte for byte and is only counted', async () => {
  const third = plain(await phone(await C, hex('e'), false));
  const rows = [...plain(await phone(await A)), ...plain(await phone(await A, OTHER)), ...third, { store: 'settings', key: 'key_epoch', row: { key: 'key_epoch', value: 4 } }];
  const p = await plan(rows);
  const got = carriedOut(rows, p);
  await sameAs(got, await phone(await B), ME);
  await sameAs(got, await phone(await B, OTHER), OTHER);
  for (const r of third) assert.deepEqual(got.get(`${r.store}|${r.key}`), r.row);
  assert.deepEqual(got.get('settings|key_epoch'), { key: 'key_epoch', value: 4 });
  assert.ok(p.ok);
  assert.deepEqual([p.owners, p.untouchedOwners, p.strayOwners], [2, 1, 0]);
});

test('P3 a stop or a pair row of somebody no record knows refuses; a Know row of theirs is left out and counted', async () => {
  const rows = plain(await phone(await A));
  const nobody = async (entry: 'latch' | 'pair') => {
    const n = await beaconPairId(await deriveOwnerIndexKey((await A).names, ME), hex('9'));
    const name = `${ME}:${entry === 'latch' ? 'local:' : ''}${n}`;
    return { store: 'settings', key: `beacon_${entry}:${name}`, row: { key: `beacon_${entry}:${name}`, value: JSON.stringify(await encryptContactRecord((await A).session, `beacon-${entry}:${name}`, ME, { pairId: n })) } };
  };
  assert.deepEqual(await plan([...rows, await nobody('latch')]), { ok: false, refusedBy: 'beacon-latch-rows', why: 'nobody' });
  assert.deepEqual(await plan([...rows, await nobody('pair')]), { ok: false, refusedBy: 'beacon-pair-rows', why: 'nobody' });
  const n = await mac(await deriveKnowRowIdKey((await A).names, ME), hex('9'));
  const stray = { store: 'settings', key: `know_table:${ME}:${n}`, row: { key: `know_table:${ME}:${n}`, value: JSON.stringify(await encryptContactRecord((await A).session, `know-table:${ME}:${n}`, ME, {})) } };
  const p = await plan([...rows, stray]);
  assert.equal(carriedOut([...rows, stray], p).has(`settings|${stray.key}`), false);
  assert.deepEqual(p.ok && p.leftOut, { 'know-table': 1 });
});

/** What stands OUTSIDE the seals and is made from the old password: names, the contacts' index, the book's check value. None of it may be anywhere afterwards: it lets guesses be tested. */
function nothingOfTheOldPassword(before: readonly PlanRow[], after: Map<string, Row>, label: string) {
  const made: string[] = [];
  for (const r of before) {
    const thing = entriesOfRow(r.store, r.key)[0];
    if (r.store === 'contacts') made.push(String(r.row.fingerprint));
    else if (thing.name === 'contact-manifest') made.push(String(r.row.value));
    else if ('renamed' in thing && thing.renamed && thing.at.in === 'family') { const name = r.key.slice(thing.at.prefix.length + ME.length + 1).replace(/^[a-z]+:/, ''); made.push(...name.split(':').filter((part) => part.length >= 16 && part !== KEY_ID)); }
  }
  assert.ok(new Set(made).size >= 8, `the names are found (found ${new Set(made).size})`);
  const all = [...after].map(([k, row]) => `${k} ${JSON.stringify(row)}`).join('\n');
  for (const m of new Set(made)) assert.equal(all.includes(m), false, `${label}: ${m.slice(0, 12)} is made from the old password and still there`);
}

test('P4 one row that does not open, for each entry in turn: the answer of the list, and a row that stays is the same bytes', async () => {
  const rows = plain(await phone(await A));
  const done = new Set<string>();
  for (const [i, r] of rows.entries()) {
    const name = nameOf(r);
    if (!(name in RESEAL_RULES) || done.has(name)) continue;
    done.add(name);
    const bad = rows.map((x, j) => (i === j ? spoil(x, shut) : x));
    const p = await plan(bad);
    const rule = RESEAL_RULES[name as keyof typeof RESEAL_RULES].shut;
    if (rule === 'refuse') { assert.deepEqual(p, { ok: false, refusedBy: name, why: 'shut' }, name); continue; }
    const got = carriedOut(bad, p);
    assert.ok(p.ok);
    if (rule === 'keep') {
      const want = name === 'contacts' ? { ...bad[i].row, fingerprint: await blindFingerprint(await deriveOwnerIndexKey((await B).names, ME), FRIEND) } : bad[i].row;
      assert.deepEqual(got.get(`${r.store}|${r.key}`), want, name); assert.equal(p.kept[name], 1, name);
    }
    else if (rule === 'leave-out') { assert.equal(got.has(`${r.store}|${r.key}`), false, name); assert.equal(p.leftOut[name], 1, name); }
    else assert.equal(p.tightened[name], 1, name);
    nothingOfTheOldPassword(bad, got, name);
    assert.deepEqual(p.peopleMissing, name === 'contacts' || name === 'second-sets' || name === 'gate-outbound-passes' ? [name] : [], name);
  }
  assert.deepEqual([...done].sort(), Object.keys(RESEAL_RULES).sort());
});

test('P5 one row in a newer form, for each entry in turn: refused, unless it is a cache', async () => {
  const rows = plain(await phone(await A));
  const done = new Set<string>();
  for (const [i, r] of rows.entries()) {
    const name = nameOf(r);
    if (!(name in RESEAL_RULES) || done.has(name)) continue;
    done.add(name);
    const p = await plan(rows.map((x, j) => (i === j ? spoil(x, (v) => ({ ...v, enc_version: 3 })) : x)));
    assert.equal(p.ok, RESEAL_RULES[name as keyof typeof RESEAL_RULES].cache === true, name);
  }
  assert.deepEqual([...done].sort(), Object.keys(RESEAL_RULES).sort());
});

test('P6 a shut mark of what is owed is written as owed; a damaged book goes on, is marked and named, and its old check value is gone', async () => {
  const rows = plain(await phone(await A)).map((r) => (r.key.startsWith('know_owed:') ? spoil(r, shut) : r));
  const got = carriedOut(rows, await plan(rows));
  const owed = await decryptContactRecord<Row>((await B).session, `know-owed:${ME}`, ME, JSON.parse(got.get(`settings|know_owed:${ME}`)!.value as string));
  assert.equal(owed.s, 1);
  const mark = { store: 'settings', key: `contact_integrity:${ME}`, row: { key: `contact_integrity:${ME}`, value: 'ok' } };
  for (const extra of [[], [mark]]) {
    const lost = [...plain(await phone(await A)).filter((r) => !r.key.startsWith('c1-')), ...extra]; // a contact is missing: the check value doesn't fit
    const p = await plan(lost);
    const after = carriedOut(lost, p);
    assert.deepEqual(p.ok && p.damagedBooks, [ME]);
    assert.deepEqual(after.get(`settings|contact_integrity:${ME}`), { key: `contact_integrity:${ME}`, value: 'corrupt' });
    const old = lost.find((r) => r.key === `contact_manifest:${ME}`)!.row.value;
    assert.equal([...after.values()].some((r) => r.value === old), false);
  }
});

test('P7 refused: no marker of the index move, a row the table does not know. Left as it is: a key row that was never sealed', async () => {
  assert.deepEqual(await plan(plain(await phone(await A, ME, false))), { ok: false, refusedBy: 'index-marker', why: 'no-marker' });
  const rows = plain(await phone(await A));
  assert.deepEqual(await plan([...rows, { store: 'settings', key: 'something_new:x', row: { key: 'something_new:x' } }]), { ok: false, refusedBy: 'settings', why: 'unknown-row' });
  const old = rows.map((r) => (r.store === 'pq_keys' ? { ...r, row: { fingerprint: ME, bundle: { a: 1 } } } : r));
  const p = await plan(old);
  assert.deepEqual(carriedOut(old, p).get(`pq_keys|${ME}`), { fingerprint: ME, bundle: { a: 1 } });
  assert.deepEqual(p.ok && [p.kept, p.neverSealed], [{}, { pq_keys: 1 }]);
});

test('P8 an engine that fails says nothing about a row: the change stops with that error', async () => {
  const rows = plain(await phone(await A));
  const noDecrypt = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt']);
  await assert.rejects(plan(rows, { old: { ...(await A), session: noDecrypt } }), { name: 'InvalidAccessError' });
});

test('P9 the count closes: no end, two ends, an unknown end and a row read twice all throw', () => {
  const m = (...k: string[]) => new Map(k.map((x) => [x, 1]));
  assert.doesNotThrow(() => closeTheCount(['a', 'b', 'c'], m('a', 'new'), m('b'), new Set(['c'])));
  assert.throws(() => closeTheCount(['a', 'b'], m('a'), m(), new Set()));
  assert.throws(() => closeTheCount(['a'], m('a'), m('a'), new Set()));
  assert.throws(() => closeTheCount(['a'], m('a'), m(), new Set(['a'])));
  assert.throws(() => closeTheCount(['a'], m('a'), m('z'), new Set()));
  assert.throws(() => closeTheCount(['a', 'a'], m('a'), m(), new Set()));
});

test('P10 a damaged contact: their Know rows are left out and counted, the change goes on, and the answer names the source that was short. A stop on them refuses', async () => {
  const rows = plain(await phone(await A));
  // FRIEND is in the trust list and both pass lists too. Here only the contact knows them, and it doesn't open.
  const only = await Promise.all(rows.filter((r) => !/^(trust_grants|gate_passes|gate_outbound|beacon_pair|beacon_confirmed|carrier_[a-z]+):/.test(r.key)).map(async (r) => (r.key === `c1-${ME[0]}` ? spoil(r, shut) : r)));
  const p = await plan(only);
  assert.ok(p.ok, JSON.stringify(p));
  assert.deepEqual([p.kept, p.leftOut, p.peopleMissing, p.damagedBooks], [{ contacts: 1 }, { 'know-session': 1, 'know-run': 1, 'know-table': 1, 'know-held': 1, 'know-viewer': 1 }, ['contacts'], [ME]]);
  const name = `${ME}:local:${await beaconPairId(await deriveOwnerIndexKey((await A).names, ME), FRIEND)}`;
  const stop = { store: 'settings', key: `beacon_latch:${name}`, row: { key: `beacon_latch:${name}`, value: JSON.stringify(await encryptContactRecord((await A).session, `beacon-latch:${name}`, ME, { v: 1, kind: 'removed' })) } };
  assert.deepEqual(await plan([...only, stop]), { ok: false, refusedBy: 'beacon-latch-rows', why: 'nobody' });
});

test('P11 a stop set on the id a contact\'s KEYS give is found though the contact is filed under another id, and no list names them', async () => {
  const rows = plain(await phone(await A)).filter((r) => !r.key.startsWith('suppression:'));
  const got = carriedOut(rows, await plan(rows));
  assert.ok(got.has(`settings|beacon_latch:${ME}:local:${await beaconPairId(await deriveOwnerIndexKey((await B).names, ME), BY_KEYS)}`));
  assert.deepEqual(await plan(rows, { personIds: async (c) => [String(c.fingerprint)] }), { ok: false, refusedBy: 'beacon-latch-rows', why: 'nobody' });
});

test('P12 a damaged contact nobody else knows gets random bytes for an index; two rows never get one index', async () => {
  const rows = plain(await phone(await A));
  const contact = (n: string) => rows.find((r) => r.key === `${n}-${ME[0]}`)!;
  const lonely = rows.map((r) => (r === contact('c1') ? { ...spoil(r, shut), row: { ...spoil(r, shut).row, fingerprint: 'made-from-somebody-else' } } : r));
  const [one, two] = await Promise.all([plan(lonely), plan(lonely)]);
  const index = (p: Awaited<ReturnType<typeof plan>>) => String(carriedOut(lonely, p).get(`contacts|c1-${ME[0]}`)!.fingerprint);
  assert.match(index(one), /^[A-Za-z0-9+/]{43}=$/);
  assert.notEqual(index(one), index(two));
  // A second row about the same person, with a stale index of its own.
  const again = { ...contact('c1'), key: `c9-${ME[0]}`, row: { id: `c9-${ME[0]}`, owner_fingerprint: ME, fingerprint: 'stale', ...(await encryptContactRecord((await A).session, `c9-${ME[0]}`, ME, { id: `c9-${ME[0]}`, fingerprint: FRIEND, version: 1 })) } };
  for (const twice of [[...rows, again], [again, ...rows], [...rows.map((r) => (r === contact('c1') ? spoil(r, shut) : r)), again]]) {
    const held = [...carriedOut(twice, await plan(twice))].filter(([k]) => k.startsWith('contacts|')).map(([, r]) => r.fingerprint).filter((f) => f !== undefined);
    assert.equal(new Set(held).size, held.length, 'the store would refuse the whole change');
  }
});

test('P13 a record that opens and has an odd shape is sealed again as it is, unless it is a decision of the owner', async () => {
  const rows = plain(await phone(await A));
  const odd = async (prefix: string, id: string) => Promise.all(rows.map(async (r) => (r.key === `${prefix}:${ME}` ? { ...r, row: { ...r.row, value: await encryptContactRecord((await A).session, id, ME, 'odd') } } : r)));
  for (const [name, prefix] of [['second-sets', 'second_sets'], ['gate-outbound-passes', 'gate_outbound'], ['beacon-confirmed', 'beacon_confirmed']]) {
    const bad = await odd(prefix, RECORD_IDS[name]);
    const p = await plan(bad);
    assert.ok(p.ok, name);
    assert.deepEqual(p.kept, {}, name);
    assert.equal(await decryptContactRecord((await B).session, RECORD_IDS[name], ME, carriedOut(bad, p).get(`settings|${prefix}:${ME}`)!.value as { iv: string; ciphertext: string }), 'odd', name);
  }
  assert.deepEqual(await plan(await odd('trust_grants', RECORD_IDS['trust-grants'])), { ok: false, refusedBy: 'trust-grants', why: 'shut' });
});

test('P14 a contact that was never sealed is counted and stays; a stop on that person, whom nothing else names, goes through as it does for a sealed one', async () => {
  const LONELY = hex('9');
  const rows = plain(await phone(await A));
  const open: PlanRow = { store: 'contacts', key: 'c-plain', row: { id: 'c-plain', owner_fingerprint: ME, fingerprint: LONELY } };
  const stopKey = async (k: PasswordKeys) => `beacon_latch:${ME}:local:${await beaconPairId(await deriveOwnerIndexKey(k.names, ME), LONELY)}`;
  const was = await stopKey(await A);
  const stop: PlanRow = { store: 'settings', key: was, row: { key: was, value: JSON.stringify(await encryptContactRecord((await A).session, `beacon-latch:${was.slice('beacon_latch:'.length)}`, ME, { v: 1, kind: 'removed' })) } };
  assert.deepEqual(await plan([...rows, stop]), { ok: false, refusedBy: 'beacon-latch-rows', why: 'nobody' });
  const all = [...rows, open, stop];
  const p = await plan(all);
  const got = carriedOut(all, p);
  assert.ok(p.ok && got.has(`settings|${await stopKey(await B)}`), 'the stop is found under the new name');
  assert.deepEqual([p.neverSealed, p.kept, p.damagedBooks], [{ contacts: 1 }, {}, []]);
  assert.deepEqual(got.get('contacts|c-plain'), open.row);
});

test('P15 a contact whose owner field is gone belongs to no identity: counted apart, and its old index is gone', async () => {
  const rows = plain(await phone(await A)).map((r) => (r.key === `c1-${ME[0]}` ? { ...r, row: Object.fromEntries(Object.entries(r.row).filter(([k]) => k !== 'owner_fingerprint')) } : r));
  const p = await plan(rows);
  const got = carriedOut(rows, p);
  assert.ok(p.ok);
  assert.deepEqual([p.owners, p.untouchedOwners, p.strayOwners, p.damagedBooks], [1, 0, 1, [ME]]);
  nothingOfTheOldPassword(rows, got, 'no owner');
  const after = got.get(`contacts|c1-${ME[0]}`)!;
  assert.deepEqual({ ...rows.find((r) => r.key === `c1-${ME[0]}`)!.row, fingerprint: after.fingerprint }, after, 'what is sealed stays as it is');
});

test('P16 the keys a plan opened are wiped when it is done, and when it refuses', async () => {
  const rows = plain(await phone(await A));
  const real = crypto.subtle.decrypt;
  for (const refuse of [false, true]) {
    const seen: Uint8Array[] = [];
    crypto.subtle.decrypt = async function (this: SubtleCrypto, ...a: Parameters<SubtleCrypto['decrypt']>) {
      const out = await real.apply(crypto.subtle, a);
      if (Buffer.from(out).toString().startsWith('{"secret":')) seen.push(new Uint8Array(out));
      return out;
    } as typeof real;
    try { assert.equal((await plan(refuse ? rows.map((r) => (r.key.startsWith('trust_grants:') ? spoil(r, shut) : r)) : rows)).ok, !refuse); } finally { crypto.subtle.decrypt = real; }
    assert.equal(seen.length, 6, 'the six key rows');
    for (const bytes of seen) assert.ok(bytes.every((x) => x === 0), 'wiped');
  }
});
