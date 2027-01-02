// src/lib/identity/owner-sealed-settings.test.ts
// Every owner-sealed settings record is named in ONE list (OWNER_SEALED_SETTINGS in client-store.ts), and the restore's passphrase check and snapshot walk that list.
// A sealed record that is written but not listed would sit beside a restore it cannot see: this test makes that red.
// BOUND: these checks see DIRECT calls to encryptContactRecord( only. An alias (`const seal = encryptContactRecord; seal(...)`) or a re-export wrapper escapes them.
// Run: node --import tsx --test src/lib/identity/owner-sealed-settings.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { STORED_THINGS } from './sealed-stores';

const root = new URL('../../', import.meta.url).pathname; // src/
const store = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
/** What the walk over the held set goes through: the table says it (sealed-stores.ts), and sealed-walk.test.ts N1 holds that exactly these are opened, in order. */
const heldNames = STORED_THINGS.filter((t) => t.held).map((t) => t.name);
const notHeld = (what: RegExp, least: number, why: string) => {
  const met = STORED_THINGS.filter((t) => what.test(t.name));
  assert.ok(met.length >= least, `control: the entries are found (${met.length})`);
  assert.deepEqual(met.filter((t) => t.held).map((t) => t.name), [], why);
};

const listBody = (() => {
  const a = store.indexOf('export const OWNER_SEALED_SETTINGS');
  assert.ok(a >= 0, 'the list exists');
  const b = store.indexOf('\n] as const', a);
  assert.ok(b > a, 'the list ends');
  return store.slice(a, b);
})();
const listed = [...listBody.matchAll(/\{ name: '([a-z-]+)', recordId: ([A-Z_]+), settingKey: ([A-Za-z]+) \}/g)].map((m) => ({ name: m[1], recordId: m[2], settingKey: m[3] }));

// The sealed CACHES (OWNER_SEALED_CACHES): sealed like the records above, deliberately outside the held set, exports and backups.
const cacheBody = (() => {
  const a = store.indexOf('export const OWNER_SEALED_CACHES');
  assert.ok(a >= 0, 'the cache list exists');
  return store.slice(a, store.indexOf('\n];', a));
})();
const caches = [...cacheBody.matchAll(/\{ name: '([a-z-]+)', recordId: ([A-Z_]+), settingKey: ([A-Za-z]+) \}/g)].map((m) => ({ name: m[1], recordId: m[2], settingKey: m[3] }));

const sources = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
  const p = join(dir, f);
  if (statSync(p).isDirectory()) return f === 'node_modules' ? [] : sources(p);
  return /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) ? [p] : [];
});
/** The password change's own seals, by file: what each call hands in. */
const resealCalls = (): Record<string, string[]> => Object.fromEntries(readdirSync(join(root, 'lib/identity')).filter((f) => /^reseal-.*\.ts$/.test(f) && !/\.test\./.test(f)).sort()
  .map((f): [string, string[]] => [f, [...readFileSync(join(root, 'lib/identity', f), 'utf8').matchAll(/encryptContactRecord\(([^()]*)\)/g)].map((m) => m[1])]).filter(([, c]) => c.length));

test('S1 every encryptContactRecord(<the snapshot key>, <RESERVED_ID>, ...) call site in src/ uses an id whose class is stated', () => {
  const ids = new Set([...listed, ...caches].map((l) => l.recordId));
  // Owner work queue: holds an owner's pending choice; empty with a line when unreadable; never in the held set; in no backup;
  // owner and row name sealed in; deleted with the identity and by Forget who I told. It is deliberately neither an owner record
  // the restore passphrase check enumerates nor a disposable cache.
  const workQueues = new Set(['OWED_UPDATES_RECORD_ID']);
  const used = new Set<string>();
  for (const file of sources(root)) {
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([A-Z][A-Z0-9_]*)\s*,/g)) used.add(m[1]);
  }
  assert.ok(used.size >= 6, `the reserved ids are found at their call sites (found ${used.size})`);
  for (const id of used) assert.ok(ids.has(id) || workQueues.has(id), `${id} seals a record but is not in OWNER_SEALED_SETTINGS, OWNER_SEALED_CACHES or the stated work-queue class`);
  for (const id of ids) assert.ok(used.has(id), `${id} is listed but no call site seals it (a stale entry)`);
  for (const id of workQueues) {
    assert.ok(used.has(id), `${id} is classified but no call site seals it`);
    assert.equal(ids.has(id), false, `${id} is a work queue: never in the held-set record list or the cache list`);
  }
});

test('S1b the cache list holds ONLY the trust-line tables, shares nothing with the record list, and neither the held set nor an export reads it', () => {
  assert.deepEqual(caches.map((c) => c.name), ['trust-line-tables'], 'a new cache needs a review: never put an owner decision here');
  assert.deepEqual(caches.map((c) => c.recordId), ['TRUST_LINE_TABLES_RECORD_ID']);
  assert.match(store, /const TRUST_LINE_TABLES_RECORD_ID = 'trust:line-tables';/);
  for (const c of caches) {
    assert.equal(listed.some((l) => l.name === c.name || l.recordId === c.recordId || l.settingKey === c.settingKey), false, `${c.name} is not also an owner record`);
  }
  notHeld(/^(trust-line-tables|know-|carrier-)/, 19, 'the held set never has a cache or a carrier row: a leftover row can never refuse a restore');
  const ex = store.slice(store.indexOf('export async function exportAll('), store.indexOf('\n}\n', store.indexOf('export async function exportAll(')));
  assert.ok(ex.length > 0, 'exportAll exists');
  assert.doesNotMatch(ex, /OWNER_SEALED_CACHES|trust_line|TRUST_LINE|TrustLine|know_session|KnowSession|knowSession|know_viewer|KnowViewer|knowViewer|carrier_|CarrierStore|carrierSealer/, 'exportAll never names the tables, the Know session rows or the carrier rows');
});

test('S2 the list has no duplicate name, id or key, and its ids are the reserved ones (never a contact id)', () => {
  assert.equal(new Set(listed.map((l) => l.name)).size, listed.length, 'names are unique');
  assert.equal(new Set(listed.map((l) => l.recordId)).size, listed.length, 'record ids are unique');
  assert.equal(new Set(listed.map((l) => l.settingKey)).size, listed.length, 'setting keys are unique');
  assert.deepEqual(listed.map((l) => l.name), ['install', 'suppression', 'held-affirms', 'delivery-default', 'lens-book', 'beacon-seeds', 'beacon-key', 'beacon-confirmed', 'removed-contacts', 'suppression-pending', 'restored-from-old-backup', 'gate-passes', 'gate-outbound-passes', 'proven-identities', 'pair-keys', 'second-sets', 'unanswered-sets', 'ended-invites', 'held-answers', 'consumed-answers', 'restore-mark', 'trust-grants', 'method-history', 'owner-card', 'local-methods', 'pending-visibility', 'visibility-default', 'atrest-codes', 'atrest-gate', 'identity-hold-index', 'open-invites', 'file-key']);
  for (const l of listed) assert.match(store, new RegExp(`const ${l.recordId} = '[a-z0-9]+:[a-z-]+';`), `${l.recordId} is a reserved id constant`);
});

test('S3 the sealed writes that are NOT a listed record are exactly six: the contact row (its own id), the beacon ports\' sealer (a caller-chosen AAD for the pair and latch rows), the Know session sealer, the carrier sealer and the identity hold sealer (each AAD from the ROW KEY) and the replay store\'s sealer (the AAD is the ROW KEY)', () => {
  const m = [...store.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([a-z][A-Za-z0-9_]*)\s*,/g)].map((x) => x[1]);
  assert.deepEqual(m, ['id', 'aad', 'knowAad', 'carrierAad', 'holdAad', 'recordId'], 'the contact row, the beacon sealer, the Know session sealer, the carrier sealer, the identity hold sealer, then the replay store\'s sealer: a seventh lowercase-id site must be classified and covered by the restore check before it is added here');
  const a = store.indexOf('function beaconSessionSealer(');
  assert.ok(a >= 0, 'the sealer exists');
  assert.match(store.slice(a, store.indexOf('\n}\n', a)), /encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*aad\s*,/, 'the aad site is the beacon sealer');
  // The Know session site, classified: its rows are a CACHE of open exchanges (know-session-store.ts), not owner records, so like the replay store's rows they are
  // DELIBERATELY not members of the held set. Across a re-key both the seal key and the row-id key change with the passphrase, so an old row fails to open and is
  // deleted by resetUnreadable, never kept and never read as absent (know-session-store.test.ts A6, A6c, A11). The sender's viewer rows (know-viewer-store.ts) share this sealer:
  // device only, never in a backup; after a re-key an old one fails to open, its viewer's next plan is a FULL, and a Remove deletes it whole.
  const k = store.indexOf('function knowSessionSealer(');
  assert.ok(k >= 0, 'the Know session sealer exists');
  assert.match(store.slice(k, store.indexOf('\n}\n', k)), /encryptContactRecord\(\s*snapshot\(\)\.key\s*,\s*knowAad\s*,/, 'the knowAad site is the Know session sealer');
  notHeld(/^know-/, 8, 'and the held set does not have it: the exemption is stated, not an oversight');
  // The carrier site, classified: its rows are DEVICE-ONLY transport state of the update carrier (carrier-store.ts), not owner records and never in a backup (a restore =
  // keys kept, rows gone), so they are DELIBERATELY not members of the held set. Unlike a cache they are never reset in bulk: the carrier's guard resets one row at a time
  // when the owner's canary still opens (update-carrier.ts UNREADABLE ROWS; carrier-repair.test.ts Q1-Q5).
  const c = store.indexOf('function carrierSealer(');
  assert.ok(c >= 0, 'the carrier sealer exists');
  assert.match(store.slice(c, store.indexOf('\n}\n', c)), /encryptContactRecord\(\s*snapshot\(\)\.key\s*,\s*carrierAad\s*,/, 'the carrierAad site is the carrier sealer');
  notHeld(/^carrier-/, 10, 'and the held set does not have it: the exemption is stated, not an oversight');
  // The identity hold site, classified: its rows are OWNER RECORDS on the device (identity-hold-store.ts: what this phone knows of one person's key changes), so
  // unlike the Know and carrier rows they ARE members of the held set (S5b): a restore under another passphrase is refused while one exists. A sealer of its own, so
  // a change to another collection's sealer can't move these rows.
  const h = store.indexOf('function holdSealer(');
  assert.ok(h >= 0, 'the identity hold sealer exists');
  assert.match(store.slice(h, store.indexOf('\n}\n', h)), /encryptContactRecord\(\s*snapshot\(\)\.key\s*,\s*holdAad\s*,/, 'the holdAad site is the identity hold sealer');
  assert.match(store.slice(h, store.indexOf('\n}\n', h)), /decryptContactRecord<unknown>\(\s*_sessionKey\s*,\s*holdAad\s*,/, 'and it opens under the same one');
  // The third site, classified: the replay store's rows and salt are a CACHE of replay protection, not owner records, so they are DELIBERATELY not members of the
  // held set that the restore's passphrase check opens (a restore must not read as "stopped partway" because of them). Their safety across a re-key lives elsewhere and is pinned there:
  // a restore that changes the key is refused by the domain guard whenever held records exist, the passphrase change purges them BEFORE it re-keys (gate-claim-glue.test.ts G18), and a
  // salt that fails authentication is replaced and counted (gate-claim-store.test.ts B1).
  const g = store.indexOf('async function sealGateClaimRow(');
  assert.ok(g >= 0, 'the replay store\'s sealer exists');
  assert.match(store.slice(g, store.indexOf('\n}\n', g)), /encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*recordId\s*,/, 'the recordId site is the replay store\'s sealer');
  notHeld(/^gate-claim-/, 2, 'and the held set does not have it: that exemption is the classification above, stated, not an oversight');
});

test('S3b the one sealed write whose record id is computed at the call is the waiting answer of a meeting (one row per invite mailbox): it is IN the held set and in the restore snapshot, never in an export', () => {
  const m = [...store.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([a-z][A-Za-z0-9_]*\([^()]*\))\s*,/g)].map((x) => x[1]);
  assert.deepEqual(m, ['meetAnswerRecordId(rec.box)'], 'another one needs a review: is it an owner record, a cache or device-only state?');
  const body = (head: string) => { const at = store.indexOf(head); assert.ok(at >= 0, head); return store.slice(at, store.indexOf('\n}\n', at)); };
  const entry = STORED_THINGS.find((t) => t.name === 'meet-answer-rows');
  assert.equal(entry?.held, 'member', 'a restore under another passphrase is refused while one waits');
  assert.equal(entry?.snapshot, true);
  assert.doesNotMatch(body('export async function exportAll('), /meet_answer|[mM]eetAnswer/);
});

test('S3c the plan of a new password seals rows that are there already, under the fresh key and the name the row has: one call for the contact book, one for everything else', () => {
  // Which rows those are is no decision of these two files: every entry of the table has its answer (reseal-rules.ts), and a row the table doesn't know stops the change.
  assert.deepEqual(resealCalls(), { 'reseal-book.ts': ['fresh.session, id as string, owner, value'], 'reseal-plan.ts': ['key, sealedAs, owner, value'] }, 'another one needs a review');
  const plan = readFileSync(join(root, 'lib/identity/reseal-plan.ts'), 'utf8');
  const keys = [...plan.matchAll(/sealPayload\(([^,()]+),/g)].map((m) => m[1]).filter((k) => k !== 'key: CryptoKey');
  assert.ok(keys.length >= 4, `the uses are found (found ${keys.length})`);
  assert.deepEqual([...new Set(keys)], ['fresh.session'], 'never under the old key');
});

test('S4 every encryptContactRecord( call in src/ is one S1, S3, S3b or S3c recognises (a call with another key variable, or a lowercase id, cannot slip past them)', () => {
  let all = 0, s1 = 0, s3 = 0, s3b = 0;
  for (const file of sources(root)) {
    // code only: a comment that names the function is not a call
    const text = readFileSync(file, 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    // every call, minus the function's own definition
    all += [...text.matchAll(/\bencryptContactRecord\(/g)].length - [...text.matchAll(/function\s+encryptContactRecord\(/g)].length;
    s1 += [...text.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([A-Z][A-Z0-9_]*)\s*,/g)].length;
    s3 += [...text.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([a-z][A-Za-z0-9_]*)\s*,/g)].length;
    s3b += [...text.matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*[a-z][A-Za-z0-9_]*\([^()]*\)\s*,/g)].length;
  }
  assert.ok(all >= 7, `the calls are found (found ${all})`);
  const s3c = Object.values(resealCalls()).flat().length;
  assert.equal(all, s1 + s3 + s3b + s3c, `${all} encryptContactRecord( calls in src/ but S1, S3, S3b and S3c recognise ${s1 + s3 + s3b + s3c}: a sealed record written another way is not covered by the list`);
});

// ---- the restore's passphrase check also opens EVERY beacon pair and latch row (collections, not single records) ----
const codeOnlyText = (text: string) => text.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
const fnOf = (head: string) => {
  const a = store.indexOf(head);
  assert.ok(a >= 0, `${head} exists`);
  const ends = ['\nexport ', '\n/**'].map((m) => store.indexOf(m, a + 1)).filter((i) => i !== -1);
  return codeOnlyText(store.slice(a, Math.min(...ends)));
};
const heldSetBody = fnOf('async function readHeldSet(');
const heldLines = codeOnlyText(store.slice(store.indexOf('const HELD_LINES = ['), store.indexOf('\n] as const satisfies', store.indexOf('const HELD_LINES = ['))));
const rowsBody = fnOf('async function storedRowsOf(');
const recordBody = fnOf('function heldRecordOf(');
const openLoopBody = fnOf('async function openHeldRecords(');

test('S5 the held set has EVERY row of both beacon collections, mapped with the ports\' own AAD; a row that cannot be mapped or parsed is malformed, and a malformed record refuses', () => {
  for (const n of ['beacon-pair-rows', 'beacon-latch-rows']) {
    assert.equal(STORED_THINGS.find((t) => t.name === n)?.held, 'member', `${n}: in the walk`);
    assert.ok(heldLines.includes(`{ name: '${n}', opens: 'payload', kind: 'beacon', json: true, aad: beaconRowAad }`), `${n}: the AAD comes from the ports' one definition, and it has no legacy form`);
  }
  assert.match(rowsBody, /for \(const key of start === null \? \[\] : await txKeysWithPrefix\('settings', start\)\) \{/, 'EVERY key of a collection (no slice, no first-only)');
  assert.match(heldSetBody, /for \(const \{ key, row \} of await storedRowsOf\(thing, fingerprint\)\) held\.push\(heldRecordOf\(line, thing, fingerprint, key, row\)\);/, 'every row is a member');
  assert.match(recordBody, /const form: HeldForm = aad === null \? 'malformed' : sealedPayloadForm\(payload\);/, 'an unmappable row is malformed, and so is one whose payload is not in the current shape');
  assert.match(recordBody, /decryptContactRecord\(k, aad!, fingerprint,/, 'each row is opened with its own AAD');
  assert.deepEqual(STORED_THINGS.filter((t) => t.held === 'row-local').map((t) => t.name).sort(), ['atrest-codes', 'atrest-gate', 'gate-document-rows'], 'only the invite rows may be row-local');
  assert.match(openLoopBody, /if \(rec\.form !== 'encrypted'\) return false;[\s\S]*?if \(rec\.form === 'legacy' \|\| rec\.rowLocal === true\) continue;\s*if \(!\(await opens\(rec\)\)\) \{[\s\S]{0,120}return \{ every: false,/, 'a malformed non-row-local record refuses the restore');
  assert.match(openLoopBody, /for \(const rec of held\) \{[\s\S]*?if \(!\(await opens\(rec\)\)\) \{/, 'EVERY member is opened (not one per collection)');
});

test('S5b the held set has EVERY identity hold row, mapped with the store\'s own AAD; a row that cannot be mapped or parsed is malformed; the snapshot has their place; exportAll never names them', () => {
  const entry = STORED_THINGS.find((t) => t.name === 'identity-hold-rows');
  assert.equal(entry?.held, 'member', 'every row of the collection counts, and is never row-local');
  assert.ok(heldLines.includes("{ name: 'identity-hold-rows', opens: 'payload', kind: 'hold', json: true, aad: holdRowAad }"), 'the AAD comes from the store\'s one definition, and it has no legacy form');
  assert.equal(entry?.snapshot, true, 'one place for the collection');
  const ex = store.slice(store.indexOf('export async function exportAll('), store.indexOf('\n}\n', store.indexOf('export async function exportAll(')));
  assert.ok(ex.length > 0, 'exportAll exists');
  assert.doesNotMatch(ex, /identity_hold|IDENTITY_HOLD|identityHold|holdRow|holdIndex|HoldStore|holdSealer/, 'exportAll never names the identity hold rows or their index: device records, not in a plain backup');
});

test('S6 the beacon row AAD has ONE definition, in beacon-ports.ts: client-store builds none of its own', () => {
  assert.doesNotMatch(codeOnlyText(store), /beacon-(pair|latch):/, 'no AAD template in client-store.ts');
  const ports = codeOnlyText(readFileSync(new URL('../trust/beacon-ports.ts', import.meta.url), 'utf8'));
  assert.equal(ports.split('`beacon-pair:${').length - 1, 1, 'one pair AAD builder');
  assert.equal(ports.split('`beacon-latch:${').length - 1, 1, 'one latch AAD builder');
  assert.match(ports, /const aadOf = \(pairId: string\) => pairAad\(owner, pairId\);/, 'the store uses the shared builder');
  assert.match(ports, /const aadOf = \(source: Source, pairId: string\) => latchAad\(owner, source, pairId\);/, 'the latch uses the shared builder');
});

// ---- ONE held set: holding, the passphrase check and the open session all read it ----
const fnBody = (head: string) => fnOf(head);

test('S7 deviceHoldsOwner is "the held set has a member that is not legacy", the held set counts every owner-sealed settings record and every beacon row, and NOT the contact manifest (stated in its definition)', () => {
  assert.match(fnBody('export async function deviceHoldsOwner'), /return \(await readHeldSet\(fingerprint\)\)\.some\(\(r\) => r\.form !== 'legacy' && r\.rowLocal !== true\);/, 'holding = the held set has a member that is not legacy');
  for (const l of listed) assert.ok(heldNames.includes(l.name), `${l.name}: every listed record`);
  for (const n of ['beacon-pair-rows', 'beacon-latch-rows']) assert.ok(heldNames.includes(n), n);
  notHeld(/^contact-manifest$/, 1, 'the manifest holds nothing that can be opened: counting it would refuse every restore on such a device');
  assert.match(store, /NOT a member: the contact book manifest/, 'the exclusion is stated in the definition');
});

test('S9 the passphrase check and the open session iterate the SAME held set, so the three questions cannot disagree about what counts', () => {
  assert.match(fnBody('export async function passphraseOpensEveryHeldKeyRecord'), /return \(await openHeldRecords\(fingerprint, keyPerSalt\(passphrase\)\)\)\.every;/, 'the passphrase check');
  assert.match(fnBody('export async function sessionOpensOwner'), /return \(await openHeldRecords\(fingerprint, async \(\) => sessionKey\)\)\.every;/, 'the open session');
  assert.match(openLoopBody, /const held = await readHeldSet\(fingerprint\);/, 'both read the one held set');
  // Every reader of the held set is named: deviceHoldsOwner, the opening loop, and the legacy-device classifier, outcome check, mixed-unlock guard and passphrase check (deviceKeyState,
  // markVerifiedAndHealOwner, openMixedDevice, checkPassphraseFor), which read the SAME one definition rather than a list of their own.
  const heads = [...store.matchAll(/^(?:export )?(?:async )?function (\w+)/gm)].map((m) => ({ name: m[1], at: m.index as number }));
  const fnAt = (pos: number) => heads.filter((h) => h.at <= pos).at(-1)?.name ?? '?';
  const readers = [...store.matchAll(/await readHeldSet\(fingerprint\)/g)].map((m) => fnAt(m.index as number)).sort();
  assert.deepEqual(readers, ['checkPassphraseFor', 'deviceHoldsOwner', 'deviceKeyState', 'markVerifiedAndHealOwner', 'openHeldRecords', 'openMixedDevice']);
});

test('S8 the snapshot has one entry per beacon collection: the count and the digest of the key-sorted key + value rows', () => {
  const b = fnBody('export async function snapshotOwnerRows');
  for (const n of ['beacon-pair-rows', 'beacon-latch-rows']) assert.equal(STORED_THINGS.find((t) => t.name === n)?.snapshot, true, `${n}: a place of its own`);
  assert.match(fnBody('function familyPrefixOf('), /const own = beaconRowPrefixes\(fingerprint\);/, 'the prefixes are the ports\' one definition');
  assert.match(b, /\.sort\(\(a, b\) => \(family \? \(a\.key < b\.key \? -1 : a\.key > b\.key \? 1 : 0\)/, 'every key, sorted (a digest that does not depend on the order IndexedDB returns them)');
  assert.match(b, /family \? rows\.map\(\(\{ key, row \}\) => \(\{ key, value: row\.value \}\)\)/, 'each row contributes its key and its value');
});

// ---- the form of every held record is decided POSITIVELY: encrypted, legacy, or malformed ----
// Each form function is cut out by its OWN start and end markers: slicing to the next doc comment would let one function's lines satisfy another's pin (the contact and the key function share a line).
const between = (from: string, to: string) => {
  const a = store.indexOf(from);
  const b = store.indexOf(to, a + from.length);
  assert.ok(a >= 0 && b > a, `${from} .. ${to} found`);
  return codeOnlyText(store.slice(a, b));
};
const keyForm = between('function keyRecordForm(', 'function contactRowForm(');
const contactForm = between('function contactRowForm(', '/** A sealed payload');
const payloadForm = between('function sealedPayloadForm(', '\n}\n');

test('S10 a key record is legacy ONLY when it has no enc_version AND its store\'s old plaintext shape; an enc_version that is not the current one, or a missing field, is malformed (never skipped)', () => {
  assert.match(keyForm, /if \(r\.enc_version === ENC_VERSION \|\| isOwnerBoundKit\(store, r\)\) return typeof r\.salt === 'string' && typeof r\.iv === 'string' && typeof r\.ciphertext === 'string' \? 'encrypted' : 'malformed';/, 'a version this release reads (the current one, or an owner-bound recovery kit): encrypted, or malformed when a field is missing');
  assert.match(keyForm, /if \(r\.enc_version !== undefined\) return 'malformed';/, 'an enc_version that is present but not the current one is malformed');
  assert.match(keyForm, /return LEGACY_KEY_SHAPE\[store\]\?\.\(r\) \? 'legacy' : 'malformed';/, 'no enc_version: legacy only when the old plaintext shape is positively there');
  const shapes = codeOnlyText(store.slice(store.indexOf('const LEGACY_KEY_SHAPE'), store.indexOf('function keyRecordForm(')));
  for (const [s, f] of [['keys', 'privateKey'], ['pq_keys', 'bundle'], ['vaults', 'vault'], ['shards', 'shards_data']]) assert.match(shapes, new RegExp(`${s}: \\(r\\) => [^\\n]*r\\.${f}`), `${s} is legacy by its ${f}`);
  assert.match(shapes, /device_mailbox: undefined,/, 'device_mailbox has no legacy form: it was born encrypted');
});

test('S11 a contact row is legacy ONLY when it has no enc_version AND the plaintext fields; the current enc_version without iv or ciphertext, or any other enc_version, is malformed', () => {
  assert.match(contactForm, /if \(r\.enc_version === CONTACT_ENC_VERSION\) return typeof r\.iv === 'string' && typeof r\.ciphertext === 'string' \? 'encrypted' : 'malformed';/, 'the current version without iv or ciphertext is malformed (it was skipped as legacy)');
  assert.match(contactForm, /if \(r\.enc_version !== undefined\) return 'malformed';/, 'another enc_version is malformed');
  assert.match(contactForm, /\['fingerprint', 'name', 'email', 'public_key'\]\.every\(\(f\) => typeof r\[f\] === 'string'\) \? 'legacy' : 'malformed'/, 'no enc_version: legacy only with the plaintext fields');
  assert.doesNotMatch(heldSetBody + recordBody, /enc_version && /, 'no truthiness test on enc_version decides the form any more');
});

test('S12 a sealed payload (settings record or beacon row) has no legacy form: encrypted, or malformed (a missing field or an enc_version that is not the current one)', () => {
  assert.match(payloadForm, /if \(!p \|\| typeof p\.iv !== 'string' \|\| typeof p\.ciphertext !== 'string'\) return 'malformed';/);
  assert.match(payloadForm, /return p\.enc_version === undefined \|\| p\.enc_version === CONTACT_ENC_VERSION \? 'encrypted' : 'malformed';/);
  assert.doesNotMatch(payloadForm, /'legacy'/, 'there is no old plaintext form for these');
});
