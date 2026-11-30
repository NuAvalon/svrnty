// src/lib/identity/gate-pass-book.test.ts
// The owner's BOOK of issued passes, at rest: ONE owner-sealed record per owner in the settings store (the same pattern as the removed list and the lens book), updated only by
// a compare-and-swap. A pass is a secret that lets a person write to the owner, so it is sealed, never in any plaintext export, and the book hands the decision function ONLY the live
// ones. Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
//
// What is pinned: the pass and its id are fresh random bytes; the record is sealed (no form of a pass or an id in the stored row); a locked session or an unreadable row fails closed and
// is never overwritten; ids are unique BY CONSTRUCTION (one atomic update), including under concurrent writers; removing a person's passes and replacing every pass are each ONE
// atomic update; the record is listed among the sealed records; no export carries it; clearAll removes it; nothing outside the store calls the writers yet.
// Run: npx tsx --test src/lib/identity/gate-pass-book.test.ts   (the double resolves from node_modules after `npm ci`)

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  clearAll,
  exportAll,
  OWNER_SEALED_SETTINGS,
  readIssuedGatePasses,
  listLiveGatePasses,
  issueGatePass,
  _issueGatePassWithIdSourceForTests,
  removeGatePassesOfPeer,
  replaceAllGatePasses,
  parseGatePasses,
} from '@/lib/identity/client-store';
import { buildGatedPlaintext, decideGated } from '@/lib/crypto/gate-frame';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { gateInnerMac } from '@/lib/crypto/gate-token';

const REPO = join(__dirname, '..', '..', '..');
const CS = 'src/lib/identity/client-store.ts';
const clientStore = (): string => readFileSync(join(REPO, CS), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const PASS = 'gate-book-test-passphrase';
const MBX = 'mbx2_' + '3c'.repeat(32);
let n = 0;
const owner = (): string => `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64); // a fresh 64-hex owner per test
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);

// ---- look for a secret in every form, in a structure or in the raw stored row ----
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const toUrl = (s: string): string => s.replace(/\+/g, '-').replace(/\//g, '_');
function needles(secret: Uint8Array): string[] {
  const out: string[] = [bytesToHex(secret), bytesToHex(secret).toUpperCase(), Array.from(secret).join(',')];
  for (let k = 0; k < 3; k++) {
    const enc = b64(Buffer.concat([Buffer.alloc(k), secret])).replace(/=+$/, '');
    const cut = enc.slice(Math.ceil((k * 8) / 6), enc.length - ((k + secret.length) % 3 === 0 ? 0 : 1));
    out.push(cut, toUrl(cut));
  }
  return out;
}
const appearsIn = (haystack: unknown, secret: Uint8Array): boolean => {
  const text = JSON.stringify(haystack, (_k, v) => (v instanceof Uint8Array ? { __u8: Array.from(v) } : v));
  return needles(secret).some((x) => text.includes(x));
};
/** The row exactly as stored in the settings store, read straight from the (fake) database. */
async function rawSettingsRows(): Promise<unknown[]> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise<unknown[]>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };

test('H0 control: the search finds a secret in every form it could be stored in, and finds nothing for another', () => {
  const s = crypto.getRandomValues(new Uint8Array(32));
  const other = crypto.getRandomValues(new Uint8Array(32));
  for (const form of [bytesToHex(s), bytesToHex(s).toUpperCase(), Array.from(s).join(','), b64(s), toUrl(b64(s)), b64(Buffer.concat([Buffer.alloc(5), s, Buffer.alloc(3)]))]) assert.ok(appearsIn({ x: form }, s), form.slice(0, 12));
  assert.ok(appearsIn({ raw: new Uint8Array(Buffer.concat([Buffer.alloc(2), s])) }, s));
  assert.equal(appearsIn({ x: bytesToHex(other), y: b64(other) }, s), false);
});

test('H1 issuing: a fresh random 16-byte id and a fresh random 32-byte pass, never derived from the person: 60 issues are all different, even for the same person', async () => {
  await unlocked();
  const o = owner();
  const ids = new Set<string>();
  const passes = new Set<string>();
  for (let i = 0; i < 60; i++) {
    const { passId } = await issueGatePass(o, peerOf(i % 3)); // three people, 20 passes each
    assert.match(passId, /^[0-9a-f]{32}$/);
    ids.add(passId);
  }
  const book = await listLiveGatePasses(o);
  assert.equal(book.length, 60);
  for (const e of book) {
    assert.equal(e.pass.length, 32);
    assert.equal(e.pass.every((b) => b === 0), false);
    passes.add(bytesToHex(e.pass));
  }
  assert.equal(ids.size, 60);
  assert.equal(passes.size, 60, 'two passes for the same person are different');
  assert.deepEqual(Object.keys(book[0]).sort(), ['pass', 'passId'], 'the live view carries the id and the pass and NOTHING else (no person, no state)');
  const code = noComments(clientStore());
  const from = code.indexOf('const GATE_PASSES_RECORD_ID');
  const fn = code.indexOf('export async function replaceAllGatePasses', from);
  const section = code.slice(from, code.indexOf('\n}\n', fn) + 3);
  assert.ok(from > 0 && fn > from && section.length > 1500, 'the whole pass-book section was found');
  assert.doesNotMatch(section, /Math\.random/, 'never Math.random anywhere in the pass book');
  assert.match(section, /crypto\.getRandomValues\(new Uint8Array\(16\)\)/, 'the id comes from the platform CSPRNG');
  assert.match(section, /newGatePass\(\)/, 'the pass comes from the primitives CSPRNG function with no input');
});

test('H2 sealed at rest: the stored row holds no form of a pass, an id or a person; the owner can still read them back; the record is bound to its owner', async () => {
  await unlocked();
  const o = owner();
  const peer = peerOf(7);
  const { passId } = await issueGatePass(o, peer);
  const [entry] = await listLiveGatePasses(o);
  const rows = await rawSettingsRows();
  const mine = rows.filter((r) => JSON.stringify(r).includes(o));
  assert.equal(mine.length, 1, 'ONE row for this owner in the settings store');
  assert.equal(appearsIn(mine, entry.pass), false, 'no form of the pass in the stored row');
  assert.equal(appearsIn(mine, hexToBytes(passId)), false, 'no form of the id');
  assert.equal(JSON.stringify(mine).includes(peer), false, 'no person in the clear');
  const read = await readIssuedGatePasses(o);
  assert.equal(read.state, 'ok');
  assert.ok(read.state === 'ok' && read.value.length === 1 && read.value[0].passId === passId && read.value[0].peer === peer);
});

test('H3 fail closed: locked => every call refuses; an UNREADABLE row is never overwritten and never taken for an empty book', async () => {
  await unlocked();
  const o = owner();
  await issueGatePass(o, peerOf(1));
  lockSession();
  await assert.rejects(() => issueGatePass(o, peerOf(2)), /locked|unreadable|refus/i);
  await assert.rejects(() => listLiveGatePasses(o), /locked|unreadable|refus/i);
  await assert.rejects(() => removeGatePassesOfPeer(o, peerOf(1)), /locked|unreadable|refus/i);
  await assert.rejects(() => replaceAllGatePasses(o), /locked|unreadable|refus/i);
  assert.equal((await readIssuedGatePasses(o)).state, 'unreadable', 'locked reads as unreadable, never as absent');
  await unlocked();
  assert.equal((await listLiveGatePasses(o)).length, 1, 'nothing was written while locked');
  // a row that cannot be decrypted (a different key opens it as garbage): simulate by writing junk under the key
  const o2 = owner();
  await issueGatePass(o2, peerOf(1));
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  const key = `gate_passes:${o2}`;
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value: { iv: 'AAAA', ciphertext: 'AAAA', enc_version: 1 } }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.equal((await readIssuedGatePasses(o2)).state, 'unreadable');
  await assert.rejects(() => issueGatePass(o2, peerOf(2)));
  await assert.rejects(() => listLiveGatePasses(o2));
  const after = (await rawSettingsRows()).filter((r) => (r as { key?: string }).key === key) as Array<{ value: { iv: string } }>;
  assert.equal(after[0].value.iv, 'AAAA', 'the unreadable row was NOT overwritten');
});

test('H4 ids are unique BY CONSTRUCTION: a repeated id is redrawn, never overwrites, and a source that never gives a fresh id fails with nothing written', async () => {
  await unlocked();
  const o = owner();
  const fixed = hexToBytes('ab'.repeat(16));
  const queue = [fixed, fixed, fixed, hexToBytes('cd'.repeat(16))];
  const first = await _issueGatePassWithIdSourceForTests(o, peerOf(1), () => fixed);
  const before = (await listLiveGatePasses(o))[0];
  const second = await _issueGatePassWithIdSourceForTests(o, peerOf(2), () => queue.shift() as Uint8Array);
  assert.equal(first.passId, 'ab'.repeat(16));
  assert.equal(second.passId, 'cd'.repeat(16), 'the repeated ids were redrawn until a fresh one came');
  const book = await listLiveGatePasses(o);
  assert.equal(book.length, 2);
  assert.equal(new Set(book.map((e) => e.passId)).size, 2);
  assert.equal(bytesToHex(book.find((e) => e.passId === first.passId)!.pass), bytesToHex(before.pass), 'the first pass is unchanged');
  await assert.rejects(() => _issueGatePassWithIdSourceForTests(o, peerOf(3), () => fixed), /unique|id/i, 'a stuck id source is refused, not looped forever');
  assert.equal((await listLiveGatePasses(o)).length, 2, 'and nothing was written');
});

test('H5 many writers at once: NO LOST UPDATE: every pass that was reported issued is in the book, every id is unique, and a writer that loses the race too often FAILS LOUDLY with nothing written (the shared update helper gives up after 5 lost comparisons)', async () => {
  await unlocked();
  const o = owner();
  const settled = await Promise.allSettled(Array.from({ length: 20 }, (_, i) => issueGatePass(o, peerOf(i))));
  const won = settled.filter((r): r is PromiseFulfilledResult<{ passId: string }> => r.status === 'fulfilled').map((r) => r.value.passId);
  const lost = settled.filter((r): r is PromiseRejectedResult => r.status === 'rejected');
  const book = await listLiveGatePasses(o);
  assert.ok(won.length >= 1, 'at least one writer wins');
  assert.equal(book.length, won.length, 'the book holds EXACTLY the passes that were reported issued: none lost, none invented');
  assert.deepEqual(new Set(book.map((e) => e.passId)), new Set(won));
  assert.equal(new Set(book.map((e) => e.passId)).size, book.length, 'ids are unique');
  for (const r of lost) assert.match(String((r.reason as Error).message), /changed too often/, 'a loser says so; it never reports success');
  assert.equal(won.length + lost.length, 20);
});

test('H6 a block: removing a person takes out ONLY their passes, and the decision then drops a message sent under one (unknown-pass); the others still work', async () => {
  await unlocked();
  const o = owner();
  const a = await issueGatePass(o, peerOf(1));
  const b = await issueGatePass(o, peerOf(2));
  const bookBefore = await listLiveGatePasses(o);
  const passA = bookBefore.find((e) => e.passId === a.passId)!.pass;
  const passB = bookBefore.find((e) => e.passId === b.passId)!.pass;
  const store = { claim: () => true };
  const decide = (pt: Uint8Array, book: Awaited<ReturnType<typeof listLiveGatePasses>>) => decideGated({ plaintext: pt, mailboxId: MBX, nowEpoch: 100, epochMs: 1000, envelopeTtlMs: 3000, book, dedupe: store });
  const nonce = hexToBytes('11'.repeat(16));
  const fromA = buildGatedPlaintext(passA, hexToBytes(a.passId), MBX, 100, nonce, new Uint8Array(3));
  assert.ok(decide(fromA, bookBefore).accept, 'accepted while A is in the book');
  assert.equal(await removeGatePassesOfPeer(o, peerOf(1)), 1);
  const bookAfter = await listLiveGatePasses(o);
  assert.deepEqual(bookAfter.map((e) => e.passId), [b.passId]);
  const dropped = decide(fromA, bookAfter);
  assert.ok(!dropped.accept && dropped.reason === 'unknown-pass', 'a blocked sender is dropped before any MAC');
  assert.ok(decide(buildGatedPlaintext(passB, hexToBytes(b.passId), MBX, 100, hexToBytes('22'.repeat(16)), new Uint8Array(0)), bookAfter).accept);
  assert.equal(await removeGatePassesOfPeer(o, peerOf(9)), 0, 'removing a person with no pass changes nothing');
  assert.equal(gateInnerMac(passA, MBX, 100, nonce, new Uint8Array(3)).length, 32); // sanity: the primitives are in use
});

test('H7 re-issue everything in ONE step: every old id is gone, every person keeps exactly one fresh pass with a fresh id, and nothing is half done', async () => {
  await unlocked();
  const o = owner();
  const old = [await issueGatePass(o, peerOf(1)), await issueGatePass(o, peerOf(2)), await issueGatePass(o, peerOf(2))];
  const oldPasses = (await listLiveGatePasses(o)).map((e) => bytesToHex(e.pass));
  const fresh = await replaceAllGatePasses(o);
  assert.deepEqual(fresh.map((f) => f.peer).sort(), [peerOf(1), peerOf(2)].sort(), 'one new pass per person, however many each had');
  const book = await listLiveGatePasses(o);
  assert.equal(book.length, 2);
  const ids = new Set(book.map((e) => e.passId));
  for (const o1 of old) assert.equal(ids.has(o1.passId), false, 'no pre-restore id survives');
  for (const e of book) assert.equal(oldPasses.includes(bytesToHex(e.pass)), false, 'no old pass survives');
  assert.deepEqual(new Set(fresh.map((f) => f.passId)), ids);
  const empty = owner();
  assert.deepEqual(await replaceAllGatePasses(empty), [], 'an empty book re-issues nothing');
  // R2: a re-issue racing issues for NEW people ends in one of two states per issue: the pass is in the book (itself, or as the re-issued pass of that person), or the issue FAILED LOUDLY
  const o3 = owner();
  const first = await issueGatePass(o3, peerOf(1));
  const raced = await Promise.allSettled([replaceAllGatePasses(o3), ...Array.from({ length: 6 }, (_, i) => issueGatePass(o3, peerOf(20 + i)))]);
  const mixed = await listLiveGatePasses(o3);
  const stored = await readIssuedGatePasses(o3);
  assert.equal(stored.state, 'ok');
  const peersNow = new Set(stored.state === 'ok' ? stored.value.map((e) => e.peer) : []);
  assert.equal(new Set(mixed.map((e) => e.passId)).size, mixed.length, 'ids stay unique under a race');
  raced.slice(1).forEach((r, i) => {
    if (r.status === 'fulfilled') assert.ok(peersNow.has(peerOf(20 + i)), 'a pass reported issued is never lost: that person has a pass in the final book');
    else assert.match(String((r.reason as Error).message), /changed too often/, 'otherwise the issue failed loudly');
  });
  if (raced[0].status === 'fulfilled') assert.equal(mixed.some((e) => e.passId === first.passId), false, 'when the re-issue committed, the old pass is gone');
  else assert.match(String((raced[0].reason as Error).message), /changed too often/, 'the re-issue itself failed loudly, never half-done');
});

test('H8 strict reading: a record with a repeated id, a short pass, a bad id, an extra field or a wrong shape is REFUSED by the parser (never partly used), and the store reads through that parser', () => {
  const id = 'a1'.repeat(16);
  const pass = 'b2'.repeat(32);
  const peer = peerOf(4);
  const good = [{ passId: id, pass, peer }];
  assert.deepEqual(parseGatePasses(good), good, 'control: a well-formed record is accepted as it is');
  assert.deepEqual(parseGatePasses([]), [], 'an empty book is a book');
  const bads: Array<[string, unknown]> = [
    ['a repeated id', [good[0], { passId: id, pass: 'c3'.repeat(32), peer: peerOf(5) }]],
    ['a short pass', [{ passId: id, pass: 'b2'.repeat(31), peer }]],
    ['a long pass', [{ passId: id, pass: 'b2'.repeat(33), peer }]],
    ['an id of the wrong size', [{ passId: 'a1'.repeat(15), pass, peer }]],
    ['upper-case hex', [{ passId: id.toUpperCase(), pass, peer }]],
    ['an extra field', [{ passId: id, pass, peer, blocked: true }]],
    ['a missing field', [{ passId: id, pass }]],
    ['not a list', { passId: id, pass, peer }],
    ['a string', 'x'],
    ['null', null],
    ['an empty person', [{ passId: id, pass, peer: '' }]],
    ['a non-string person', [{ passId: id, pass, peer: 5 }]],
    ['a hole in the list', [good[0], null]],
  ];
  for (const [what, value] of bads) assert.equal(parseGatePasses(value), null, what);
  const code = noComments(clientStore());
  const read = /export function readIssuedGatePasses[\s\S]*?\n/.exec(code)?.[0] ?? /export const readIssuedGatePasses[\s\S]*?\n/.exec(code)?.[0] ?? '';
  assert.match(read, /parseGatePasses/, 'the read goes through the strict parser');
});

test('H9 it is listed among the sealed owner records, no export carries it, and clearAll removes it', async () => {
  await unlocked();
  const names = OWNER_SEALED_SETTINGS.map((s) => s.name);
  assert.ok(names.includes('gate-passes'), 'listed in OWNER_SEALED_SETTINGS (so the restore check and the snapshots cover it)');
  const o = owner();
  await issueGatePass(o, peerOf(1));
  const [entry] = await listLiveGatePasses(o);
  const code = noComments(clientStore());
  const exportBody = /export async function exportAll\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(exportBody.length > 100, 'exportAll found');
  assert.doesNotMatch(exportBody, /GatePass|gate_pass|OWNER_SEALED_SETTINGS/, 'exportAll never names the pass book');
  await clearAll('I understand this deletes all keys');
  await unlocked();
  assert.deepEqual(await listLiveGatePasses(o).catch(() => 'threw'), [], 'clearAll removed the record');
  assert.equal(appearsIn(await rawSettingsRows(), entry.pass), false);
});

test('H11 NO export carries a pass or an id, in any form: exportAll (with and without private keys), the sovereign plaintext backup, and the encrypted backup (decrypted again) hold none; the control finds them', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Book', email: 'book@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  await issueGatePass(fp, peerOf(1));
  await issueGatePass(fp, peerOf(2));
  const book = await listLiveGatePasses(fp);
  assert.equal(book.length, 2, 'passes exist to look for (the search is not vacuous)');
  for (const e of book) assert.ok(appearsIn({ planted: bytesToHex(e.pass) }, e.pass) && appearsIn({ planted: e.passId }, hexToBytes(e.passId)), 'control: the search finds THIS pass and THIS id if present');
  const structures: Record<string, unknown> = {
    plain: await exportAll(fp, false),
    withKeys: await exportAll(fp, true),
    sovereign: await bi.exportSovereignBackup(fp, true),
  };
  const file = await bi.exportEncryptedBackup(fp, PASS);
  structures.encryptedFile = file;
  structures.decrypted = await decryptBackup(file, PASS);
  assert.ok(Object.keys(structures.withKeys as object).length > Object.keys(structures.plain as object).length, 'the private-key export really ran');
  for (const [name, structure] of Object.entries(structures)) {
    for (const e of book) {
      assert.equal(appearsIn(structure, e.pass), false, `${name} holds no form of a pass`);
      assert.equal(appearsIn(structure, hexToBytes(e.passId)), false, `${name} holds no form of a pass id`);
    }
    assert.equal(Object.keys(structure as object).some((k) => /gate|pass_?book|issued/i.test(k)), false, `${name} has no key that names the pass book`);
  }
});

function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}
test('H10 dark: nothing outside the store calls the writers or readers of the pass book yet, and the unlock, import and restore paths never create a pass', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  const shipped = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith(CS));
  const callers = shipped.filter((f) => /\b(issueGatePass|_issueGatePassWithIdSourceForTests|replaceAllGatePasses|removeGatePassesOfPeer|listLiveGatePasses|readIssuedGatePasses)\b/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  assert.deepEqual(callers, [], 'no shipped file outside client-store.ts uses the pass book');
  const code = noComments(clientStore());
  const insideStore = (code.match(/(?<!function )\b(issueGatePass|replaceAllGatePasses)\(/g) ?? []).length;
  assert.equal(insideStore, 0, 'inside the store the writers are only DEFINED, never called (no unlock, import or restore path creates a pass)');
});

test('H12 the shipped entry takes NO source for the random id: issueGatePass(owner, person) has two parameters; the id-source seam lives only in a separately named test entry that no shipped file references', () => {
  assert.equal(issueGatePass.length, 2, 'the shipped function takes exactly the owner and the person');
  const code = noComments(clientStore());
  const shipped = /export async function issueGatePass\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(shipped.length > 40, 'issueGatePass found');
  assert.doesNotMatch(shipped, /idSource/, 'the shipped entry never mentions an id source');
  assert.match(shipped, /issueGatePassWith\(ownerFingerprint, peerFingerprint\)/, 'it calls the shared body with no source');
  assert.match(code, /export async function _issueGatePassWithIdSourceForTests\(/, 'the seam has its own name, which says what it is for');
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  const refs = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith(CS)).filter((f) => /_issueGatePassWithIdSourceForTests/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(refs, [], 'no shipped file other than the store references the test entry');
});
