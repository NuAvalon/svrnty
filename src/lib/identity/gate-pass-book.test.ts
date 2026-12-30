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
  _writeGateBookForTests,
  _issueGatePassWithClockForTests,
  _replaceAllGatePassesWithClockForTests,
  removeGatePassesOfPeer,
  replaceAllGatePasses,
  parseGatePasses,
  parseGateBook,
  readGateHighWater,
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
  const won = settled.filter((r): r is PromiseFulfilledResult<{ passId: string; seq: number }> => r.status === 'fulfilled').map((r) => r.value.passId);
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
  const good = [{ passId: id, pass, peer, seq: 7 }];
  assert.deepEqual(parseGatePasses(good), good, 'control: a well-formed record is accepted as it is');
  assert.deepEqual(parseGatePasses([]), [], 'an empty book is a book');
  assert.deepEqual(parseGatePasses([{ ...good[0], seq: 0 }, { passId: 'c3'.repeat(16), pass, peer: peerOf(5), seq: 4294967295 }]), [{ ...good[0], seq: 0 }, { passId: 'c3'.repeat(16), pass, peer: peerOf(5), seq: 4294967295 }], 'both ends of the seq range are accepted');
  const bads: Array<[string, unknown]> = [
    ['a repeated id', [good[0], { passId: id, pass: 'c3'.repeat(32), peer: peerOf(5), seq: 7 }]],
    ['a short pass', [{ passId: id, pass: 'b2'.repeat(31), peer, seq: 7 }]],
    ['a long pass', [{ passId: id, pass: 'b2'.repeat(33), peer, seq: 7 }]],
    ['an id of the wrong size', [{ passId: 'a1'.repeat(15), pass, peer, seq: 7 }]],
    ['upper-case hex', [{ passId: id.toUpperCase(), pass, peer, seq: 7 }]],
    ['an extra field', [{ passId: id, pass, peer, seq: 7, blocked: true }]],
    ['a missing field', [{ passId: id, pass, seq: 7 }]],
    ['not a list', { passId: id, pass, peer, seq: 7 }],
    ['a string', 'x'],
    ['null', null],
    ['an empty person', [{ passId: id, pass, peer: '', seq: 7 }]],
    ['a non-string person', [{ passId: id, pass, peer: 5, seq: 7 }]],
    ['a hole in the list', [good[0], null]],
    ['no seq (the entry is the old 3-field shape)', [{ passId: id, pass, peer }]],
    ['a negative seq', [{ passId: id, pass, peer, seq: -1 }]],
    ['a fractional seq', [{ passId: id, pass, peer, seq: 1.5 }]],
    ['a seq above 2^32-1', [{ passId: id, pass, peer, seq: 4294967296 }]],
    ['a string seq', [{ passId: id, pass, peer, seq: '7' }]],
    ['NaN as seq', [{ passId: id, pass, peer, seq: NaN }]],
    ['Infinity as seq', [{ passId: id, pass, peer, seq: Infinity }]],
    ['null as seq', [{ passId: id, pass, peer, seq: null }]],
  ];
  for (const [what, value] of bads) assert.equal(parseGatePasses(value), null, what);
  const code = noComments(clientStore());
  const readBook = /const readGateBook = [\s\S]*?\n/.exec(code)?.[0] ?? '';
  assert.match(readBook, /parseGateBook/, 'the store reads the record through the strict record parser');
  const bookParser = /export function parseGateBook\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.match(bookParser, /parseGatePasses\(/, 'which reads the passes through the strict list parser');
  const readPasses = /export async function readIssuedGatePasses\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.match(readPasses, /readGateBook\(/, 'and the public read of the passes goes through that same reader');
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
test('H10 dark: outside the store the pass book is READ by the v2 poll builder (behind its constant-false flag) and WRITTEN only by the joiner\'s Accept (joiner-accept-real.ts, behind the constant-false isPassExchangeLive); the unlock, import and restore paths never create a pass', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  const shipped = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith(CS));
  const callers = shipped.filter((f) => /\b(issueGatePass|_issueGatePassWithIdSourceForTests|_issueGatePassWithClockForTests|_replaceAllGatePassesWithClockForTests|_writeGateBookForTests|replaceAllGatePasses|removeGatePassesOfPeer|listLiveGatePasses|readIssuedGatePasses|joinerSetRows|joinerSetIsStored)\b/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  // CHANGED by M1j (was: the poll builder only): the joiner's Accept is the first shipped WRITER, and only through the constant-false gate.
  assert.deepEqual(callers, ['src/lib/sync/live-book-poll.ts', 'src/lib/trust/joiner-accept-real.ts'], 'the shipped files outside client-store.ts that use the pass book: the v2 poll builder and the joiner\'s Accept');
  const real = readFileSync(join(REPO, 'src/lib/trust/joiner-accept-real.ts'), 'utf8');
  assert.match(real, /live: isPassExchangeLive,/, 'the joiner\'s Accept writes only behind the pass exchange gate');
  assert.match(readFileSync(join(REPO, 'src/lib/claim-gates.ts'), 'utf8'), /export function isPassExchangeLive\(\): boolean \{\s*return isKnowLive\(\);\s*\}/, 'and the gate is Know\'s one switch, off in every shipped app (know-live.test.ts)');
  assert.doesNotMatch(real, /\b(issueGatePass|replaceAllGatePasses|removeGatePassesOfPeer)\b/, 'it never calls the other writers');
  assert.doesNotMatch(readFileSync(join(REPO, 'src/lib/sync/live-book-poll.ts'), 'utf8'), /\b(issueGatePass|_issueGatePassWithIdSourceForTests|_issueGatePassWithClockForTests|_replaceAllGatePassesWithClockForTests|_writeGateBookForTests|replaceAllGatePasses|removeGatePassesOfPeer|readIssuedGatePasses)\b/, 'and it only READS the live passes (listLiveGatePasses): it never writes the book'); 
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

// ---- the ISSUE SEQUENCE (S2): ONE book-wide high-water mark (hwm) inside the sealed record; seq = min(max(hwm + 1, unix seconds now), 2^32-1); hwm = that seq after every issue; a remove leaves no fingerprint and does not touch hwm ----
const CAP = 4294967295;
const T0 = 1_800_000_000; // a fixed clock, in unix seconds
const seqsOf = async (o: string, peer?: string): Promise<number[]> => {
  const r = await readIssuedGatePasses(o);
  return r.state === 'ok' ? r.value.filter((e) => peer === undefined || e.peer === peer).map((e) => e.seq).sort((a, b) => a - b) : [];
};

test('H13 the sequence is BOOK-WIDE: the first pass is the clock; the next is hwm+1 even when the clock is behind, and the clock when it is ahead; another person continues the SAME counter; hwm advances after every issue; the result carries the stored seq', async () => {
  await unlocked();
  const o = owner();
  assert.equal(await readGateHighWater(o), 0, 'an empty book starts at 0');
  const a1 = await _issueGatePassWithClockForTests(o, peerOf(1), T0);
  assert.equal(a1.seq, T0, 'first issue = unix seconds now');
  assert.equal(await readGateHighWater(o), T0, 'hwm = the seq just issued');
  const a2 = await _issueGatePassWithClockForTests(o, peerOf(1), T0); // same second: hwm+1
  assert.equal(a2.seq, T0 + 1);
  assert.equal(await readGateHighWater(o), T0 + 1, 'hwm advanced');
  const a3 = await _issueGatePassWithClockForTests(o, peerOf(1), T0 - 5000); // the clock went BACK: still hwm+1, never lower
  assert.equal(a3.seq, T0 + 2);
  const a4 = await _issueGatePassWithClockForTests(o, peerOf(1), T0 + 9000); // the clock is ahead of hwm+1: the clock
  assert.equal(a4.seq, T0 + 9000);
  const b1 = await _issueGatePassWithClockForTests(o, peerOf(2), T0 + 10); // another person: the SAME counter, not their own
  assert.equal(b1.seq, T0 + 9001);
  assert.deepEqual(await seqsOf(o, peerOf(1)), [T0, T0 + 1, T0 + 2, T0 + 9000], 'what was returned is what is stored');
  assert.deepEqual(await seqsOf(o, peerOf(2)), [T0 + 9001]);
  assert.equal(await readGateHighWater(o), T0 + 9001);
  const fresh = owner();
  const shipped = await issueGatePass(fresh, peerOf(3)); // the shipped entry reads the real clock
  const real = Math.floor(Date.now() / 1000);
  assert.ok(shipped.seq >= real - 5 && shipped.seq <= real + 5, 'the shipped entry uses the real clock (unix seconds)');
  assert.equal(await readGateHighWater(fresh), shipped.seq);
});

test('H14 remove -> re-issue is STRICTLY increasing, in the SAME clock second and with the clock set BACK; a remove never touches hwm (r1, r2, r3 closed with no per-person memory)', async () => {
  await unlocked();
  const o = owner();
  const first = await _issueGatePassWithClockForTests(o, peerOf(1), T0);
  assert.equal(await removeGatePassesOfPeer(o, peerOf(1)), 1);
  assert.equal(await readGateHighWater(o), first.seq, 'a remove does not lower hwm, even when the book is now empty');
  const sameSecond = await _issueGatePassWithClockForTests(o, peerOf(1), T0);
  assert.ok(sameSecond.seq > first.seq, 'remove + re-issue inside ONE clock second is strictly greater');
  assert.equal(await removeGatePassesOfPeer(o, peerOf(1)), 1);
  const back = await _issueGatePassWithClockForTests(o, peerOf(1), T0 - 100000); // the clock was set far BACK after the removal
  assert.ok(back.seq > sameSecond.seq, 'a clock set back after a removal is still increasing');
  assert.equal(await removeGatePassesOfPeer(o, peerOf(1)), 1);
  const forward = await _issueGatePassWithClockForTests(o, peerOf(1), T0 + 50000);
  assert.equal(forward.seq, T0 + 50000);
  assert.equal(await removeGatePassesOfPeer(o, peerOf(1)), 1);
  const corrected = await _issueGatePassWithClockForTests(o, peerOf(1), T0); // a clock once set forward and then corrected: hwm remembers the high value
  assert.equal(corrected.seq, T0 + 50001);
});

test('H15 replace-all gives EVERYONE the SAME sequence S, the next of the book\'s counter (so nobody can read their rank), S above the old hwm, hwm = S, the next issue above S; an empty book writes nothing and keeps hwm', async () => {
  await unlocked();
  const o = owner();
  await _issueGatePassWithClockForTests(o, peerOf(1), T0);
  await _issueGatePassWithClockForTests(o, peerOf(2), T0);
  await _issueGatePassWithClockForTests(o, peerOf(3), T0 + 500);
  const oldHwm = await readGateHighWater(o);
  assert.equal(oldHwm, T0 + 500);
  const behind = await _replaceAllGatePassesWithClockForTests(o, T0 - 10); // the clock is behind: S = hwm+1 for everyone
  assert.equal(behind.length, 3);
  assert.deepEqual(behind.map((f) => f.seq), [oldHwm + 1, oldHwm + 1, oldHwm + 1], 'the SAME seq for every person');
  assert.equal(await readGateHighWater(o), oldHwm + 1, 'hwm = S');
  assert.deepEqual(await seqsOf(o), [oldHwm + 1, oldHwm + 1, oldHwm + 1], 'one entry per person, all at S');
  const ahead = await _replaceAllGatePassesWithClockForTests(o, T0 + 100000); // the clock is ahead: S = the clock for everyone
  assert.deepEqual(ahead.map((f) => f.seq), [T0 + 100000, T0 + 100000, T0 + 100000]);
  assert.equal(await readGateHighWater(o), T0 + 100000);
  const next = await _issueGatePassWithClockForTests(o, peerOf(4), T0);
  assert.equal(next.seq, T0 + 100001, 'the next issue is above S');
  const empty = owner();
  const before = JSON.stringify(await rawSettingsRows());
  assert.deepEqual(await _replaceAllGatePassesWithClockForTests(empty, T0), [], 'an empty book re-issues nothing');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'and writes nothing');
  const real = await replaceAllGatePasses(o); // the shipped one: real clock, still above hwm
  assert.ok(real.every((f) => f.seq > T0 + 100001 && f.seq === real[0].seq), 'the shipped replace-all is above the hwm and the same for everyone');
});

test('H16 the cap: this device\'s clock is cut at 0xF0000000 (plan v10, rule 8), so a clock that ran ahead uses nothing up; at 2^32-1 the WHOLE book cannot be issued to (issue and replace-all throw, nothing written); replace-all at the last free value succeeds for everyone at once', async () => {
  await unlocked();
  const o = owner();
  const LINE = 0xf0000000;
  assert.equal((await _issueGatePassWithClockForTests(o, peerOf(1), CAP + 1000)).seq, LINE, 'a clock past 2106 is cut');
  assert.equal((await _issueGatePassWithClockForTests(o, peerOf(1), CAP + 1000)).seq, LINE + 1, 'and the next one is only one higher');
  await _writeGateBookForTests(o, { hwm: CAP, passes: [] });
  const before = JSON.stringify(await rawSettingsRows());
  await assert.rejects(_issueGatePassWithClockForTests(o, peerOf(1), T0), /exhausted/, 'hwm is at the cap: no next value');
  await assert.rejects(_issueGatePassWithClockForTests(o, peerOf(2), T0), /exhausted/, 'book-wide: another person cannot be issued to either');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'nothing written by any of them');
  // one value left: replace-all of three people takes it for ALL of them, in one swap
  const q = owner();
  await _writeGateBookForTests(q, { hwm: CAP - 4, passes: [] });
  for (const i of [1, 2, 3]) await _issueGatePassWithClockForTests(q, peerOf(i), 0); // hwm CAP-1
  const fresh = await _replaceAllGatePassesWithClockForTests(q, 0);
  assert.deepEqual(fresh.map((f) => f.seq), [CAP, CAP, CAP], 'all three get the last value');
  assert.equal(await readGateHighWater(q), CAP);
  const qAfter = JSON.stringify(await rawSettingsRows());
  await assert.rejects(_replaceAllGatePassesWithClockForTests(q, 0), /exhausted/, 'and now there is none');
  assert.equal(JSON.stringify(await rawSettingsRows()), qAfter, 'nothing written');
});

test('H17 a removed person leaves NO trace: after the remove the sealed record holds no form of their fingerprint (hwm, one integer for the whole book, is all that stays), and the control finds it before', async () => {
  await unlocked();
  const o = owner();
  const gone = peerOf(0x3a);
  await _issueGatePassWithClockForTests(o, gone, T0);
  await _issueGatePassWithClockForTests(o, peerOf(0x3b), T0);
  const hwmBefore = await readGateHighWater(o);
  const plain = async (): Promise<unknown> => { const r = await readIssuedGatePasses(o); return r.state === 'ok' ? { hwm: await readGateHighWater(o), passes: r.value } : 'UNREADABLE'; };
  const goneBytes = hexToBytes(gone);
  assert.ok(JSON.stringify(await plain()).includes(gone), 'control: the fingerprint IS in the plaintext while the person is held');
  assert.equal(await removeGatePassesOfPeer(o, gone), 1);
  const after = await plain() as { hwm: number; passes: unknown[] };
  assert.notEqual(after as unknown, 'UNREADABLE');
  assert.equal(JSON.stringify(after).includes(gone), false, 'no fingerprint');
  assert.equal(appearsIn(after, goneBytes), false, 'no form of it');
  assert.equal(after.passes.length, 1, 'the other person is still there');
  assert.equal(after.hwm, hwmBefore, 'hwm is unchanged');
  assert.equal(appearsIn(await rawSettingsRows(), goneBytes), false, 'and none in the stored row');
  assert.equal(await removeGatePassesOfPeer(o, peerOf(0x3b)), 1);
  assert.equal(await readGateHighWater(o), hwmBefore, 'hwm survives an EMPTY book');
});

test('H18 the shipped entries take NO clock: issueGatePass has 2 parameters, replaceAllGatePasses 1; the clock lives only in separately named test entries that no shipped file references', () => {
  assert.equal(issueGatePass.length, 2);
  assert.equal(replaceAllGatePasses.length, 1);
  const code = noComments(clientStore());
  const issue = /export async function issueGatePass\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  const replaceAll = /export async function replaceAllGatePasses\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(issue.length > 40 && replaceAll.length > 40, 'both found');
  assert.doesNotMatch(issue, /nowSeconds|clock/i, 'the shipped issue never mentions a clock');
  assert.doesNotMatch(replaceAll, /nowSeconds|clock/i, 'the shipped replace-all never mentions a clock');
  assert.match(code, /export async function _issueGatePassWithClockForTests\(/);
  assert.match(code, /export async function _replaceAllGatePassesWithClockForTests\(/);
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  const refs = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith(CS)).filter((f) => /_issueGatePassWithClockForTests|_replaceAllGatePassesWithClockForTests|_writeGateBookForTests/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(refs, [], 'no shipped file other than the store references a clock entry');
});

test('H19 the record reader: exactly {hwm, passes}; hwm an integer 0..2^32-1 (it MAY be below an entry\'s seq: a set\'s number is raised for one person, plan v10); the passes strict as before; anything else is null (the record is then unreadable, never partly used)', () => {
  const e = { passId: 'a1'.repeat(16), pass: 'b2'.repeat(32), peer: peerOf(4), seq: 7 };
  assert.deepEqual(parseGateBook({ hwm: 7, passes: [e] }), { hwm: 7, passes: [e] }, 'control: a well-formed record');
  assert.deepEqual(parseGateBook({ hwm: 0, passes: [] }), { hwm: 0, passes: [] }, 'an empty book at 0');
  assert.deepEqual(parseGateBook({ hwm: CAP, passes: [] }), { hwm: CAP, passes: [] }, 'hwm may stay high with no entries (a remove keeps it)');
  assert.deepEqual(parseGateBook({ hwm: CAP, passes: [{ ...e, seq: CAP }] }), { hwm: CAP, passes: [{ ...e, seq: CAP }] }, 'the top of the range');
  assert.deepEqual(parseGateBook({ hwm: 6, passes: [e] }), { hwm: 6, passes: [e] }, 'an entry above the mark');
  const bads: Array<[string, unknown]> = [
    ['null', null], ['a string', 'x'], ['a list (the old shape)', [e]], ['no hwm', { passes: [e] }], ['no passes', { hwm: 7 }],
    ['an extra field', { hwm: 7, passes: [e], tombstones: [] }],
    ['a negative hwm', { hwm: -1, passes: [] }], ['a fractional hwm', { hwm: 1.5, passes: [] }], ['hwm above 2^32-1', { hwm: CAP + 1, passes: [] }],
    ['a string hwm', { hwm: '7', passes: [] }], ['NaN hwm', { hwm: NaN, passes: [] }], ['null hwm', { hwm: null, passes: [] }],
    ['passes not a list', { hwm: 7, passes: {} }], ['a bad entry', { hwm: 7, passes: [{ ...e, pass: 'zz' }] }],
  ];
  for (const [what, value] of bads) assert.equal(parseGateBook(value), null, what);
});

test('H20 a burst does not show the size of the book, on BOTH sides of the max(): replace-all for 50 people gives every one the SAME seq (max - min = 0) with the clock BEHIND the mark (S = hwm+1) and with the clock AHEAD of it (S = now, the real restore case)', async () => {
  await unlocked();
  const book = async (): Promise<string> => {
    const o = owner();
    for (let i = 1; i <= 50; i++) await _issueGatePassWithClockForTests(o, peerOf(i), T0);
    assert.equal(await readGateHighWater(o), T0 + 49, 'control: the single issues did count up, one each');
    return o;
  };
  const spread = (fresh: Array<{ seq: number }>): number => Math.max(...fresh.map((f) => f.seq)) - Math.min(...fresh.map((f) => f.seq));
  // BEHIND: the clock is below the mark, so S = hwm + 1 (a per-person offset on the mark branch shows here)
  const behindBook = await book();
  const behind = await _replaceAllGatePassesWithClockForTests(behindBook, T0);
  assert.equal(behind.length, 50);
  assert.equal(spread(behind), 0, 'no spread: a person cannot read their rank, nor the contact count, off their seq (clock behind)');
  assert.equal(behind[0].seq, T0 + 50, 'S = old hwm + 1');
  assert.equal(new Set(behind.map((f) => f.peer)).size, 50, 'every person got a pass');
  assert.equal(await readGateHighWater(behindBook), T0 + 50);
  // AHEAD: the clock is above the mark, so S = now (a per-person offset on the clock branch shows here)
  const aheadBook = await book();
  const ahead = await _replaceAllGatePassesWithClockForTests(aheadBook, T0 + 100000);
  assert.equal(ahead.length, 50);
  assert.equal(spread(ahead), 0, 'no spread with the clock ahead either');
  assert.equal(ahead[0].seq, T0 + 100000, 'S = the clock');
  assert.equal(await readGateHighWater(aheadBook), T0 + 100000);
});
