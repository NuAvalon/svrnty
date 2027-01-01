// the DEFERRED lines: the identity is open, and the SECRET leg refuses a key row at its first use, BEFORE the use.
// Each action says its own frozen line in its own error slot: send, open, export. "This wasn't sent" / "Nothing was exported" are true only because the
// check runs before any signature, decryption or file, so K5 counts the relay calls.
// Run: npx tsx --test src/lib/identity/first-use-refusal.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as store from './client-store';
import * as copy from './key-epoch-copy';
import { sendNoteFromInbox } from '@/components/notes/notes-send';
import { NOTES_COPY, senderLoadProblem } from '@/components/notes/notes-copy';
import { ENCDEC_COPY, openFailureLine } from '@/components/encrypt-decrypt/encrypt-decrypt-copy';
import { loadOwnerNoteSender } from '@/components/notes/notes-keys';
import { loadOwnerMessageKeys } from '@/components/encrypt-decrypt/load-owner-message-keys';
import { vaultExportFailureMessage, VAULT_EXPORT_FAILED } from '@/components/export/vault-export-copy';
import { exportFailureMessage, keyExportFailureMessage, CONTACT_IO_MESSAGES } from '@/lib/contacts/contact-io-errors';
import { contactFailureMessage, CONTACT_FAILURE_MESSAGES, CONTACT_INPUT_MESSAGES } from '@/components/contact-management-copy';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS = 'first-use-refusal-passphrase';
const c = copy as unknown as Record<string, string>;
const pin = (s: string) => [Buffer.byteLength(s ?? ''), createHash('sha256').update(s ?? '').digest('hex').slice(0, 12)];
const src = (p: string) => readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8');

async function rawPut(s: string, v: unknown): Promise<void> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); t.objectStore(s).put(v); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function openDevice(): Promise<FixtureOwner> {
  const a = await mintFixtureOwner();
  store.lockSession();
  await store.initSessionKey(PASS);
  await store.storeIdentity(a.fingerprint, a.identity);
  await store.storeKey(a.fingerprint, a.classical.privateKey, a.classical.passphrase);
  await store.storePQKeys(a.fingerprint, a.pq);
  return a;
}
/** The owner's own PQ publics over another identity's secrets: the public leg binds (the identity opens), the first use refuses. */
async function plantPqSecret(a: FixtureOwner): Promise<void> {
  const w = await mintFixtureOwner();
  await rawPut('pq_keys', { fingerprint: a.fingerprint, bundle: { signing: { ...a.pq.signing, secretKey: w.pq.signing.secretKey }, kem: a.pq.kem } });
}
const refusal = (e: unknown) => (e as { code?: unknown }).code === 'key-record-does-not-bind';

/** Sends one note from `a` to a fresh peer; `send` and fetch both count, so "nothing left this device" is measured. */
async function sendFrom(a: FixtureOwner) {
  const sender = await loadOwnerNoteSender(a.fingerprint, a.identity);
  assert.ok(sender);
  const peer = await mintFixtureOwner();
  let calls = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => { calls++; throw new Error('no network in this test'); }) as typeof fetch;
  try {
    const r = await sendNoteFromInbox({
      sender, ownerIdentity: a.identity, peerFingerprint: peer.fingerprint, peerPublicKeyArmored: peer.publicKey,
      peerPqKemPublicKey: peer.identity.post_quantum.kem_public_key, peerPqSigPublicKey: peer.identity.post_quantum.sig_public_key,
      loadRecipientGate: async () => (() => true) as never, body: 'hello',
      send: (async () => { calls++; return { note_id: 'n', thread_id: 't', deposited: true }; }) as never,
    });
    return { r, calls };
  } finally { globalThis.fetch = realFetch; }
}

test('the send and open lines are row 381\'s frozen bytes', () => {
  assert.deepEqual(pin(c.SEND_KEY_DOES_NOT_BIND_COPY), [144, '48cb60ca3911']);
  assert.deepEqual(pin(c.OPEN_KEY_DOES_NOT_BIND_COPY), [158, '2ad490d79197']);
});

test('CONTROL: a genuine owner\'s note reaches the sender', async () => {
  const { r, calls } = await sendFrom(await openDevice());
  assert.equal(r.ok, true);
  assert.equal(calls, 1);
});

test('K5 planted PQ secret -> send: ZERO relay calls and exactly the send line, kind "not-sent" (the draft stays)', async () => {
  const a = await openDevice();
  await plantPqSecret(a);
  const { r, calls } = await sendFrom(a);
  assert.equal(calls, 0);
  assert.deepEqual(r, { ok: false, kind: 'not-sent', error: c.SEND_KEY_DOES_NOT_BIND_COPY });
});

test('any OTHER failure before the post keeps today\'s line, never the row 381 one', async () => {
  const a = await openDevice();
  const sender = await loadOwnerNoteSender(a.fingerprint, a.identity);
  const r = await sendNoteFromInbox({
    sender: sender!, peerFingerprint: 'x', peerPublicKeyArmored: 'x', body: 'hello',
    loadRecipientGate: async () => { throw new Error('book unreadable'); },
  });
  assert.deepEqual(r, { ok: false, kind: 'not-sent', error: NOTES_COPY.sendFailed });
});

test('opening a message: the planted PQ secret is refused before any decryption, as the typed refusal the open line is chosen by', async () => {
  const a = await openDevice();
  await plantPqSecret(a);
  await assert.rejects(loadOwnerMessageKeys(a.fingerprint, a.identity), refusal);
  const err = await loadOwnerMessageKeys(a.fingerprint, a.identity).catch((e) => e);
  assert.equal(copy.keyRefusalLine(err, 'open'), c.OPEN_KEY_DOES_NOT_BIND_COPY);
  assert.equal(copy.keyRefusalLine(new Error('x'), 'open'), null);
});

test('export: a planted PQ secret refuses the export itself, and all three export screens say the export line', async () => {
  const a = await openDevice();
  await plantPqSecret(a);
  let err: unknown;
  await store.exportAll(a.fingerprint, true).catch((e) => { err = e; });
  assert.ok(refusal(err), 'exportAll refuses with the typed code');
  for (const f of [vaultExportFailureMessage, exportFailureMessage, keyExportFailureMessage]) assert.equal(f(err), copy.EXPORT_KEY_DOES_NOT_BIND_COPY, f.name);
  assert.equal(vaultExportFailureMessage(new Error('x')), VAULT_EXPORT_FAILED);
  assert.equal(exportFailureMessage(new Error('x')), CONTACT_IO_MESSAGES.exportUnknown);
  assert.equal(keyExportFailureMessage(new Error('x')), CONTACT_IO_MESSAGES.keyExportUnknown);
});

// ── the screens (source pins: each catch is wired to the line, and no refusal is swallowed) ──
test('PIN the card-update send: both key reads answer the send line, and a refused PQ row stops the send', () => {
  const f = src('components/SoverentityFrontend.tsx');
  const s = f.slice(f.indexOf('const handleContactMethodSend: ContactMethodSendFn'), f.indexOf('// Monotonic card_version'));
  assert.ok(s.length > 100);
  assert.ok(s.includes("if (refused === null && !isKeyRecordNotYetCheckable(e)) return Promise.reject(e);"), 'the classical read: any other failure still rejects to the dialog');
  assert.ok(s.includes("if (keyRead.refused !== null) return { ok: false, reason: 'error', message: keyRead.refused };"), 'the classical read answers the refusal line');
  assert.ok(s.includes("if (refused !== null) return { ok: false, reason: 'error', message: refused };"), 'the PQ read answers the refusal line');
  assert.ok(s.includes("if (isKeyRecordNotYetCheckable(e)) return { ok: false, reason: 'locked', message: 'Unlock your identity first to send a signed update.' };"), 'the PQ read, not yet checkable: the locked answer');
  assert.ok(s.indexOf('await loadPQKeys(fp)') < s.lastIndexOf("keyRefusalLine(e, 'send')"), 'the PQ catch checks the refusal');
});

test('PIN the identity screen\'s PQ probe has a catch (a refusal is not an unhandled rejection)', () => {
  const f = src('components/SoverentityFrontend.tsx');
  assert.match(f, /loadPQKeys\(fp\)\.then\(pq => setHasPqKeys\(!!pq\)\)\.catch\(\(\) => setHasPqKeys\(false\)\);/);
});

test('PIN the notes inbox: a refused key at load is caught, remembered, and Send then shows the send line before anything else about the sender', () => {
  const f = src('components/notes/NotesInbox.tsx');
  assert.match(f, /setSenderProblem\(senderLoadProblem\(e, isSessionUnlocked\(\)\)\)/);
  assert.match(f, /\{senderProblem\?\.notice \?\? NOTES_COPY\.identityKeysMissing\}/, 'the notice above the inbox says the cause when it is known');
  const s = f.slice(f.indexOf('const sendBody = async'));
  const iRef = s.indexOf('if (senderProblem)'), iMissing = s.indexOf('if (!sender)');
  assert.ok(iRef > 0 && iRef < iMissing);
  assert.match(s.slice(iRef, iMissing), /setError\(senderProblem\.send\)/);
});

test('PIN the open screen: the decrypt catch chooses the line by the refusal', () => {
  assert.match(src('components/encrypt-decrypt/EncryptDecryptTab.tsx'), /catch \(e\) \{\s*setError\(openFailureLine\(e, isSessionUnlocked\(\)\)\);/);
});

test('REAL STORE: the session locks under an open tab -> Open and the notes inbox say exactly "Unlock your identity first.", never a false cause', async () => {
  const a = await openDevice();
  assert.ok(await loadOwnerMessageKeys(a.fingerprint, a.identity), 'control: unlocked, the keys load');
  store.lockSession();
  const thrown = async (p: Promise<unknown>) => { try { await p; } catch (e) { return e; } return assert.fail('the locked load must throw'); };
  assert.equal(openFailureLine(await thrown(loadOwnerMessageKeys(a.fingerprint, a.identity)), store.isSessionUnlocked()), 'Unlock your identity first.');
  assert.deepEqual(senderLoadProblem(await thrown(loadOwnerNoteSender(a.fingerprint, a.identity)), store.isSessionUnlocked()), { send: 'Unlock your identity first.', notice: 'Unlock your identity first.' });
});

test('a key that can\'t be checked YET says unlock first even if the session has opened since; a refusal keeps its own line; every other failure keeps today\'s', () => {
  const yet = { code: 'key-record-not-yet-checkable' }, proven = { code: 'key-record-does-not-bind', reason: 'other-identity' }, other = new Error('x');
  const locked = { send: NOTES_COPY.identityLocked, notice: NOTES_COPY.identityLocked };
  assert.deepEqual([openFailureLine(yet, true), senderLoadProblem(yet, true)], [ENCDEC_COPY.identityLocked, locked]);
  for (const unlocked of [true, false]) assert.deepEqual([openFailureLine(proven, unlocked), senderLoadProblem(proven, unlocked)], [copy.KEY_REFUSAL_LINES.open.proven, { send: copy.KEY_REFUSAL_LINES.send.proven, notice: copy.KEY_REFUSAL_LINES.inbox.proven }]);
  assert.deepEqual(senderLoadProblem({ code: 'key-record-does-not-bind', reason: 'secret-mismatch' }, true), { send: copy.KEY_REFUSAL_LINES.send.proven, notice: copy.KEY_REFUSAL_LINES.inbox.proven }, 'the other proven reason says the proven lines too');
  for (const reason of ['unreadable', 'a-reason-nobody-named-yet', undefined]) assert.deepEqual(senderLoadProblem({ code: 'key-record-does-not-bind', reason }, true), { send: copy.KEY_REFUSAL_LINES.send.unchecked, notice: copy.KEY_REFUSAL_LINES.inbox.unchecked });
  assert.deepEqual([openFailureLine(other, true), senderLoadProblem(other, true)], [ENCDEC_COPY.decryptFailed, null]);
});

// ── row 386 ──
test('every row 381 + 386 line is its frozen bytes; no unchecked line says "doesn\'t belong", and none says "try again", "connection" or a banned word', () => {
  const want = {
    unlock: [[206, '75e7813ed2a4'], [202, 'ceaf5e8bba3b']], send: [[144, '48cb60ca3911'], [140, '7d62e202b326']], open: [[158, '2ad490d79197'], [154, '2ba7ad2b9843']],
    export: [[148, '7a4be9c34e90'], [144, '608bbb14618e']], inbox: [[150, '261a06b3829a'], [146, 'e4a2e0e987e0']], invite: [[159, '48104b50de57'], [155, 'bc892a88920e']], share: [[170, 'ad7d91b0ebbb'], [166, 'b299389d8355']],
    join: [[153, '2a104ee47e5f'], [149, '85666d48fe08']],
  };
  assert.deepEqual(Object.fromEntries(Object.entries(copy.KEY_REFUSAL_LINES).map(([k, v]) => [k, [pin(v.proven), pin(v.unchecked)]])), want);
  for (const v of Object.values(copy.KEY_REFUSAL_LINES)) {
    assert.doesNotMatch(v.unchecked, /belong|\bread\b/);
    for (const l of [v.proven, v.unchecked]) assert.doesNotMatch(l, /try again|connection|\bsafe\b|\bkey\b|damaged|corrupt/i);
  }
});

test('the kind follows the reason: only other-identity and secret-mismatch are proven; unreadable, an unknown reason and no reason are "unchecked"', () => {
  const k = (reason?: unknown) => copy.keyRefusalKind({ code: 'key-record-does-not-bind', reason });
  assert.deepEqual([k('other-identity'), k('secret-mismatch'), k('unreadable'), k('something-new'), k(undefined)], ['proven', 'proven', 'unchecked', 'unchecked', 'unchecked']);
  assert.equal(copy.keyRefusalKind({ code: 'key-record-not-yet-checkable' }), null);
  assert.equal(copy.keyRefusalKind(null), null);
});

test('invite and share: a refused key shows its own line, by reason; a session that just locked shows the locked sentence; every other failure keeps today\'s line', () => {
  const E = (reason: string) => ({ code: 'key-record-does-not-bind', reason });
  for (const site of ['invite', 'share'] as const) {
    assert.equal(contactFailureMessage(E('secret-mismatch'), site), copy.KEY_REFUSAL_LINES[site].proven);
    assert.equal(contactFailureMessage(E('unreadable'), site), copy.KEY_REFUSAL_LINES[site].unchecked);
    const locked = contactFailureMessage({ code: 'key-record-not-yet-checkable' }, site);
    assert.equal(locked, CONTACT_INPUT_MESSAGES[site === 'invite' ? 'invite-no-key' : 'share-no-key']);
    assert.doesNotMatch(locked, /connection/);
    assert.equal(contactFailureMessage(new Error('network'), site), CONTACT_FAILURE_MESSAGES[site]);
  }
});

test('A RACE, REAL STORE: the session locks while an invite is being built (plaintext key row, sealed other half) -> the locked sentence, no flag', async () => {
  const a = await openDevice();
  await store.storeIdentity(a.fingerprint, { identity: a.identity.identity });
  store.lockSession();
  await rawPut('keys', { fingerprint: a.fingerprint, privateKey: a.classical.privateKey, passphrase: a.classical.passphrase });
  const err = await store.loadKey(a.fingerprint).catch((e) => e);
  assert.equal(contactFailureMessage(err, 'invite'), 'Unlock your identity first to build an invite.');
  assert.equal(await store.readKeyIntegrityFlag(a.fingerprint), null);
});

test('PIN Ceremony: the store\'s internal sentence for a refused key never reaches the screen, and no error\'s own text does either', () => {
  const f = src('components/Ceremony.tsx');
  assert.ok(f.includes("err instanceof ContactInputError"), 'the typed input refusal shows its existing sentence');
  assert.ok(f.includes("keyRefusalLine(err, 'share') ?? 'Could not create the handshake link.'"), 'a refused key shows its frozen share line; every other failure the generic sentence');
  assert.ok(f.includes("throw new ContactInputError('share-no-key')"), 'a locked session is refused typed, as on the other share surfaces');
  assert.ok(!/err[?!]?\.message/.test(f), 'an error\'s own text never reaches the ceremony screen');
});

test('PIN redeeming an access key: any fault is said on the screen, never an unhandled rejection', () => {
  const f = src('components/beta-messaging/BetaMessagingTab.tsx');
  assert.match(f.slice(f.indexOf('const onRedeem')), /\} catch \{\s*setError\(BETA_COPY\.redeemFailed\);/);
});
