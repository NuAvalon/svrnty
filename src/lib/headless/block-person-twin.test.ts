// src/lib/headless/block-person-twin.test.ts
// Block per person, at the STORE level, with a real canonical identity: one person held in two rows (canonical + colon-form twin, and a 16-hex prefix row).
// A Block on any row refuses the person on every inbound path the stores serve, and admission keys on the DERIVED id, never the claimed spelling.
// Run: npx tsx --test src/lib/headless/block-person-twin.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { HeadlessStore, type HeadlessContact } from './headless-store';
import { sendHeadlessReceipts } from './headless-client';
import { admitContact } from '@/lib/trust/admit-contact';
import { derivedIdOfStoredRow, admitsPersonOfRow } from '@/lib/trust/admit-person';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { signNoteWire, verifiedNoteSenderId, verifyNoteSender } from '@/lib/messaging/note-auth';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { NoteRecord, NoteThread, NoteWireV0 } from '@/lib/messaging/types';
import type { StoredContact } from '@/lib/contacts/apply-contact-update';

interface Id { fingerprint: string; publicKey: string; privateKey: string; passphrase: string; kem: string; sig: string }
async function makeId(name: string): Promise<Id> {
  const passphrase = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey, privateKey, passphrase, kem: uint8ToBase64(pq.kem.publicKey), sig: uint8ToBase64(pq.signing.publicKey) };
}
const colon = (fp: string) => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);

let bobP: Promise<Id> | undefined;
const bob = () => (bobP ??= makeId('bob'));

const row = (b: Id, id: string, fingerprint: string, extra: Partial<HeadlessContact> = {}): HeadlessContact =>
  ({ id, fingerprint, name: id, public_key: b.publicKey, pq_kem_public_key: b.kem, pq_sig_public_key: b.sig, epoch: 0, version: 0, ...extra });

async function wire(b: Id, claim: string): Promise<NoteWireV0> {
  return signNoteWire({ type: NOTE_WIRE_TYPE, note_id: `n-${claim.length}-${claim.slice(0, 4)}`, thread_id: 't1', from_fingerprint: claim, sent_at: '2026-12-12T00:00:00.000Z', body: 'hi', participant_kind: 'human' } as NoteWireV0,
    b.publicKey, b.privateKey, b.passphrase, b.kem, b.sig);
}
const note = (w: NoteWireV0): NoteRecord =>
  ({ note_id: w.note_id, thread_id: w.thread_id, direction: 'inbound', from_fingerprint: w.from_fingerprint, to_fingerprints: [], sent_at: w.sent_at, body: w.body, participant_kind: 'human',
    retention: { expires_at: null }, wire_type: 'svrnty-note-v0' } as NoteRecord);
const threadFor = (n: NoteRecord) => (existing: NoteThread | undefined): NoteThread =>
  existing ?? ({ thread_id: n.thread_id, kind: 'direct', participants: [{ fingerprint: n.from_fingerprint, kind: 'human', display_name: 'x' }], created_at: n.sent_at, last_activity_at: n.sent_at, retention: { expires_at: null } } as NoteThread);

function storeWith(rows: HeadlessContact[]): HeadlessStore {
  const s = new HeadlessStore();
  for (const r of rows) s.upsertContact(r);
  return s;
}

test('verifiedNoteSenderId: every accepted spelling (canonical, colon, upper, 16-hex prefix) yields the ONE derived id; a forged claim yields null', async () => {
  const b = await bob();
  for (const claim of [b.fingerprint, colon(b.fingerprint), b.fingerprint.toUpperCase(), b.fingerprint.slice(0, 16)]) {
    assert.equal(await verifiedNoteSenderId(await wire(b, claim)), b.fingerprint, claim);
  }
  const other = await makeId('mallory');
  const forged = { ...(await wire(b, b.fingerprint)), from_fingerprint: other.fingerprint };
  assert.equal(await verifiedNoteSenderId(forged), null);
  assert.equal(await verifyNoteSender(forged), false, 'verifyNoteSender is the same gate');
});

test('headless note accept: canonical row blocked -> a note claiming the TWIN spelling is not admitted; unblocked -> created', async () => {
  const b = await bob();
  for (const claim of [colon(b.fingerprint), b.fingerprint.toUpperCase(), b.fingerprint.slice(0, 16), b.fingerprint]) {
    const w = await wire(b, claim);
    const id = await verifiedNoteSenderId(w);
    const blocked = storeWith([row(b, 'canon', b.fingerprint, { blocked: true } as never), row(b, 'twin', colon(b.fingerprint))]);
    assert.equal(blocked.acceptInboundNote(note(w), threadFor(note(w)), admitContact, id!), 'not-admitted', claim);
    const open = storeWith([row(b, 'canon', b.fingerprint), row(b, 'twin', colon(b.fingerprint))]);
    assert.equal(open.acceptInboundNote(note(w), threadFor(note(w)), admitContact, id!), 'created', claim);
  }
});

test('headless note accept: Block on the TWIN refuses the person through the canonical spelling; a blocked PREFIX row counts too', async () => {
  const b = await bob();
  const w = await wire(b, b.fingerprint);
  const id = (await verifiedNoteSenderId(w))!;
  const s1 = storeWith([row(b, 'canon', b.fingerprint), row(b, 'twin', colon(b.fingerprint), { blocked: true } as never)]);
  assert.equal(s1.acceptInboundNote(note(w), threadFor(note(w)), admitContact, id), 'not-admitted');
  const s2 = storeWith([row(b, 'canon', b.fingerprint), row(b, 'pre', b.fingerprint.slice(0, 16), { blocked: true } as never)]);
  assert.equal(s2.acceptInboundNote(note(w), threadFor(note(w)), admitContact, id), 'not-admitted');
});

test('contact-update store seam: the person of a looked-up row is derived from its stored KEYS; a blocked twin refuses admitsPerson and persist', async () => {
  const b = await bob();
  const s = storeWith([row(b, 'canon', b.fingerprint, { blocked: true } as never), row(b, 'twin', colon(b.fingerprint))]);
  const twin = s.getContactByFingerprint(colon(b.fingerprint))!;
  assert.equal(await derivedIdOfStoredRow(twin), b.fingerprint, 'derived from the row keys, not the colon string');
  const cs = s.asContactStore();
  assert.equal(await cs.admitsPerson!(twin as unknown as StoredContact), false);
  assert.deepEqual(await cs.persist('twin', { name: 'changed' } as unknown as StoredContact), { applied: false }, 'nothing written to the twin');
  assert.equal(s.getContactByFingerprint(colon(b.fingerprint))!.name, 'twin');
  const open = storeWith([row(b, 'canon', b.fingerprint), row(b, 'twin', colon(b.fingerprint))]);
  assert.equal(await open.asContactStore().admitsPerson!(open.getContactByFingerprint(colon(b.fingerprint)) as unknown as StoredContact), true);
});

test('a row whose keys cannot be read is grouped by its stored 64-hex id; a junk row with neither is judged alone', async () => {
  const b = await bob();
  const bare = { id: 'bare', fingerprint: colon(b.fingerprint) };
  assert.equal(await derivedIdOfStoredRow(bare), b.fingerprint);
  assert.equal(await admitsPersonOfRow([{ fingerprint: b.fingerprint, blocked: true }, bare], bare), false);
  assert.equal(await derivedIdOfStoredRow({ fingerprint: 'nope' }), null);
  assert.equal(await admitsPersonOfRow([{ fingerprint: b.fingerprint, blocked: true }], { fingerprint: 'nope' }), true);
  // a KEYLESS PREFIX row of a blocked person: no keys, no full id -> the display rule decides, toward blocked
  assert.equal(await admitsPersonOfRow([{ fingerprint: b.fingerprint, blocked: true }], { fingerprint: b.fingerprint.slice(0, 20) }), false);
});

test('PIN: both production contact stores implement admitsPerson (a store without it falls back to the row: the bug shape)', () => {
  const src = (f: string) => readFileSync(join(process.cwd(), f), 'utf8');
  assert.match(src('src/lib/sync/live-book-poll.ts'), /admitsPerson: async \(current\) => admitsPersonOfRow\(/);
  assert.match(src('src/lib/headless/headless-store.ts'), /admitsPerson: async \(current: StoredContact\) => admitsPersonOfRow\(this\.data\.contacts, current\)/);
  assert.match(src('src/lib/sync/live-book-poll.ts'), /isAdmitted: async \(fp\) => admitPerson\(await bookRows\(fp\), fp\)/);
  assert.match(src('src/lib/headless/headless-client.ts'), /store\.acceptInboundNote\(rec, threadFor, admitContact, senderId\)/);
});

test('acceptInboundNote (the real one) asks isAdmitted and isFrozen with the DERIVED id, never the claimed spelling', async () => {
  const { acceptInboundNote } = await import('@/lib/messaging/transport');
  const b = await bob();
  for (const claim of [colon(b.fingerprint), b.fingerprint.toUpperCase(), b.fingerprint.slice(0, 16)]) {
    const asked: string[] = [];
    const STOP = new Error('stop after admission');
    await assert.rejects(acceptInboundNote({
      wire: await wire(b, claim),
      isAdmitted: async (fp: string) => { asked.push(fp); return false; },
      isFrozen: async (fp: string) => { asked.push(fp); throw STOP; },
    } as never), STOP);
    assert.deepEqual(asked, [b.fingerprint, b.fingerprint], claim);
  }
});

test('a PREFIX-stored row is placed by its KEYS: its person is the full derived id, so a Block on the canonical row refuses it (the stored prefix alone names nobody)', async () => {
  const b = await bob();
  const s = storeWith([row(b, 'canon', b.fingerprint, { blocked: true } as never), row(b, 'pre', b.fingerprint.slice(0, 16))]);
  const pre = s.getContactByFingerprint(b.fingerprint.slice(0, 16))!;
  assert.equal(await derivedIdOfStoredRow(pre), b.fingerprint, 'derived from the keys, not the 16-hex string');
  assert.equal(await s.asContactStore().admitsPerson!(pre as unknown as StoredContact), false);
});

test('unblockRowIds: a same-KEY twin is cleared; a row that only shares a prefix but holds ANOTHER person\'s keys is never cleared', async () => {
  const { unblockRowIds } = await import('@/lib/trust/admit-person');
  const b = await bob();
  const m = await makeId('mallory');
  const rows = [
    row(b, 'canon', b.fingerprint),
    row(b, 'twin', colon(b.fingerprint), { blocked: true } as never),
    row(m, 'collide', b.fingerprint.slice(0, 16), { blocked: true } as never), // Mallory's keys, Bob's 16-hex prefix (a legacy short row)
  ];
  assert.deepEqual(await unblockRowIds(rows, rows[0]), ['canon', 'twin']);
});

test('a FROZEN person is held only under the canonical spelling: any other spelling is dropped, so the per-sender hold cap cannot be split across spellings', async () => {
  const { acceptInboundNote } = await import('@/lib/messaging/transport');
  const b = await bob();
  for (const claim of [colon(b.fingerprint), b.fingerprint.toUpperCase(), b.fingerprint.slice(0, 20), 'ab-' + b.fingerprint.slice(2)]) {
    const w = await wire(b, claim);
    if (!(await verifiedNoteSenderId(w))) continue; // a spelling verify refuses never reaches the hold path
    const drops: string[] = [];
    const r = await acceptInboundNote({ wire: w, isAdmitted: async () => false, isFrozen: async () => true, onDrop: (why: string) => drops.push(why),
      io: { countHeldFrom: async () => { throw new Error('the cap must not be reached for a non-canonical spelling'); } } } as never);
    assert.equal(r, null, claim);
    assert.deepEqual(drops, ['not-in-book'], claim);
  }
});


// The receipt re-check judges the PERSON (headless-client.ts sendHeadlessReceipts: admitPerson over the whole book by the derived id), never
// the one row the claimed spelling looks up. Cap 0 keeps it offline: a receipt that passes every gate is counted `capped`, one the gate refuses
// is counted `skipped`, so the two outcomes are told apart without a relay.
test('headless receipt: a Block on the canonical row refuses the receipt for a note claiming the unflagged colon TWIN spelling', async () => {
  const b = await bob();
  const claim = colon(b.fingerprint);
  const w = await wire(b, claim);
  const id = (await verifiedNoteSenderId(w))!;
  const run = async (blockCanon: boolean) => {
    const s = storeWith([row(b, 'canon', b.fingerprint), row(b, 'twin', claim)]);
    assert.equal(s.acceptInboundNote(note(w), threadFor(note(w)), admitContact, id), 'created');
    if (blockCanon) s.upsertContact(row(b, 'canon', b.fingerprint, { blocked: true } as never)); // the Block lands after the accept, before the receipt
    assert.equal(admitContact(s.getContactByFingerprint(claim)), true, 'precondition: the row the claim looks up is the UNFLAGGED twin');
    return sendHeadlessReceipts(s, new Map([[w.note_id, w]]), { receiptsPerPoll: 0 });
  };
  const open = await run(false);
  assert.deepEqual({ capped: open.capped, skipped: open.skipped }, { capped: 1, skipped: 0 }, 'control: not blocked, the receipt passes the gate');
  const blocked = await run(true);
  assert.deepEqual({ capped: blocked.capped, skipped: blocked.skipped, sent: blocked.sent }, { capped: 0, skipped: 1, sent: 0 });
});
