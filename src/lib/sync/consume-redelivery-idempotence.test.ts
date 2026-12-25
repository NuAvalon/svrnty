// R7': a SECOND consume of the byte-identical envelope (the persisted claim's crash window: the apply is durable, the settle is lost, the same envelope is re-won after the lease) must leave the
// STATE of every apply type identical. Measured first (tmp/measure_second_apply), now pinned. BROWSER config of the mailbox consume loop (no chunk, v1): the apply is the same code the v2 path runs after the gate.
// The RESIDUE lines (a spurious loss row, a repaint) pin the CURRENT behaviour and belong to the follow-up: that task flips them.
// REAL: buildConsumeDeps (live-book-poll.ts), client-store (IndexedDB 'svrnty'), messaging store (IndexedDB 'svrnty-notes-<owner>'),
//       real hybrid sealing, real signing, real owner-signed poll/ack. FAKE: only the relay (fetch) - it keeps listing the same envelope
//       (= the ack was lost / relay redelivers), and records acks and receipt POSTs.
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, addContact, getContactByFingerprint, recordIssuedGrowCode, loadIssuedCodeMap, getGateArrival } from '@/lib/identity/client-store';
import { buildConsumeDeps } from './live-book-poll';
import { consumeInboundContactUpdates } from './consume-mailbox';
import { receiptOutbox } from './receipt-outbox';
import { buildAndSignContactUpdate } from '@/lib/trust/contact-update-sign';
import { encryptContactUpdateTo } from './contact-update-envelope';
import { signNoteWire } from '@/lib/messaging/note-auth';
import { sealNoteTo, sealReceiptV1To } from '@/lib/messaging/seal';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { newReceiptKey, receiptKeyToHex } from '@/lib/crypto/receipt-mac';
import { buildReceiptWireV1 } from '@/lib/messaging/receipt-wire-v1';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listThreadsIncludingHeld, listNotesIncludingHeld, putNote, getNote } from '@/lib/messaging/store';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import type { NoteRecord } from '@/lib/messaging/types';

let alice: HybridRecipient; // the browser owner
let bob: HybridRecipient; // the sender / contact / joiner
const sha = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 10);
const short = (fp: string) => fp.slice(0, 8);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
});

// ---- transaction recorder (every IndexedDB transaction, by database) ----
type Tx = { db: string; mode: string; stores: string; who?: string };
let TXLOG: Tx[] = [];
{
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: { transaction: (this: { name: unknown }, stores: string | string[], mode?: string) => unknown } } }).IDBDatabase.prototype;
  const orig = proto.transaction;
  proto.transaction = function (this: { name: unknown }, stores: string | string[], mode?: string) {
    const who = String(new Error().stack).split('\n').slice(2, 14).map((l) => l.match(/at (?:async )?([\w.<>]+) \(.*\/src\/(lib\/[^:]+)/)).filter(Boolean).slice(0, 4).map((m) => `${m![1]}@${m![2]}`).join(' < ');
    TXLOG.push({ db: String(this.name).replace(alice?.fingerprint ?? '\0', '<owner>'), mode: mode ?? 'readonly', stores: ([] as string[]).concat(stores).sort().join('+'), who });
    return orig.call(this, stores, mode);
  };
}
function txSummary(): Record<string, number> {
  const out: Record<string, number> = {};
  for (const t of TXLOG) if (t.mode === 'readwrite') out[`${t.db} RW[${t.stores}]`] = (out[`${t.db} RW[${t.stores}]`] ?? 0) + 1;
  return out;
}

// ---- raw IndexedDB digest per database and store (ciphertext rows: a changed digest = the row was rewritten, even with identical plaintext) ----
async function rawDump(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const dbs = await (indexedDB as unknown as { databases(): Promise<{ name: string }[]> }).databases();
  for (const { name } of dbs) {
    const db: IDBDatabase = await new Promise((res, rej) => { const r = indexedDB.open(name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    for (const store of Array.from(db.objectStoreNames)) {
      const rows: unknown[] = await new Promise((res, rej) => { const r = db.transaction(store, 'readonly').objectStore(store).getAll(); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
      const label = `${String(name).replace(alice.fingerprint, '<owner>')}/${store}`;
      out[label] = `n=${rows.length} raw=${sha(JSON.stringify(rows))}`;
    }
    db.close();
  }
  return out;
}

async function semantic(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const c = await getContactByFingerprint(alice.fingerprint, bob.fingerprint);
  if (c) {
    const DROP = new Set(['public_key', 'pq_kem_public_key', 'pq_sig_public_key', 'id']);
    const rest = Object.fromEntries(Object.entries(c).filter(([k]) => !DROP.has(k)));
    out['contact(bob)'] = JSON.stringify(rest);
  } else out['contact(bob)'] = 'ABSENT';
  const threads = await listThreadsIncludingHeld().catch(() => []);
  out['threads'] = JSON.stringify(threads.map((t) => ({ id: t.thread_id, la: t.last_activity_at, n: t.participants.length })));
  const notes: NoteRecord[] = [];
  for (const t of threads) notes.push(...(await listNotesIncludingHeld(t.thread_id)));
  out['notes(listed via threads)'] = JSON.stringify(notes.map((n) => ({ id: n.note_id, dir: n.direction, body: n.body, delivered: (n as NoteRecord & { delivered?: boolean }).delivered ?? false, has_receipt_key: !!n.receipt_key })));
  out['deadLetters'] = JSON.stringify((await listDeadLetters().catch(() => [])).map((r) => ({ reason: r.reason, kind: r.blob_kind, first_seen: r.first_seen, id: r.envelope_id })));
  out['issued_codes'] = JSON.stringify(await loadIssuedCodeMap(alice.fingerprint));
  out['gate_arrival(bob)'] = JSON.stringify(await getGateArrival(alice.fingerprint, bob.fingerprint));
  return out;
}

// ---- the fake relay: lists the SAME envelope on every poll (ack lost / redelivery); records acks and receipt POSTs ----
function relay(envs: Array<{ envelope_id: string; blob: string }>) {
  const log = { acks: [] as string[][], posts: 0 };
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify(envs), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) { log.acks.push(JSON.parse(String(init?.body ?? '{}')).envelope_ids); return new Response('{"deleted":1}', { status: 200 }); }
    if (u.includes('/envelope')) { log.posts++; return new Response('{"ok":true}', { status: 200 }); }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  return { fetchImpl, log };
}

async function resetWorld() {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  receiptOutbox.clear();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  // a stored pq row must bind to its owner, so it carries the whole bundle (both secrets and both publics), not the KEM secret alone.
  const { uint8ToBase64 } = await import('@/lib/crypto/pq');
  await storePQKeys(alice.fingerprint, { pq_kem_secret_key: alice.kemSecretKeyB64, pq_kem_public_key: alice.pqKemPublicKey, pq_signing_secret_key: uint8ToBase64(alice.pqSigSecretKey), pq_signing_public_key: alice.pqSigPublicKey });
}
const identity = () => ({ identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored }, post_quantum: { kem_public_key: alice.pqKemPublicKey, sig_public_key: alice.pqSigPublicKey } });
async function addBob() {
  return addContact(alice.fingerprint, { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
}

/** One browser poll tick exactly like pollV1Once: fresh buildConsumeDeps, consume, drop the cycle. */
async function pollOnce(fetchImpl: typeof fetch) {
  const events: string[] = [];
  const deps = await buildConsumeDeps(identity(), { fetchImpl });
  if (!deps) throw new Error('buildConsumeDeps returned null (locked?)');
  const e0 = deps.emit, n0 = deps.emitNote, r0 = deps.emitReceipt;
  deps.emit = (e) => { events.push(`emit(contact ${short(e.fingerprint)} ignited=${e.ignited})`); e0?.(e); };
  deps.emitNote = (e) => { events.push(`emitNote(${e.note_id})`); n0?.(e); };
  deps.emitReceipt = (e) => { events.push(`emitReceipt(${e.note_id})`); r0?.(e); };
  TXLOG = [];
  let summary;
  try { summary = await consumeInboundContactUpdates(deps); } finally { deps.owner.cycle?.drop(); }
  const tx = txSummary();
  if (process.env.WHO) for (const t of TXLOG) if (t.mode === 'readwrite') console.log('   RWTX', t.db, t.stores, '<=', t.who);
  await sleep(350); receiptOutbox.pump(); await sleep(250); // let a queued receipt (if any) go out
  return { summary, events, tx };
}


type Run = { p1: Awaited<ReturnType<typeof pollOnce>>; p2: Awaited<ReturnType<typeof pollOnce>>; sem1: Record<string, string>; sem2: Record<string, string>; raw1: Record<string, string>; raw2: Record<string, string>; posts1: number; posts2: number; acks: string[][] };
async function scenario(_name: string, setup: () => Promise<{ envs: Array<{ envelope_id: string; blob: string }> }>): Promise<Run> {
  await resetWorld();
  const { envs } = await setup();
  const r = relay(envs);
  const p1 = await pollOnce(r.fetchImpl);
  const posts1 = r.log.posts;
  const raw1 = await rawDump();
  const sem1 = await semantic();
  const p2 = await pollOnce(r.fetchImpl);
  const posts2 = r.log.posts - posts1;
  const raw2 = await rawDump();
  const sem2 = await semantic();
  return { p1, p2, sem1, sem2, raw1, raw2, posts1, posts2, acks: r.log.acks };
}
const STATE = ['contact(bob)', 'threads', 'notes(listed via threads)', 'issued_codes', 'gate_arrival(bob)'];
const sameState = (r: Run): void => { for (const k of STATE) assert.equal(r.sem2[k], r.sem1[k], `${k} is unchanged by the second apply`); };

test('R7-1 contact update', async () => {
  const r = await scenario('1 CONTACT UPDATE (display_name -> Bob v1, version 1)', async () => {
    await addBob();
    const signed = await buildAndSignContactUpdate({ fingerprint: bob.fingerprint, epoch: 0, version: 1, delta: { display_name: 'Bob v1' }, updated_at: '2026-12-01T00:00:00.000Z' }, bob.privateKeyArmored, bob.passphrase);
    return { envs: [{ envelope_id: 'env-cu-1', blob: await encryptContactUpdateTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  assert.equal(JSON.parse(r.sem2['contact(bob)']).version, 1, 'the version did not move');
  assert.equal(r.p1.summary.applied, 1);
  assert.equal(r.p2.summary.applied, 0, 'the second apply is not an apply');
  assert.deepEqual(r.acks, [['env-cu-1'], ['env-cu-1']], 'acked both times');
  assert.equal(r.p2.summary.lost['unverified-frame'], 1, 'RESIDUE: counted as a loss, with a dead-letter row the user never sees');
});

test('R7-2 note (plain body)', async () => {
  const r = await scenario('2 NOTE (svrnty-note-v0, plain body, signed, hybrid-sealed, with receipt_key)', async () => {
    await addBob();
    const wire = await signNoteWire({ type: NOTE_WIRE_TYPE, note_id: 'note-1', thread_id: 'thr-1', from_fingerprint: bob.fingerprint, sent_at: '2026-12-01T00:00:00.000Z', body: 'hello alice', participant_kind: 'human', receipt_key: receiptKeyToHex(newReceiptKey()) } as never, bob.publicKeyArmored, bob.privateKeyArmored, bob.passphrase, bob.pqKemPublicKey, bob.pqSigPublicKey);
    return { envs: [{ envelope_id: 'env-note-1', blob: await sealNoteTo(wire, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  assert.equal(JSON.parse(r.sem2['notes(listed via threads)']).length, 1, 'ONE note, not two');
  assert.equal(r.posts1, 1);
  assert.equal(r.posts2, 0, 'no second receipt is sent');
  assert.equal(r.p2.summary.notes, 1, 'RESIDUE: the same row is repainted (emitNote fires again) and its ciphertext is rewritten');
});

test('R7-2b note (triple-ratchet body)', async () => {
  const r = await scenario('2b NOTE with a TRIPLE-RATCHET body (the browser send path), real session store on the receiver', async () => {
    const { uint8ToBase64 } = await import('@/lib/crypto/pq');
    const { loadOwnerRatchetIdentity, peerRatchetFromCard } = await import('@/lib/messaging/ratchet-keys');
    const { sealDirectNote } = await import('@/lib/messaging/direct-session');
    const { memIO } = await import('@/lib/messaging/ratchet-test-io');
    const full = (r: HybridRecipient) => ({ pq_kem_secret_key: r.kemSecretKeyB64, pq_kem_public_key: r.pqKemPublicKey, pq_signing_secret_key: uint8ToBase64(r.pqSigSecretKey), pq_signing_public_key: r.pqSigPublicKey });
    await storePQKeys(alice.fingerprint, full(alice));
    await storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
    await storePQKeys(bob.fingerprint, full(bob));
    await addBob();
    const idOf = (r: HybridRecipient) => ({ identity: { fingerprint: r.fingerprint, public_key: r.publicKeyArmored }, post_quantum: { kem_public_key: r.pqKemPublicKey, sig_public_key: r.pqSigPublicKey } });
    const bobSelf = await loadOwnerRatchetIdentity(bob.fingerprint, idOf(bob));
    const alicePeer = await peerRatchetFromCard({ publicKeyArmored: alice.publicKeyArmored, pqKemPublicKey: alice.pqKemPublicKey, pqSigPublicKey: alice.pqSigPublicKey });
    if (!bobSelf || !alicePeer) throw new Error('could not build ratchet identities');
    const frame = await sealDirectNote(alice.fingerprint, 'hello over the ratchet', bobSelf, alicePeer, memIO().io);
    if (!frame) throw new Error('sealDirectNote returned null');
    const wire = await signNoteWire({ type: NOTE_WIRE_TYPE, note_id: 'note-r1', thread_id: 'thr-r1', from_fingerprint: bob.fingerprint, sent_at: '2026-12-01T00:00:00.000Z', body: frame, participant_kind: 'human', receipt_key: receiptKeyToHex(newReceiptKey()) } as never, bob.publicKeyArmored, bob.privateKeyArmored, bob.passphrase, bob.pqKemPublicKey, bob.pqSigPublicKey);
    return { envs: [{ envelope_id: 'env-ratchet-1', blob: await sealNoteTo(wire, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  for (const k of Object.keys(r.raw1).filter((x) => /\/(notes|threads|ratchet_sessions)$/.test(x))) assert.equal(r.raw2[k], r.raw1[k], `${k} is not rewritten`);
  assert.equal(r.posts2, 0);
});

test('R7-3 receipt', async () => {
  const r = await scenario('3 RECEIPT (svrnty-receipt-v1 MAC receipt for an outbound note alice stored)', async () => {
    await addBob();
    // alice sent note-out to bob earlier: her real notes store (svrnty-notes-<owner>) holds the outbound row with the receipt key.
    const { initNotesStore, putThread } = await import('@/lib/messaging/store');
    await initNotesStore(alice.passphrase, alice.fingerprint);
    const rk = receiptKeyToHex(newReceiptKey());
    await putThread({ thread_id: 'thr-out', kind: 'direct', participants: [{ fingerprint: bob.fingerprint, kind: 'human', display_name: 'Bob' }], created_at: '2026-12-01T00:00:00.000Z', last_activity_at: '2026-12-01T00:00:00.000Z', retention: { expires_at: null } } as never);
    await putNote({ note_id: 'note-out', thread_id: 'thr-out', direction: 'outbound', from_fingerprint: alice.fingerprint, to_fingerprints: [bob.fingerprint], sent_at: '2026-12-01T00:00:00.000Z', body: 'hi bob', participant_kind: 'human', retention: { expires_at: null }, wire_type: NOTE_WIRE_TYPE, receipt_key: rk } as NoteRecord);
    const receipt = buildReceiptWireV1(rk, 'note-out', 'delivered')!;
    return { envs: [{ envelope_id: 'env-rcpt-1', blob: await sealReceiptV1To(receipt, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  assert.deepEqual(r.p2.tx, {}, 'the second receipt opens no read-write transaction at all');
  assert.equal(r.p2.summary.delivered, 0);
  assert.equal(r.p2.summary.dropped, 1);
  assert.equal(r.p2.summary.deadLettered, 0, 'a benign terminal: no dead-letter row');
});

test('R7-4 joiner response (cap 1)', async () => {
  const r = await scenario('4 JOINER RESPONSE (bob answers alice\'s issued Grow code; bob not in book)', async () => {
    await recordIssuedGrowCode(alice.fingerprint, 'CoDEJa', 1, 'remote');
    const signed = await buildJoinerResponse({ joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: bob.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: 'CoDEJa', ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: bob.pqKemPublicKey, joinerPqSigPublicKey: bob.pqSigPublicKey } as never, bob.privateKeyArmored, bob.passphrase);
    return { envs: [{ envelope_id: 'env-join-1', blob: await encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  assert.equal(r.p2.summary.applied, 0);
  assert.deepEqual(r.p2.summary.lost, {}, 'FIXED: the redelivery is an authenticated duplicate, NOT a loss (it was a false "1 message couldn\'t be opened")');
  assert.equal(r.p2.summary.deadLettered, 0, 'and it writes no dead-letter row');
});

test('R7-4b joiner response (cap 5)', async () => {
  const r = await scenario('4b JOINER RESPONSE with a cap-5 code', async () => {
    await recordIssuedGrowCode(alice.fingerprint, 'CoDEJ5', 5, 'remote');
    const signed = await buildJoinerResponse({ joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: bob.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: 'CoDEJ5', ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: bob.pqKemPublicKey, joinerPqSigPublicKey: bob.pqSigPublicKey } as never, bob.privateKeyArmored, bob.passphrase);
    return { envs: [{ envelope_id: 'env-join-5', blob: await encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey) }] };
  });
  sameState(r);
  assert.equal(r.p2.summary.applied, 0);
  assert.deepEqual(r.p2.summary.lost, {}, 'FIXED: the same, for a multi-use code');
  assert.equal(r.p2.summary.deadLettered, 0, 'and no dead-letter row');
});

test('R7-5 control: a blob nothing can open', async () => {
  const r = await scenario('5 OTHER: a blob nothing can open (junk) -> terminal dead-letter path', async () => {
    return { envs: [{ envelope_id: 'env-junk-1', blob: 'this-is-not-an-envelope' }] };
  });
  assert.equal(r.p2.summary.lost['unknown-format'], 1, 'the terminal loss path is the same on a second consume');
});
void getNote;

test('R7-registry every apply path consumeOne can reach has a redelivery case above or a NAMED LIMIT: a new seam is red until it proves its own idempotence', () => {
  const consume = readFileSync(join(__dirname, 'consume-mailbox.ts'), 'utf8');
  const a = consume.indexOf('export interface ConsumeDeps');
  assert.ok(a > 0);
  const body = consume.slice(a, consume.indexOf('\n}\n', a));
  const seams = [...body.matchAll(/^\s+(\w+)\?: \w+ResponseSeam;/gm)].map((m) => m[1]).sort();
  assert.deepEqual(seams, ['joiner', 'lens', 'note', 'receipt'], 'the apply seams, read from the source: a NEW one fails here until it has a case or a named limit');
  const COVERED: Record<string, string[]> = { note: ['R7-2 ', 'R7-2b '], receipt: ['R7-3 '], joiner: ['R7-4 ', 'R7-4b '] };
  const LIMITS: Record<string, string> = { lens: 'not measurable here: the browser passes no lens seam, so a lens blob takes the contact-update path (no apply of its own)' };
  const self = readFileSync(__filename, 'utf8');
  for (const s of seams) {
    if (COVERED[s]) for (const t of COVERED[s]) assert.ok(self.includes(`test('${t}`), `${s}: the case ${t.trim()} exists`);
    else assert.ok(typeof LIMITS[s] === 'string' && LIMITS[s].length > 0, `${s} has a named limit`);
  }
  assert.ok(self.includes("test('R7-1 "), 'the contact-update catch-all (the path every seam-less blob takes) has its case');
});
