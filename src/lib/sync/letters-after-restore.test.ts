// Letters after a restore, end to end in one process.
// fake-indexeddb is a test double: no browser ran here. The client store, sealing and opening,
// send planner, gate decision, poll, backup file and restore are the real ones. Only the relay is fake.
// The fake relay keeps every letter in its mailbox until that mailbox owner acks it, and it uses the
// real owner-signature check for polls and acks.
// Run: npx tsx --test src/lib/sync/letters-after-restore.test.ts

import test from 'node:test';
import assert from 'node:assert/strict';
import { IDBFactory, IDBKeyRange } from 'fake-indexeddb';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { BrowserIdentity } from '../identity/browser-identity';
import * as store from '../identity/client-store';
import type { ContactRecord } from '../identity/client-store';
import { casRetry } from '../identity/contact-cas';
import { admitWithVisibility } from '../contacts/pending-visibility';
import { visibilityStart } from '../contacts/visibility-start';
import { admitWithGiverSet } from '../trust/giver-admit';
import { removeContactWithLatch } from '../trust/block-latch-wiring';
import { createVaultContents, packVault, unpackVault, type VaultContents } from './vault';
import { restoreIdentityFromSeed } from '../../components/recovery/seedVaultRestore';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';
import { sendNoteToPeer } from '../messaging/transport';
import { loadOwnerNoteSender } from '../../components/notes/notes-keys';
import { loadOwnerRatchetIdentity, peerRatchetFromCard } from '../messaging/ratchet-keys';
import { recipientGateFromBook } from './contact-update-gate';
import { consumeInboundContactUpdates, type ConsumeSummary } from './consume-mailbox';
import { _buildConsumeDepsV2WithForTests, createV2PollerState, releaseV2PollerState } from './live-book-poll';
import { _routeV2SendWithLiveForTests } from './v2-send-route';
import { deriveOwnMailboxV2, type V2GateConfig } from './mailbox-v2-transport';
import { verifyOwnerRequestV2 } from '../relay/mailbox-auth-v2';
import { getNote, initNotesStore, notesStoreOwner } from '../messaging/store';

Object.assign(globalThis, { IDBKeyRange });

function memoryStorage() {
  const m = new Map<string, string>();
  return {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => { m.set(k, v); },
    removeItem: (k: string) => { m.delete(k); },
    clear: () => m.clear(),
    key: () => null,
    length: 0,
  };
}
type MemoryStorage = ReturnType<typeof memoryStorage>;
type Minted = Awaited<ReturnType<BrowserIdentity['generateIdentity']>>;
type IdentityData = Minted['identity'];
type ContactInput = Omit<ContactRecord, 'id' | 'added_at' | 'owner_fingerprint'>;

const ANN_PASS = 'ann phone passphrase for this test';
const BO_PASS = 'bo phone passphrase for this test';
const CORY_PASS = 'cory phone passphrase for this test';
const GATE: V2GateConfig = { epochMs: 24 * 60 * 60 * 1000, envelopeTtlMs: 7 * 24 * 60 * 60 * 1000 };
const WIPE_CONFIRM = 'I understand this deletes all keys' as const;

interface Phone {
  label: string;
  pass: string;
  idb: IDBFactory;
  local: MemoryStorage;
  session: MemoryStorage;
  fingerprint: string;
  seedPhrase: string;
  identity?: IdentityData;
  mailboxId: string;
}

function newPhoneShell(label: string, pass: string): Phone {
  return {
    label,
    pass,
    idb: new IDBFactory(),
    local: memoryStorage(),
    session: memoryStorage(),
    fingerprint: '',
    seedPhrase: '',
    mailboxId: '',
  };
}

function installPhoneStorage(phone: Phone): void {
  Object.assign(globalThis, {
    indexedDB: phone.idb,
    localStorage: phone.local,
    sessionStorage: phone.session,
  });
}

let activePhone: Phone | null = null;

/** Open one phone. The store has only one session, so the other phone is locked first. */
async function enter(phone: Phone): Promise<void> {
  if (activePhone !== phone) {
    store.lockSession();
    installPhoneStorage(phone);
    await store.initSessionKey(phone.pass);
    activePhone = phone;
  } else if (!store.isSessionUnlocked()) {
    await store.initSessionKey(phone.pass);
  }
  if (!phone.fingerprint) return;
  const key = await store.loadKey(phone.fingerprint).catch(() => null);
  if (key && notesStoreOwner() !== phone.fingerprint) {
    await initNotesStore(key.passphrase, phone.fingerprint, { reconcile: false });
  }
}

async function mintPhone(label: string, pass: string): Promise<Phone> {
  const phone = newPhoneShell(label, pass);
  store.lockSession();
  installPhoneStorage(phone);
  const minted = await new BrowserIdentity().generateIdentity(
    { name: label, email: `${label.toLowerCase()}@example.test` },
    { unlockPassphrase: pass },
  );
  phone.fingerprint = minted.fingerprint;
  phone.seedPhrase = minted.seedPhrase;
  phone.identity = minted.identity;
  activePhone = phone;
  return phone;
}

function contactCard(phone: Phone): ContactInput {
  const identity = phone.identity;
  assert.ok(identity, `${phone.label} has an identity`);
  return {
    fingerprint: phone.fingerprint,
    name: identity.identity.name,
    email: identity.identity.email,
    public_key: identity.identity.public_key,
    pq_kem_public_key: identity.post_quantum?.kem_public_key,
    pq_sig_public_key: identity.post_quantum?.sig_public_key,
    trust_level: 'unverified',
  };
}

async function deriveCurrentMailboxId(phone: Phone): Promise<string> {
  await enter(phone);
  const own = await deriveOwnMailboxV2(phone.fingerprint);
  assert.ok(own, `${phone.label} has a mailbox root`);
  try {
    return own.mailboxId;
  } finally {
    own.drop();
  }
}

async function mailboxIdOf(phone: Phone): Promise<string> {
  if (!phone.mailboxId) phone.mailboxId = await deriveCurrentMailboxId(phone);
  return phone.mailboxId;
}

async function issuedPass(phone: Phone, passId: string): Promise<{ passId: string; pass: string; peer: string; seq: number }> {
  const rows = await store.readIssuedGatePasses(phone.fingerprint);
  assert.equal(rows.state, 'ok', `${phone.label}'s pass book can be read`);
  const row = rows.value.find((r) => r.passId === passId);
  assert.ok(row, 'the pass just issued is in the pass book');
  return row;
}

const neverLatched = async (): Promise<boolean | null> => false;

/** Make a complete pair: a contact each way, a pass each way, and the pair key each way. */
async function linkPair(a: Phone, b: Phone): Promise<void> {
  const pairKey = bytesToHex(randomBytes(32));

  await enter(a);
  const aMailbox = await mailboxIdOf(a);
  await store.addContact(a.fingerprint, contactCard(b));
  const aIssue = await store.issueGatePass(a.fingerprint, b.fingerprint);
  const aPass = await issuedPass(a, aIssue.passId);
  await store.setPairKey(a.fingerprint, b.fingerprint, pairKey);

  await enter(b);
  const bMailbox = await mailboxIdOf(b);
  await store.addContact(b.fingerprint, contactCard(a));
  const bIssue = await store.issueGatePass(b.fingerprint, a.fingerprint);
  const bPass = await issuedPass(b, bIssue.passId);
  await store.setPairKey(b.fingerprint, a.fingerprint, pairKey);
  await store.setOutboundGatePass(b.fingerprint, {
    peer: a.fingerprint,
    passId: aIssue.passId,
    pass: aPass.pass,
    peerMailboxId: aMailbox,
    seq: aIssue.seq,
  }, neverLatched);

  await enter(a);
  await store.setOutboundGatePass(a.fingerprint, {
    peer: b.fingerprint,
    passId: bIssue.passId,
    pass: bPass.pass,
    peerMailboxId: bMailbox,
    seq: bIssue.seq,
  }, neverLatched);
}

/** A small relay. It is blind to content, but it does check mailbox-owner signatures. */
class FakeRelay {
  private boxes = new Map<string, Map<string, { envelope_id: string; blob: string; expires_at: string }>>();
  private next = 0;
  readonly posts: Array<{ mailbox_id: string; envelope_id: string }> = [];
  readonly acks: Array<{ mailbox_id: string; envelope_ids: string[] }> = [];

  private box(mailboxId: string): Map<string, { envelope_id: string; blob: string; expires_at: string }> {
    let box = this.boxes.get(mailboxId);
    if (!box) this.boxes.set(mailboxId, (box = new Map()));
    return box;
  }

  private static request(init?: RequestInit): Request {
    return new Request('http://relay.test/api/relay/queue', {
      method: init?.method ?? 'GET',
      headers: init?.headers,
    });
  }

  readonly fetchImpl = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input), 'http://relay.test');
    if (url.pathname === '/api/relay/envelope' && init?.method === 'POST') {
      const body = JSON.parse(String(init.body ?? '{}')) as { mailbox_id?: unknown; blob?: unknown };
      if (typeof body.mailbox_id !== 'string' || typeof body.blob !== 'string') {
        return new Response('bad envelope', { status: 400 });
      }
      const envelope_id = `env-${++this.next}`;
      this.box(body.mailbox_id).set(envelope_id, {
        envelope_id,
        blob: body.blob,
        expires_at: new Date(Date.now() + GATE.envelopeTtlMs).toISOString(),
      });
      this.posts.push({ mailbox_id: body.mailbox_id, envelope_id });
      return Response.json({ ok: true, envelope_id });
    }

    if (url.pathname === '/api/relay/queue') {
      const mailboxId = url.searchParams.get('mailbox_id') ?? '';
      const ok = await verifyOwnerRequestV2(FakeRelay.request(init), 'poll', mailboxId, Date.now());
      if (!ok) return new Response('bad owner signature', { status: 401 });
      return Response.json([...this.box(mailboxId).values()]);
    }

    if (url.pathname === '/api/relay/ack' && init?.method === 'POST') {
      const body = JSON.parse(String(init.body ?? '{}')) as { mailbox_id?: unknown; envelope_ids?: unknown };
      const mailboxId = typeof body.mailbox_id === 'string' ? body.mailbox_id : '';
      const ids = Array.isArray(body.envelope_ids) ? body.envelope_ids.filter((x): x is string => typeof x === 'string') : [];
      const ok = await verifyOwnerRequestV2(FakeRelay.request(init), 'ack', mailboxId, Date.now(), ids);
      if (!ok) return new Response('bad owner signature', { status: 401 });
      const box = this.box(mailboxId);
      for (const id of ids) box.delete(id);
      this.acks.push({ mailbox_id: mailboxId, envelope_ids: ids });
      return Response.json({ deleted: ids.length });
    }

    return new Response('not found', { status: 404 });
  };

  pending(mailboxId: string): number {
    return this.box(mailboxId).size;
  }
}

const relay = new FakeRelay();

/** Send one letter through the real send site planner, with the test-only live flag at the same seam existing tests use. */
async function sendLetter(sender: Phone, recipient: Phone, body: string): Promise<string> {
  await enter(sender);
  const identity = await store.loadIdentity(sender.fingerprint);
  assert.ok(identity, `${sender.label}'s identity is stored`);
  const noteSender = await loadOwnerNoteSender(sender.fingerprint, identity);
  assert.ok(noteSender?.canonical, `${sender.label} is a canonical sender`);
  const [ownerRatchet, peerRatchet] = await Promise.all([
    loadOwnerRatchetIdentity(sender.fingerprint, identity),
    peerRatchetFromCard({
      publicKeyArmored: contactCard(recipient).public_key,
      pqKemPublicKey: contactCard(recipient).pq_kem_public_key,
      pqSigPublicKey: contactCard(recipient).pq_sig_public_key,
    }),
  ]);
  assert.ok(ownerRatchet, `${sender.label}'s ratchet identity is present`);
  assert.ok(peerRatchet, `${recipient.label}'s ratchet public keys are present`);
  const admit = recipientGateFromBook(await store.getAllContacts(sender.fingerprint));
  const sent = await sendNoteToPeer({
    sender: { fingerprint: sender.fingerprint, participant_kind: 'human' },
    senderPublicKeyArmored: noteSender.publicKeyArmored,
    senderPrivateKeyArmored: noteSender.privateKeyArmored,
    passphrase: noteSender.passphrase,
    senderPqKemPublicKey: noteSender.pqKemPublicKey,
    senderPqSigPublicKey: noteSender.pqSigPublicKey,
    peerFingerprint: recipient.fingerprint,
    peerPublicKeyArmored: contactCard(recipient).public_key,
    peerPqKemPublicKey: contactCard(recipient).pq_kem_public_key,
    admit,
    body,
    ownerRatchet,
    peerRatchet,
    fetchImpl: relay.fetchImpl as typeof fetch,
    v2: { gate: GATE },
    io: {
      route: (args) => _routeV2SendWithLiveForTests(args, true),
    },
  });
  assert.equal(sent.deposited, true, 'the relay accepted the letter');
  return sent.note_id;
}

/** Poll one phone's v2 mailbox once through the real builder and consumer. */
async function pollOnce(phone: Phone): Promise<ConsumeSummary> {
  await enter(phone);
  const identity = await store.loadIdentity(phone.fingerprint);
  assert.ok(identity, `${phone.label}'s identity is stored`);
  const state = createV2PollerState();
  let deps: Awaited<ReturnType<typeof _buildConsumeDepsV2WithForTests>> = null;
  try {
    deps = await _buildConsumeDepsV2WithForTests(identity, { fetchImpl: relay.fetchImpl as typeof fetch, gate: GATE, state }, true);
    assert.ok(deps, `${phone.label}'s v2 poll can be built`);
    return await consumeInboundContactUpdates(deps);
  } finally {
    deps?.owner.cycle?.drop();
    releaseV2PollerState(state);
  }
}

async function noteOn(phone: Phone, noteId: string) {
  await enter(phone);
  return getNote(noteId);
}

async function expectLetter(phone: Phone, noteId: string, body: string, from: Phone): Promise<void> {
  const note = await noteOn(phone, noteId);
  assert.ok(note, `the letter is stored on ${phone.label}'s phone`);
  assert.equal(note.direction, 'inbound');
  assert.equal(note.body, body);
  assert.equal(note.from_fingerprint, from.fingerprint);
}

async function expectNoLetter(phone: Phone, noteId: string): Promise<void> {
  assert.equal(await noteOn(phone, noteId), null, 'the letter is not shown on this phone');
}

function deleteNotesDb(phone: Phone): Promise<void> {
  return new Promise((resolve, reject) => {
    const req = phone.idb.deleteDatabase(`svrnty-notes-${phone.fingerprint}`);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new Error('the notes database delete was blocked'));
  });
}

/** Empty the phone: first lock every in-memory key, then clear the identity store and the notes store. */
async function wipePhone(phone: Phone): Promise<void> {
  await enter(phone);
  store.lockSession();
  await store.clearAll(WIPE_CONFIRM);
  await deleteNotesDb(phone);
  activePhone = null;
}

/** Make, seal and open the real backup file. The opened contents are what the restore road consumes. */
async function makeBackup(phone: Phone): Promise<VaultContents> {
  await enter(phone);
  const exported = await store.exportAll(phone.fingerprint, true);
  assert.ok(exported.keys, 'the backup export carries the identity key');
  const suppression = await store.exportSuppressionCarry(phone.fingerprint);
  const keys: Record<string, unknown> = {
    classical: exported.keys,
    pq: await store.loadPQKeys(phone.fingerprint),
    ...(await store.readLinksForVault(phone.fingerprint)),
  };
  const contents = createVaultContents(
    exported.identity,
    keys as never,
    { contacts: exported.contacts, edges: [], ...(suppression ? { suppression } : {}) } as never,
    { safeWord: '' },
    null,
  );
  const packed = await packVault(contents, phone.pass);
  const opened = await unpackVault(packed, phone.pass);
  return opened.contents;
}

async function expectSameMailbox(phone: Phone, wanted: string): Promise<void> {
  assert.equal(await deriveCurrentMailboxId(phone), wanted, 'the same mailbox comes back');
}

test('letters still arrive after a restore', async (t) => {
  const ann = await mintPhone('Ann', ANN_PASS);
  const bo = await mintPhone('Bo', BO_PASS);
  const cory = await mintPhone('Cory', CORY_PASS);
  await linkPair(ann, bo);
  ann.mailboxId = await mailboxIdOf(ann);
  bo.mailboxId = await mailboxIdOf(bo);
  cory.mailboxId = await mailboxIdOf(cory);

  await t.test('A control: one letter each way arrives once and is acked', async () => {
    const badPoll = await relay.fetchImpl(`/api/relay/queue?mailbox_id=${encodeURIComponent(ann.mailboxId)}`, {
      headers: { 'x-svrnty-owner-auth-v2': 'not-a-real-owner-proof' },
    });
    assert.equal(badPoll.status, 401, 'the relay refuses a poll whose owner signature does not check');

    const annToBo = await sendLetter(ann, bo, 'control letter from Ann');
    const boToAnn = await sendLetter(bo, ann, 'control letter from Bo');
    const boPoll = await pollOnce(bo);
    const annPoll = await pollOnce(ann);
    assert.equal(boPoll.notes, 1);
    assert.equal(annPoll.notes, 1);
    await expectLetter(bo, annToBo, 'control letter from Ann', ann);
    await expectLetter(ann, boToAnn, 'control letter from Bo', bo);
    assert.equal(relay.pending(ann.mailboxId), 0, 'Ann acked her control letter');
    assert.equal(relay.pending(bo.mailboxId), 0, 'Bo acked his control letter');
  });

  // Cory is linked, then removed before the backup. The backup therefore has Bo's whole link and no live link for Cory.
  await linkPair(ann, cory);
  await enter(ann);
  const coryContact = await store.getContactByFingerprint(ann.fingerprint, cory.fingerprint);
  assert.ok(coryContact, 'Cory is in Ann\'s book before the removal');
  const removal = await removeContactWithLatch(ann.fingerprint, coryContact.id, cory.fingerprint);
  assert.equal(removal.finished, true, 'the removal finished before the backup');
  const backup = await makeBackup(ann);
  {
    const links = backup.keys?.links as { issued?: Array<{ peer?: unknown }> } | undefined;
    assert.equal(links?.issued?.some((p) => p.peer === bo.fingerprint), true, 'control: the backup carries Bo\'s link');
    assert.equal(links?.issued?.some((p) => p.peer === cory.fingerprint), false, 'the backup does not carry removed Cory\'s link');
  }

  await t.test('B passphrase backup: letters before and after restore arrive, and Ann can write back', async () => {
    const beforeRestore = await sendLetter(bo, ann, 'Bo wrote before the restore');

    // Bo does nothing while Ann's empty phone is restored. His rows are not opened or changed for the restore to work.
    await wipePhone(ann);
    await enter(ann);
    const restored = await restoreIdentityFromVaultReport(backup, ann.pass);
    assert.equal(restored.links.state, 'restored');
    assert.equal(restored.mailboxRoot, 'restored');
    await expectSameMailbox(ann, ann.mailboxId);

    const afterRestore = await sendLetter(bo, ann, 'Bo wrote after the restore');
    const firstPoll = await pollOnce(ann);
    assert.equal(firstPoll.notes, 2, 'both waiting letters are notes in the poll');
    assert.equal(firstPoll.acked, 2, 'both are acked after they are stored');
    await expectLetter(ann, beforeRestore, 'Bo wrote before the restore', bo);
    await expectLetter(ann, afterRestore, 'Bo wrote after the restore', bo);
    assert.equal(relay.pending(ann.mailboxId), 0, 'nothing is left at the relay');

    const annReply = await sendLetter(ann, bo, 'Ann answered after the restore');
    const boPoll = await pollOnce(bo);
    assert.equal(boPoll.notes, 1);
    await expectLetter(bo, annReply, 'Ann answered after the restore', ann);
    assert.equal(relay.pending(bo.mailboxId), 0, 'Bo acked the answer');
  });

  await t.test('C recovery words alone: the letter waits, the owner is told, and the backup unblocks it', async () => {
    await wipePhone(ann);
    await enter(ann);
    await restoreIdentityFromSeed(ann.seedPhrase, ann.pass, 'lost_locked');
    await expectSameMailbox(ann, ann.mailboxId);
    const mark = await store.readRestoreMark(ann.fingerprint);
    assert.equal(mark.state, 'ok');
    assert.equal(mark.value.links, 'words-only');
    assert.equal(await store.restoreIsRecent(ann.fingerprint), true, 'this restore is inside the hold window');
    assert.match(
      (await store.readRestoredLinksLine(ann.fingerprint, true)) ?? '',
      /^Your 24 words brought back your identity, but not your contacts or links\. /,
      'the owner is told why letters are not arriving',
    );

    const held = await sendLetter(bo, ann, 'Bo wrote while only the words were back');
    const first = await pollOnce(ann);
    const second = await pollOnce(ann);
    assert.equal(first.notes, 0);
    assert.equal(second.notes, 0);
    assert.equal(first.acked, 0, 'a held letter is not acked on the first poll');
    assert.equal(second.acked, 0, 'or on the second');
    assert.equal(first.heldUnknownPass, 1);
    assert.equal(second.heldUnknownPass, 1);
    assert.equal(relay.pending(ann.mailboxId), 1, 'the letter is still at the relay after two polls');
    await expectNoLetter(ann, held);

    const full = await restoreIdentityFromVaultReport(backup, ann.pass);
    assert.equal(full.links.state, 'restored');
    assert.equal(full.mailboxRoot, 'kept', 'the words already brought the same root back');
    const unblocked = await pollOnce(ann);
    assert.equal(unblocked.notes, 1, 'the waiting letter is now a note');
    assert.equal(unblocked.acked, 1, 'and is acked only now');
    await expectLetter(ann, held, 'Bo wrote while only the words were back', bo);
    assert.equal(relay.pending(ann.mailboxId), 0);

    const annAfter = await sendLetter(ann, bo, 'Ann can write after the backup follows the words');
    const boAfter = await sendLetter(bo, ann, 'Bo can write after the backup follows the words');
    const boPoll = await pollOnce(bo);
    const annPoll = await pollOnce(ann);
    assert.equal(boPoll.notes, 1);
    assert.equal(annPoll.notes, 1);
    await expectLetter(bo, annAfter, 'Ann can write after the backup follows the words', ann);
    await expectLetter(ann, boAfter, 'Bo can write after the backup follows the words', bo);
  });

  await t.test('D a person removed before the backup gets nothing through', async () => {
    const stale = await sendLetter(cory, ann, 'Cory uses the pass he kept');
    const poll = await pollOnce(ann);
    assert.equal(poll.notes, 0, 'nothing from Cory becomes a note');
    assert.equal(poll.heldUnknownPass, 1, 'it is stopped because Ann no longer has the pass it carries');
    assert.equal(poll.acked, 0, 'so soon after a restore it is held, not acked');
    assert.equal(relay.pending(ann.mailboxId), 1, 'and it stays at the relay until it runs out there');
    await expectNoLetter(ann, stale);
    assert.equal((await store.getContactByFingerprint(ann.fingerprint, cory.fingerprint)), null, 'Cory is not back in Ann\'s book');
  });
});

test('let in, then an older backup comes back: what they wrote in between is held, and opens once they are let in again', async () => {
  const eva = await mintPhone('Eva', 'eva phone passphrase for this test');
  const dan = await mintPhone('Dan', 'dan phone passphrase for this test');
  await mailboxIdOf(eva);
  await mailboxIdOf(dan);
  // Dan answers Eva's link and keeps his set waiting.
  await enter(dan);
  await store.setActiveFingerprint(dan.fingerprint);
  await store.addContact(dan.fingerprint, contactCard(eva));
  let d: store.JoinerSetDecision | null = null;
  await casRetry('test', () => store.commitExtra(() => store.joinerSetRows(dan.fingerprint, eva.fingerprint, store.makeFreshJoinerSet(), (x) => { d = x; })));
  const set = d as unknown as store.JoinerSetDecision;
  await enter(eva);
  await store.setActiveFingerprint(eva.fingerprint);
  await store.recordIssuedGrowCode(eva.fingerprint, 'link', 5, 'remote');
  const card = contactCard(dan);
  const taken = await store.takeAnswerAtGate(eva.fingerprint, {
    fingerprint: dan.fingerprint, displayName: 'Dan', publicKeyArmored: card.public_key!, pqKemPublicKey: card.pq_kem_public_key, pqSigPublicKey: card.pq_sig_public_key,
    epoch: 0, inviteNonce: 'link', mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
  }, 'link', dan.fingerprint, { pass: set.pass, passId: set.passId, seq: set.seq, mailboxId: dan.mailboxId, pairKey: set.key });
  assert.equal(taken.taken, 'new');
  const backup = await makeBackup(eva);
  const letIn = async (): Promise<store.GiverSetToSend> => {
    await enter(eva);
    const a = await store.getGateArrival(eva.fingerprint, dan.fingerprint);
    assert.ok(a, 'Dan waits');
    const s = await visibilityStart(eva.fingerprint, a);
    assert.equal(await admitWithGiverSet(eva.fingerprint, { fingerprint: a.fingerprint, publicKeyArmored: a.publicKeyArmored },
      (more) => admitWithVisibility(a, s.visible, { name: 'Dan', tags: [], notes: '' }, s.expected, { answered: false, defaultState: s.defaultState }, more)), 'new');
    return (await store.giverSetToSend(eva.fingerprint, dan.fingerprint))!;
  };
  const danTakes = async (m: store.GiverSetToSend): Promise<string> => {
    await enter(dan);
    let what = '';
    await casRetry('test', () => store.commitExtra(() => store.giverSetAcceptRows(dan.fingerprint,
      { peer: eva.fingerprint, setPassId: m.setPassId, passId: m.passId, pass: m.pass, seq: m.seq, mailboxId: eva.mailboxId }, (k) => k === m.pairKey, (x) => { what = x; })));
    return what;
  };
  assert.equal(await danTakes(await letIn()), 'completed');
  const between = await sendLetter(dan, eva, 'written between the backup and the second Admit');

  await wipePhone(eva);
  installPhoneStorage(eva);
  await restoreIdentityFromVaultReport(backup, eva.pass);
  activePhone = eva;
  await pollOnce(eva);
  await expectNoLetter(eva, between);
  assert.equal(relay.pending(eva.mailboxId), 1, 'the letter is held at the relay, not refused');

  assert.equal(await danTakes(await letIn()), 'unchanged', "nothing changes on Dan's phone");
  await pollOnce(eva);
  await expectLetter(eva, between, 'written between the backup and the second Admit', dan);
  const after = await sendLetter(dan, eva, 'and one more');
  await pollOnce(eva);
  await expectLetter(eva, after, 'and one more', dan);
  assert.equal(relay.pending(eva.mailboxId), 0);
});
