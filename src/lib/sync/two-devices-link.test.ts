// src/lib/sync/two-devices-link.test.ts
// M5 of the pass exchange: two phones, each with its own store, over the REAL relay routes (envelope, queue, ack and their mailbox store, with the owner's own
// v2 switch on). fake-indexeddb is a test double and no browser runs; minting, sealing, the gate, the poll, the giver's send and Block/Remove are the shipped code.
// Both live switches are constants false in the app, so the live flag is forced through the test-only doors the other v2 tests use. This file turns nothing on.
// NOT covered: the two sheets' own drawing, the invite link itself, a real browser, a second relay.
// Run: npx tsx --test src/lib/sync/two-devices-link.test.ts

process.env.RELAY_DB_PATH = ':memory:';
process.env.RELAY_OWNER_V2_ENABLED = 'true';
process.env.RELAY_RATE_LIMIT_MAX = '10000';
process.env.RELAY_RATE_LIMIT_BYTES = String(1024 ** 3); // both phones send from one address, and the clock stands still
import test from 'node:test';
import assert from 'node:assert/strict';
import { IDBFactory, IDBKeyRange } from 'fake-indexeddb';
import { BrowserIdentity } from '../identity/browser-identity';
import * as store from '../identity/client-store';
import type { ContactRecord } from '../identity/client-store';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from '../trust/block-latch-wiring';
import { sendNoteToPeer } from '../messaging/transport';
import { loadOwnerNoteSender } from '../../components/notes/notes-keys';
import { loadOwnerRatchetIdentity, peerRatchetFromCard } from '../messaging/ratchet-keys';
import { recipientGateFromBook } from './contact-update-gate';
import { consumeInboundContactUpdates, MISDATED_MAX, type ConsumeSummary } from './consume-mailbox';
import { _buildConsumeDepsV2WithForTests, createV2PollerState, pollLiveBookOnce, releaseV2PollerState, tidyAfterCycle } from './live-book-poll';
import { _routeV2SendWithLiveForTests } from './v2-send-route';
import { deriveOwnMailboxV2, type V2GateConfig } from './mailbox-v2-transport';
import { getNote, listNotesForThread, initNotesStore, notesStoreOwner } from '../messaging/store';

import '../trust/piece2-genesis-register'; // as the app's entry does: a new identity gets its (empty) block list at the mint
import { admitWithVisibility } from '../contacts/pending-visibility';
import { visibilityStart } from '../contacts/visibility-start';
import { admitWithGiverSet } from '../trust/giver-admit';
import { acceptJoinerSheet } from '../trust/joiner-accept';
import { realJoinerAcceptDeps } from '../trust/joiner-accept-real';
import type { GateArrival } from '../trust/grow-gate';
import { RELAY_ENVELOPE_HOLD_MS } from '../relay/relay-hold'; // how long the relay really holds a letter: the gate's own value must be that number
import { sendContactUpdate } from './send-contact-update';
import { sendUnansweredSets } from './send-giver-set';
import { admitContact } from '../trust/admit-contact';
import { ownBuildOrigin } from '../config/domain';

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
const GATE: V2GateConfig = { epochMs: 24 * 60 * 60 * 1000, envelopeTtlMs: RELAY_ENVELOPE_HOLD_MS };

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

/** The relay's own route handlers, called as the server calls them. Every phone has its own address there. */
const seen = { posts: [] as string[], polls: [] as string[], acks: 0, refused: 0 };
/** How far the PHONE's clock is off, in ms. */
const clock = { off: 0 };
const realNow = Date.now.bind(Date);
Date.now = () => realNow() + clock.off;
const relay = {
  fetchImpl: async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const phoneIsOff = clock.off;
    clock.off = 0; // the relay has its own clock
    try { return await relay.answer(input, init); } finally { clock.off = phoneIsOff; }
  },
  answer: async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input), 'http://relay.test');
    const req = new Request(url, { method: init?.method ?? 'GET', headers: init?.headers, body: init?.body });
    const res = await (async () => {
      if (url.pathname === '/api/relay/envelope') { seen.posts.push(String((JSON.parse(String(init?.body)) as { mailbox_id: string }).mailbox_id)); return (await import('../../../app/api/relay/envelope/route')).POST(req); }
      if (url.pathname === '/api/relay/queue') { seen.polls.push(url.searchParams.get('mailbox_id') ?? ''); return (await import('../../../app/api/relay/queue/route')).GET(req); }
      if (url.pathname === '/api/relay/ack') { seen.acks++; return (await import('../../../app/api/relay/ack/route')).POST(req); }
      throw new Error(`the test met a relay path it does not know: ${url.pathname}`);
    })();
    if (!res.ok) seen.refused++;
    return res;
  },
};
/** What the relay still holds for this mailbox, read from its store, not from the phone. */
async function pending(phone: Phone): Promise<number> {
  const { pollMailbox } = await import('../relay/mailbox-store');
  return pollMailbox(await mailboxIdOf(phone), Date.now()).length;
}

/** Somebody at the door of `to`, as the invite page (the joiner's) or the Gate (the giver's) holds them. */
const arrivalOf = (from: Phone, invite: string, direction: GateArrival['direction']): GateArrival => {
  const c = contactCard(from);
  return {
    fingerprint: from.fingerprint, displayName: from.label, publicKeyArmored: c.public_key!, pqKemPublicKey: c.pq_kem_public_key, pqSigPublicKey: c.pq_sig_public_key,
    epoch: 0, inviteNonce: invite, mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction,
  };
};
/** The one admit both screens make, with the set's rows in the same commit. It is this step that lets a removed person in again (their removal mark goes in it). */
async function admitAs(owner: Phone, a: GateArrival, name: string, more?: Parameters<typeof admitWithVisibility>[5]): Promise<void> {
  const s = await visibilityStart(owner.fingerprint, a);
  await admitWithVisibility(a, s.visible, { name, tags: [], notes: '' }, s.expected, { answered: false, defaultState: s.defaultState }, more);
}

/** JOINER: the sheet's Accept, by its own rules (acceptJoinerSheet), with the switch forced on. The set goes to the giver inside his answer. */
async function joinerAccepts(joiner: Phone, giver: Phone, invite: string) {
  await enter(joiner);
  const a = arrivalOf(giver, invite, 'scanned_giver');
  const deps = { ...realJoinerAcceptDeps((more) => admitAs(joiner, a, giver.label, more), false, invite), live: () => true };
  const got = await acceptJoinerSheet(joiner.fingerprint, giver.fingerprint, deps);
  assert.ok(got.carried, `the Accept made a set (${got.why})`);
  return got.carried;
}

/** GIVER: his answer comes to the Gate with the set, and she admits him. */
async function giverAdmits(giver: Phone, joiner: Phone, set: Awaited<ReturnType<typeof joinerAccepts>>, invite: string): Promise<void> {
  await enter(giver);
  await store.recordIssuedGrowCode(giver.fingerprint, invite, 1, 'remote'); // her invite, as the Grow sheet writes it
  const taken = await store.takeAnswerAtGate(giver.fingerprint, arrivalOf(joiner, invite, 'inbound_joiner'), invite, joiner.fingerprint, set);
  assert.equal(taken.taken, 'new', 'the answer waits at the Gate');
  const a = await store.getGateArrival(giver.fingerprint, joiner.fingerprint);
  assert.ok(a);
  const road = await admitWithGiverSet(giver.fingerprint, { fingerprint: a.fingerprint, publicKeyArmored: a.publicKeyArmored }, (more) => admitAs(giver, a, joiner.label, more));
  assert.ok(road === 'new' || road === 'new-leaving', `the Admit made the link (${road})`);
}
async function giverSends(giver: Phone): Promise<number> {
  await enter(giver);
  return sendUnansweredSets(giver.fingerprint, {
    recipient: async (o, peer) => {
      const c = await store.getContactByFingerprint(o, peer);
      return c ? { publicKeyArmored: c.public_key!, pqKemPublicKey: c.pq_kem_public_key, admitted: admitContact(c) } : null;
    },
    isLatched: store.isPeerLatched,
    readSet: store.giverSetToSend,
    mailboxId: () => mailboxIdOf(giver),
    relayOrigin: () => ownBuildOrigin(),
    gate: GATE,
    route: (a) => _routeV2SendWithLiveForTests(a, true),
    fetchImpl: relay.fetchImpl as typeof fetch,
    unanswered: async (o) => { const r = await store.readUnansweredSets(o); assert.notEqual(r.state, 'unreadable'); return r.state === 'ok' ? r.value : []; },
    delivered: store.markSetDelivered,
  });
}
/** Whose set does the giver still hold as not answered? Read from her store: a send count of 0 can also mean "too soon to repeat". */
async function waitingFor(giver: Phone): Promise<string[]> {
  await enter(giver);
  const r = await store.readUnansweredSets(giver.fingerprint);
  assert.equal(r.state, 'ok', 'the record is there and readable');
  return r.state === 'ok' ? r.value.map((e) => e.peer) : [];
}
async function grow(giver: Phone, joiner: Phone, invite: string): Promise<void> {
  const set = await joinerAccepts(joiner, giver, invite);
  await giverAdmits(giver, joiner, set, invite);
  assert.equal(await giverSends(giver), 1, 'the relay took the giver\'s set');
  await pollOnce(joiner);
}
const linked = async (me: Phone, other: Phone): Promise<boolean> => { await enter(me); return store.isLinked(me.fingerprint, other.fingerprint); };
const pairKey = async (me: Phone, other: Phone): Promise<string | null> => { await enter(me); return store.getPairKey(me.fingerprint, other.fingerprint); };
const rowOf = async (me: Phone, other: Phone) => { await enter(me); const c = await store.getContactByFingerprint(me.fingerprint, other.fingerprint); assert.ok(c); return c; };

/** Send one letter through the real send site planner, with the test-only live flag at the same seam existing tests use. `gate` null: as an app without the new mailboxes sends it. */
async function sendLetter(sender: Phone, recipient: Phone, body: string, gate: V2GateConfig | null = GATE): Promise<string> {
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
    ...(gate ? { v2: { gate }, io: { route: (args: Parameters<typeof _routeV2SendWithLiveForTests>[0]) => _routeV2SendWithLiveForTests(args, true) } } : {}),
  });
  assert.equal(sent.deposited, true, 'the relay accepted the letter');
  return sent.note_id;
}

/** Poll one phone's v2 mailbox once through the real builder and consumer. */
async function pollOnce(phone: Phone, own?: ReturnType<typeof createV2PollerState>): Promise<ConsumeSummary> {
  await enter(phone);
  const identity = await store.loadIdentity(phone.fingerprint);
  assert.ok(identity, `${phone.label}'s identity is stored`);
  const state = own ?? createV2PollerState();
  let deps: Awaited<ReturnType<typeof _buildConsumeDepsV2WithForTests>> = null;
  try {
    deps = await _buildConsumeDepsV2WithForTests(identity, { fetchImpl: relay.fetchImpl as typeof fetch, gate: GATE, state }, true);
    assert.ok(deps, `${phone.label}'s v2 poll can be built`);
    return await consumeInboundContactUpdates(deps);
  } finally {
    deps?.owner.cycle?.drop();
    if (!own) releaseV2PollerState(state);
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

/** The old road KEEPS a letter from somebody blocked, marked held; the reader every screen uses drops it. So: absent, or held and not in that reader's list. */
async function expectNotShown(phone: Phone, noteId: string): Promise<void> {
  const note = await noteOn(phone, noteId);
  if (note === null) return;
  assert.equal(note.held, true, 'kept only as held');
  assert.ok(!(await listNotesForThread(note.thread_id)).some((n) => n.note_id === noteId), 'no screen reads it');
}
async function expectNoLetter(phone: Phone, noteId: string): Promise<void> {
  assert.equal(await noteOn(phone, noteId), null, 'the letter is not shown on this phone');
}


let ann: Phone; // the giver
let bo: Phone; // the joiner
test('M5a one link over the real relay: both phones say linked, both hold the same pair key, a letter goes each way, and the relay keeps nothing', async () => {
  ann = await mintPhone('Ann', ANN_PASS);
  bo = await mintPhone('Bo', BO_PASS);
  const set = await joinerAccepts(bo, ann, 'invite-1');
  assert.equal(await linked(bo, ann), false, 'an Accept alone is not a link');
  await giverAdmits(ann, bo, set, 'invite-1');
  assert.equal(await linked(ann, bo), true, 'the giver holds both halves at her Admit');
  assert.equal(await linked(bo, ann), false, 'and the joiner not before her set has come');
  assert.equal(await giverSends(ann), 1);
  assert.deepEqual(seen.posts, [await mailboxIdOf(bo)], 'one deposit, to his v2 mailbox');
  await pollOnce(bo);
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true]);
  const k = await pairKey(ann, bo);
  assert.ok(k);
  assert.equal(await pairKey(bo, ann), k);

  assert.deepEqual(await waitingFor(ann), [bo.fingerprint], 'control: her set counts as not answered until a letter of his comes');
  const n1 = await sendLetter(bo, ann, 'hello Ann');
  await pollOnce(ann);
  await expectLetter(ann, n1, 'hello Ann', bo);
  const n2 = await sendLetter(ann, bo, 'hello Bo');
  await pollOnce(bo);
  await expectLetter(bo, n2, 'hello Bo', ann);
  assert.deepEqual([await pending(ann), await pending(bo)], [0, 0], 'everything taken was acked');
  assert.equal(seen.refused, 0, 'the relay refused no request');
  assert.ok(seen.polls.every((m) => m.startsWith('mbx2_')), 'only v2 mailboxes were asked for');
  assert.deepEqual(await waitingFor(ann), [], 'his first letter under the new set answers it');
  assert.equal(await giverSends(ann), 0, 'and her set is not sent again');
});

test('M5b Remove on one side ends it there, and a second link gives both phones one new pair key', async () => {
  const before = await pairKey(ann, bo);
  const row = await rowOf(bo, ann);
  await removeContactWithLatch(bo.fingerprint, row.id, ann.fingerprint);
  assert.deepEqual([await linked(bo, ann), await pairKey(bo, ann)], [false, null], 'his side is gone');
  const late = await sendLetter(ann, bo, 'after the Remove');
  assert.equal(await pending(bo), 1, 'control: her letter is at the relay for him');
  const polled = await pollOnce(bo);
  assert.deepEqual([polled.polled, polled.notes, polled.gateRefused], [1, 0, { 'unknown-pass': 1 }], 'his phone took it and the gate refused it: her pass has left his book');
  await expectNoLetter(bo, late);
  assert.equal(await pending(bo), 0, 'and the relay does not keep it');
  await grow(ann, bo, 'invite-2');
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true]);
  const now = await pairKey(ann, bo);
  assert.ok(now);
  assert.notEqual(now, before, 'a new key, not the old one');
  assert.equal(await pairKey(bo, ann), now);
  const n = await sendLetter(bo, ann, 'linked again');
  await pollOnce(ann);
  await expectLetter(ann, n, 'linked again', bo);
});

test('M5b2 the GIVER removes and invites again: the same, from her side', async () => {
  const before = await pairKey(ann, bo);
  const hers = await passIdsOf(ann);
  const row = await rowOf(ann, bo);
  await removeContactWithLatch(ann.fingerprint, row.id, bo.fingerprint);
  assert.deepEqual([await linked(ann, bo), await pairKey(ann, bo)], [false, null]);
  await grow(ann, bo, 'invite-3');
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true]);
  const now = await pairKey(ann, bo);
  assert.ok(now);
  assert.notEqual(now, before);
  assert.equal(await pairKey(bo, ann), now);
  const again = await passIdsOf(ann);
  assert.ok(hers.length > 0 && again.length > 0, 'control: he had a pass from her before, and has one now');
  assert.deepEqual(again.filter((id) => hers.includes(id)), [], 'and it is a new one');
  const n = await sendLetter(ann, bo, 'and back');
  await pollOnce(bo);
  await expectLetter(bo, n, 'and back', ann);
});

test('M5d a third link while they are linked, with a card change in between: the change arrives, and both end on the newer key', async () => {
  const before = await pairKey(ann, bo);
  const set = await joinerAccepts(bo, ann, 'invite-4');
  await giverAdmits(ann, bo, set, 'invite-4');
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true], 'nobody is unlinked while the new set is on its way');
  // Her new set has not reached him yet, so this goes out under the link he already has.
  await enter(bo);
  const key = await store.loadKey(bo.fingerprint);
  assert.ok(key);
  const version = 1 + Number((await rowOf(ann, bo)).metadata?.card_version ?? 0);
  await enter(bo);
  const sent = await sendContactUpdate({ version, delta: { display_name: 'Bo Newname' } }, { fingerprint: bo.fingerprint, epoch: 0, privateKeyArmored: key.privateKey, passphrase: key.passphrase },
    [{ fingerprint: ann.fingerprint, publicKeyArmored: contactCard(ann).public_key!, pqKemPublicKey: contactCard(ann).pq_kem_public_key }], recipientGateFromBook(await store.getAllContacts(bo.fingerprint)),
    { fetchImpl: relay.fetchImpl as typeof fetch, v2: { gate: GATE }, route: (a) => _routeV2SendWithLiveForTests(a, true) });
  assert.deepEqual([sent.deposited, sent.skipped, sent.failed], [[await mailboxIdOf(ann)], [], []], 'one deposit, to her v2 mailbox');
  assert.doesNotMatch(JSON.stringify(await rowOf(ann, bo)), /Bo Newname/, 'control: not there before her poll');
  await pollOnce(ann);
  assert.match(JSON.stringify(await rowOf(ann, bo)), /Bo Newname/, 'the change arrived');
  assert.equal(await giverSends(ann), 1);
  await pollOnce(bo);
  const now = await pairKey(ann, bo);
  assert.notEqual(now, before);
  assert.equal(await pairKey(bo, ann), now);
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true]);
  const n = await sendLetter(bo, ann, 'under the newer key');
  await pollOnce(ann);
  await expectLetter(ann, n, 'under the newer key', bo);
});

test('M5e a linked person whose letters are dated far ahead can\'t fill the mailbox: the first ones wait, the later ones go, and a letter dated now gets in', async (t) => {
  const AHEAD: V2GateConfig = { ...GATE, epochMs: GATE.epochMs / 2 }; // her phone counts epochs twice as fast
  const room = process.env.RELAY_MAILBOX_CAP;
  const cap = MISDATED_MAX + 3;
  process.env.RELAY_MAILBOX_CAP = String(cap);
  t.after(() => { if (room === undefined) delete process.env.RELAY_MAILBOX_CAP; else process.env.RELAY_MAILBOX_CAP = room; });
  const first = await sendLetter(ann, bo, 'dated far ahead', AHEAD);
  for (let i = 1; i < cap; i++) await sendLetter(ann, bo, `dated far ahead ${i}`, AHEAD);
  await assert.rejects(sendLetter(ann, bo, 'no room'), 'control: the mailbox is full');
  assert.equal(await pending(bo), cap);
  const s = await pollOnce(bo);
  assert.deepEqual([s.notes, s.gateRefused], [0, { 'epoch-window': cap, 'window-full': 3 }]);
  assert.equal(await pending(bo), MISDATED_MAX, 'his phone let the later ones go');
  const now = await sendLetter(ann, bo, 'dated now');
  await pollOnce(bo);
  await expectLetter(bo, now, 'dated now', ann);
  await expectNoLetter(bo, first);
  assert.equal(await pending(bo), MISDATED_MAX, 'and no letter that was kept went later');
  // He removes her: they go, too. Then a new link, for the test below.
  await removeContactWithLatch(bo.fingerprint, (await rowOf(bo, ann)).id, ann.fingerprint);
  await pollOnce(bo);
  assert.equal(await pending(bo), 0);
  await grow(ann, bo, 'invite-5');
  assert.deepEqual([await linked(ann, bo), await linked(bo, ann)], [true, true]);
});

test('M5f a phone whose clock is a year behind: the relay refuses its poll, so more letters than may wait outside the window are all still there, and all arrive once the clock is right', async (t) => {
  t.after(() => { clock.off = 0; });
  const sent: string[] = [];
  for (let i = 0; i < MISDATED_MAX + 3; i++) sent.push(await sendLetter(ann, bo, `honest ${i}`));
  clock.off = -365 * 24 * 60 * 60 * 1000;
  const s = await pollOnce(bo);
  clock.off = 0;
  assert.deepEqual([s.rejected, s.polled], [401, 0]);
  assert.equal(await pending(bo), sent.length, 'nothing was let go');
  await pollOnce(bo);
  for (const [i, id] of sent.entries()) await expectLetter(bo, id, `honest ${i}`, ann);
  assert.equal(await pending(bo), 0);
});

test('M5c Block on one side: not linked there at once, and nothing the other sends shows', async () => {
  const before = await sendLetter(ann, bo, 'before the Block');
  await pollOnce(bo);
  await expectLetter(bo, before, 'before the Block', ann); // control: this road shows her letters until the Block
  const row = await rowOf(bo, ann);
  const done = await setContactBlocked(bo.fingerprint, ann.fingerprint, true, () => blockContactWithSets(bo.fingerprint, row.id, ann.fingerprint));
  assert.equal(done.finished, true);
  assert.equal(await linked(bo, ann), false);
  const n = await sendLetter(ann, bo, 'can you read this');
  assert.equal(await pending(bo), 1, 'control: her letter is at the relay for him');
  const polled = await pollOnce(bo);
  await expectNoLetter(bo, n);
  assert.deepEqual([polled.polled, polled.notes, polled.gateRefused], [1, 0, { 'unknown-pass': 1 }], 'his phone took it and the gate refused it: her pass has left his book');
  assert.equal(await pending(bo), 0, 'and the relay does not keep it');
});

/** The app's own poll: the old mailbox and the new one, one after the other. */
async function pollBoth(phone: Phone) {
  await enter(phone);
  const state = createV2PollerState();
  try {
    return await pollLiveBookOnce(await store.loadIdentity(phone.fingerprint), {
      fetchImpl: relay.fetchImpl as typeof fetch, v2: { gate: GATE }, buildDepsV2: (id, o) => _buildConsumeDepsV2WithForTests(id, { ...o, state }, true),
    });
  } finally { releaseV2PollerState(state); }
}

test('M5c2 the OLD road after a Block and after a Remove: with the new mailboxes on, a letter to the old mailbox does not show either', async () => {
  const blocked = await sendLetter(ann, bo, 'the old way round', null);
  assert.ok(!seen.posts.at(-1)!.startsWith('mbx2_'), 'control: it went to the old mailbox');
  await pollBoth(bo);
  await expectNotShown(bo, blocked);
  assert.equal((await noteOn(bo, blocked))?.held, true, 'control: this poll does read the old mailbox, it found the letter and kept it as held');
  const row = await rowOf(bo, ann);
  await removeContactWithLatch(bo.fingerprint, row.id, ann.fingerprint);
  const removed = await sendLetter(ann, bo, 'and once more', null);
  await pollBoth(bo);
  await expectNotShown(bo, removed);
});

// ---- The SEALED replay store, made small: one contact can't use it up, and what a person leaves behind in it goes with them. ----

/** Six rows in all: from three on, one contact may hold one. */
const SMALL = 6;
const sealed = createV2PollerState({ persisted: true });
/** A poll as the app makes it with the sealed store. The switch between phones locks, so each one starts as after an unlock: `tidyAfterCycle` stands before it for the round before. */
async function pollSealed(phone: Phone, roundBefore = true): Promise<ConsumeSummary> {
  await enter(phone);
  store.getGateClaimStore(phone.fingerprint, { cap: SMALL });
  if (roundBefore) await tidyAfterCycle(phone.fingerprint, GATE.epochMs, realNow(), {});
  const atMs = Date.now();
  const s = await pollOnce(phone, sealed);
  await tidyAfterCycle(phone.fingerprint, GATE.epochMs, atMs, s);
  return s;
}
const recordsOf = async (phone: Phone): Promise<number> => { await enter(phone); return store.gateClaimDeps(phone.fingerprint).rows.count(`gc:${phone.fingerprint}:`); };
const passIdsOf = async (phone: Phone): Promise<string[]> => { await enter(phone); return (await store.listLiveGatePasses(phone.fingerprint)).map((p) => p.passId); };

let cy: Phone;
let dan: Phone;
let eve: Phone;
test('M5g a contact who writes a lot does not use up the replay store: that contact waits, another one still gets through', async () => {
  [cy, dan, eve] = [await mintPhone('Cy', 'cy phone passphrase for this test'), await mintPhone('Dan', 'dan phone passphrase for this test'), await mintPhone('Eve', 'eve phone passphrase for this test')];
  await grow(cy, eve, 'invite-c');
  await grow(dan, eve, 'invite-d');
  await grow(ann, eve, 'invite-a');
  const c1 = await sendLetter(cy, eve, 'one from Cy');
  const d1 = await sendLetter(dan, eve, 'one from Dan');
  const d2 = await sendLetter(dan, eve, 'two from Dan');
  await pollSealed(eve);
  await expectLetter(eve, c1, 'one from Cy', cy);
  await expectLetter(eve, d1, 'one from Dan', dan);
  await expectLetter(eve, d2, 'two from Dan', dan);
  assert.equal(await recordsOf(eve), 3);

  const more: string[] = [];
  for (let i = 3; i <= 8; i++) more.push(await sendLetter(dan, eve, `${i} from Dan`));
  const s = await pollSealed(eve);
  assert.deepEqual([s.notes, s.gateRefused, s.gateFaults ?? {}], [0, { 'pass-full': 6 }, {}]);
  assert.deepEqual([await recordsOf(eve), await pending(eve)], [3, 6], 'six letters wait at the relay, and none of them took a place in the store');

  // Cy leaves: her record goes, there is room, and Dan's letters arrive as far as it reaches.
  await removeContactWithLatch(eve.fingerprint, (await rowOf(eve, cy)).id, cy.fingerprint);
  await pollSealed(eve);
  await expectLetter(eve, more[0], '3 from Dan', dan);
  assert.equal(await pending(eve), 5);
  const a1 = await sendLetter(ann, eve, 'one from Ann');
  await pollSealed(eve);
  await expectLetter(eve, a1, 'one from Ann', ann);
  assert.equal(await pending(eve), 5, 'control: Dan is still over his share');
});

test('M5g2 a phone clock a year ahead for one poll: the relay refuses the poll, and no replay record goes', async (t) => {
  t.after(() => { clock.off = 0; });
  const rows = await recordsOf(eve);
  assert.ok(rows >= 3, `control: records exist (${rows})`);
  clock.off = 365 * 24 * 60 * 60 * 1000;
  const s = await pollSealed(eve);
  clock.off = 0;
  assert.equal(s.rejected, 401, 'control: refused');
  assert.equal(await recordsOf(eve), rows);
});

test('M5h after a Block that contact\'s records are gone, nobody else\'s, also while the clock is wrong; Unblock does not bring the old pass back', async (t) => {
  t.after(() => { clock.off = 0; releaseV2PollerState(sealed); });
  const before = await passIdsOf(eve);
  const rows = await recordsOf(eve);
  const row = await rowOf(eve, dan);
  assert.equal((await setContactBlocked(eve.fingerprint, dan.fingerprint, true, () => blockContactWithSets(eve.fingerprint, row.id, dan.fingerprint))).finished, true);
  const blocked = await passIdsOf(eve);
  assert.ok(blocked.length < before.length, 'control: his pass has left the book');
  assert.equal(await recordsOf(eve), rows, 'control: the Block itself opens no record');
  clock.off = 365 * 24 * 60 * 60 * 1000;
  const refused = await pollSealed(eve, false);
  clock.off = 0;
  assert.equal(refused.rejected, 401, 'control: with a clock a year ahead the relay refuses the poll');
  assert.deepEqual([rows, await recordsOf(eve)], [4, 1], 'his records go all the same, and Ann\'s one record is left');
  await pollSealed(eve);
  assert.equal(await pending(eve), 0, 'and the letters that waited are gone from the relay');
  assert.equal((await setContactBlocked(eve.fingerprint, dan.fingerprint, false, () => store.unblockPerson(eve.fingerprint, row.id))).finished, true);
  const back = await passIdsOf(eve);
  assert.deepEqual(before.filter((id) => !blocked.includes(id) && back.includes(id)), []);
});
