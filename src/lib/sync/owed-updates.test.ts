// src/lib/sync/owed-updates.test.ts
// W2 owed contact-method updates: the queue model and the live round runner. Relay answers are fake (accept / 429);
// signing, encryption and card_version composition are the real sendContactUpdate path.
// Run: node --import tsx --test src/lib/sync/owed-updates.test.ts

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  OWED_MAX_PEOPLE,
  OWED_MAX_STORED_WAIT_MS,
  buildOwedDelta,
  emptyOwedUpdatesRow,
  finishOwedRound,
  mergeOwedSend,
  owedRoundOrder,
  owedPermissionQuestion,
  owedQueueBudgetWaitMs,
  owedLiveCounts,
  keepSendingOwedValue,
  owedValueAllowed,
  parseOwedUpdatesRow,
  unselectedOwedCount,
  recordOwedAttempt,
  removeOwedEntries,
  answerOwedPendingAsk,
  markOwedTrying,
  owedPendingAsks,
  owedPersonAtFloor,
  removeOwedPeople,
  settleOwedTrying,
  storedRetryTimeDue,
  type OwedUpdatesRow,
} from '../contacts/owed-updates';
import { nextCardVersionLocked, partitionOwedAudience, productionOwedRoundPorts, recipientForPerson, resolveOwedAudience, runOwedRound, withInitialOwedSendLock, type OwedRoundPorts } from './owed-live';
import { sendContactUpdate, type ContactUpdateOwner } from './send-contact-update';
import { buildContactUpdateEnvelope } from '../trust/contact-update-sign';
import { signWithEnvelope } from '../crypto/sign-envelope';
import { contactUpdateSigningInput, DOMAIN_CONTACT_UPDATE } from '../format/envelope';
import { makeUnlockCycle } from '../crypto/unlock-cycle';
import { deriveMailboxId } from '../relay/mailbox-auth';
import { mintHybridRecipient, openerFor, type HybridRecipient } from './hybrid-test-fixture';
import { openpgpEnvelopeDecryptor, parseContactUpdateWire } from './contact-update-envelope';
import type { ContactRecord } from '../identity/client-store';
import type { SealedRead } from '../trust/suppression-restore';
import { canonicalPersonId } from '../trust/person-id';
import { generateKey, config as openpgpConfig } from 'openpgp';
import { canonicalPubsFromArmoredPublicKey } from '../identity/fingerprint';
import { randomBytes } from 'node:crypto';

const iso = (ms: number) => new Date(ms).toISOString();
const day = 24 * 60 * 60 * 1000;



/** Scale contacts share ONE classical test key but have distinct random-length-correct PQ public bytes, hence distinct canonical people.
 *  Recipient secrets are never needed by this queue. The scale deposits still use the real classical signing/versioning path;
 *  only key-minting and recipient-encryption cost are reduced (the small non-scale tests exercise real encryption). */
async function mintCrowd(n: number): Promise<HybridRecipient[]> {
  const s2kByte = openpgpConfig.s2kIterationCountByte;
  (openpgpConfig as { s2kIterationCountByte: number }).s2kIterationCountByte = 0; // test fixture only: keeps 225 real signatures fast; production keys never use this path
  let classical: { publicKey: string; privateKey: string };
  try {
    classical = await generateKey({
      type: 'ecc',
      // @ts-expect-error openpgp v6 curve-type wart: ed25519 is valid at runtime.
      curve: 'ed25519', userIDs: [{ name: 'crowd', email: 'crowd@fixture.test' }], passphrase: 'crowd-scale-pass', format: 'armored',
    }) as unknown as { publicKey: string; privateKey: string };
  } finally {
    (openpgpConfig as { s2kIterationCountByte: number }).s2kIterationCountByte = s2kByte;
  }
  const out: HybridRecipient[] = [];
  for (let i = 0; i < n; i += 1) {
    const kem = randomBytes(1568).toString('base64');
    const sig = randomBytes(2592).toString('base64');
    const pubs = await canonicalPubsFromArmoredPublicKey(classical.publicKey, kem, sig);
    out.push({
      fingerprint: pubs.fingerprint,
      publicKeyArmored: classical.publicKey,
      privateKeyArmored: classical.privateKey,
      passphrase: 'crowd-scale-pass',
      pqKemPublicKey: kem,
      pqSigPublicKey: sig,
      pqSigSecretKey: undefined as never,
      kemSecretKeyB64: '',
      hybrid: undefined as never,
    });
  }
  return out;
}

function rowOf(r: HybridRecipient, blocked = false): ContactRecord {
  return {
    id: `row-${r.fingerprint.slice(0, 8)}`,
    fingerprint: r.fingerprint,
    name: `n-${r.fingerprint.slice(0, 4)}`,
    email: '',
    public_key: r.publicKeyArmored,
    pq_kem_public_key: r.pqKemPublicKey,
    pq_sig_public_key: r.pqSigPublicKey,
    trust_level: 'unverified',
    added_at: iso(0),
    blocked,
    metadata: blocked ? { blocked: true } : {},
  } as ContactRecord;
}

function ownerOf(r: HybridRecipient): ContactUpdateOwner {
  return { fingerprint: r.fingerprint, epoch: 0, privateKeyArmored: r.privateKeyArmored, passphrase: r.passphrase, pqSigningSecretKey: r.pqSigSecretKey };
}

function seed(row: OwedUpdatesRow, people: HybridRecipient[], method = 'signal', value = 'old-signal', at = 1_000): OwedUpdatesRow {
  return mergeOwedSend(row, { method, value, people: people.map((p) => p.fingerprint), at: iso(at) }).row;
}

interface Harness {
  ports: OwedRoundPorts;
  state: { row: OwedUpdatesRow };
  posts: Array<{ mailbox: string; version: number; delta: Record<string, unknown>; recipient: string }>;
  versions: number[];
  /** `status` 0 = the request itself fails, so no answer comes back. */
  setRefusing(person: string, n: number, status?: number): void;
  lockDuringNextPost(): void;
  setTime(ms: number): void;
  time(): number;
  setAlive(on: boolean): void;
  book: ContactRecord[];
  card: Record<string, string>;
}

function makeHarness(owner: HybridRecipient, recipients: HybridRecipient[], initial: OwedUpdatesRow, opts: { card?: Record<string, string>; signOnly?: boolean; initialVersion?: number } = {}): Harness {
  let now = 10_000;
  let version = opts.initialVersion ?? 0;
  const state = { row: initial };
  const posts: Harness['posts'] = [];
  const versions: number[] = [];
  const refusing = new Map<string, number>();
  const refuseWith = new Map<string, number>();
  let lockNextPost = false;
  let alive = true;
  const book = recipients.map((r) => rowOf(r));
  const card: Record<string, string> = { signal: 'old-signal', email: 'old@example.com', site: 'https://old.example', ...(opts.card ?? {}) };
  const signCycle = makeUnlockCycle(owner.privateKeyArmored, owner.passphrase); // one test-cycle unlock; every version is still really signed
  const ports: OwedRoundPorts = {
    readRow: async (): Promise<SealedRead<OwedUpdatesRow>> => ({ state: 'ok', value: structuredClone(state.row) }),
    mutateRow: async (decide) => {
      const out = decide(structuredClone(state.row));
      if ('row' in out) state.row = structuredClone(out.row);
      return { result: out.result, unreadable: false };
    },
    book: async () => book,
    cardValue: async (method) => card[method] ?? '',
    owner: async () => ownerOf(owner),
    nextVersion: async () => ++version,
    send: async (change, signer, recipient, admit) => {
      versions.push(change.version);
      posts.push({ mailbox: recipient.fingerprint, version: change.version, delta: structuredClone(change.delta), recipient: recipient.fingerprint });
      if (opts.signOnly) {
        if (lockNextPost) { lockNextPost = false; alive = false; }
        const left = refusing.get(recipient.fingerprint) ?? 0;
        if (left > 0) {
          refusing.set(recipient.fingerprint, left - 1);
          return { deposited: [], skipped: [], failed: [{ mailbox_id: deriveMailboxId(recipient.fingerprint), status: refuseWith.get(recipient.fingerprint) || 'network-error' }] };
        }
        // Scale proof: still the real envelope builder and real signer, but not the O(n) recipient encryption or repeated test-key unlock.
        assert.equal(signer.pqSigningSecretKey, undefined, 'the scale fixture signs the classical suite');
        const envelope = buildContactUpdateEnvelope({ fingerprint: signer.fingerprint, epoch: signer.epoch, version: change.version, delta: change.delta });
        const signed = await signWithEnvelope(DOMAIN_CONTACT_UPDATE, contactUpdateSigningInput(envelope), signer.privateKeyArmored, signer.passphrase, undefined, signCycle);
        assert.ok(signed.classical, 'every scale attempt really signed a fresh update');
        return { deposited: [deriveMailboxId(recipient.fingerprint)], skipped: [], failed: [] };
      }
      return sendContactUpdate(change, signer, [recipient], admit, {
        fetchImpl: async (_url, init) => {
          const body = JSON.parse(String(init?.body ?? '{}')) as { mailbox_id?: string };
          const person = recipient.fingerprint;
          if (lockNextPost) { lockNextPost = false; alive = false; }
          const left = refusing.get(person) ?? 0;
          if (left > 0) {
            refusing.set(person, left - 1);
            const status = refuseWith.get(person) ?? 429;
            if (status === 0) throw new Error('no answer');
            return new Response('busy', { status });
          }
          assert.ok(body.mailbox_id, 'the real composer addressed a mailbox');
          return new Response('ok', { status: 200 });
        },
      });
    },
    now: () => now,
    sleep: async (ms) => { now += ms; },
    random: () => 0.5,
    sessionAlive: () => alive,
    roundLock: async (fn) => fn(),
    budget: async () => undefined,
  };
  return {
    ports,
    state,
    posts,
    versions,
    book,
    card,
    setRefusing(person, n, status = 429) { refusing.set(person, n); refuseWith.set(person, status); },
    lockDuringNextPost() { lockNextPost = true; },
    setTime(ms) { now = ms; },
    time() { return now; },
    setAlive(on) { alive = on; },
  };
}

/** Run rounds the way the poll does: the round never waits inside its lock, so the test advances to the next durable retry time; a rolling-minute budget pause has no timestamp of its own, so it advances one minute. */
async function pumpHarness(ownerFingerprint: string, h: Harness, maxRounds = 120): Promise<void> {
  for (let round = 0; round < maxRounds && h.state.row.people.length > 0; round += 1) {
    await runOwedRound(ownerFingerprint, h.ports);
    if (h.state.row.people.length === 0) return;
    const waits = [h.state.row.queue_next_at, ...h.state.row.people.map((p) => p.next_try_at)]
      .filter((at): at is string => typeof at === 'string')
      .map((at) => Date.parse(at))
      .filter((at) => at > h.time())
      .sort((a, b) => a - b);
    h.setTime(waits[0] !== undefined ? waits[0] + 1 : h.time() + 60_001);
  }
}

test('M1 a newer send replaces it for selected people and drops an older unselected one; methods compose into one delta', () => {
  const a = 'a'.repeat(64);
  const b = 'b'.repeat(64);
  let row = mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: 'one', people: [a, b], at: iso(0) }).row;
  row = mergeOwedSend(row, { method: 'signal', value: 'two', people: [a], at: iso(1000) }).row;
  assert.equal(row.people.find((p) => p.person === a)?.methods.signal.value, 'two');
  assert.equal(row.people.some((p) => p.person === b), false, 'the unselected older value is dropped');
  row = mergeOwedSend(row, { method: 'email', value: 'me@example.com', people: [a], at: iso(2000) }).row;
  row = mergeOwedSend(row, { method: 'site', value: 'https://example.com', people: [a], at: iso(3000) }).row;
  const delta = buildOwedDelta(row.people[0].methods);
  assert.deepEqual(delta, { handles: { signal: 'two' }, emails: ['me@example.com'], urls: ['https://example.com'] });
});

test('R1 a round with all deposits accepted empties the queue and every attempt has a fresh increasing version', async () => {
  const [owner, a, b] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a, b], seed(emptyOwedUpdatesRow(), [a, b]));
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.kind, 'done');
  assert.equal(report.accepted, 2);
  assert.equal(h.state.row.people.length, 0);
  assert.deepEqual(h.versions, [1, 2]);
  assert.equal(h.posts.length, 2);
});

test('R2 one refusing mailbox does not stop anybody else; the refuser waits and is accepted on the retry', async () => {
  const [owner, a, b] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a, b], seed(emptyOwedUpdatesRow(), [a, b]));
  h.setRefusing(a.fingerprint, 1);
  const first = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(first.accepted, 1);
  assert.equal(first.refused, 1);
  assert.equal(h.state.row.people.length, 1);
  assert.equal(h.state.row.people[0].person, a.fingerprint);
  assert.equal(h.state.row.people[0].tries, 1);
  assert.equal(first.accepted + h.state.row.people.length, 2, 'a+b=n after the answer');
  assert.ok(h.state.row.people[0].next_try_at, 'their own backoff counts because somebody got through');
  h.setTime(Date.parse(h.state.row.people[0].next_try_at!) + 1);
  const second = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(second.accepted, 1);
  assert.equal(h.state.row.people.length, 0);
  assert.deepEqual(h.versions, [1, 2, 3], 'the retry signs a new update at a new version');
});

test('R2b the retry carries its own date: a new number never stands beside the date of the refused attempt', async () => {
  const [owner, a, b] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a, b], seed(emptyOwedUpdatesRow(), [a, b]));
  const open = openerFor(a, parseContactUpdateWire, openpgpEnvelopeDecryptor(a.privateKeyArmored, a.passphrase));
  const toA: Array<{ version: number; updated_at: string }> = [];
  h.ports.send = async (change, signer, recipient, admit) => sendContactUpdate(change, signer, [recipient], admit, {
    fetchImpl: async (_url, init) => {
      if (recipient.fingerprint !== a.fingerprint) return new Response('ok', { status: 200 });
      const wire = await open((JSON.parse(String(init?.body)) as { blob: string }).blob);
      assert.ok(wire, 'the recipient opens what was posted');
      toA.push({ version: wire.envelope.version, updated_at: wire.envelope.updated_at });
      return new Response('', { status: toA.length === 1 ? 429 : 200 });
    },
  });
  await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(toA.length, 1, 'control: refused once');
  await new Promise((r) => setTimeout(r, 20));
  const between = new Date().toISOString();
  h.setTime(Date.parse(h.state.row.people[0].next_try_at!) + 1);
  await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(toA.length, 2);
  assert.ok(toA[1].version > toA[0].version);
  assert.ok(toA[0].updated_at < between && toA[1].updated_at >= between, 'the date is of the attempt that carries it');
});

test('R3 no answer for anybody in a round: personal waiting does not grow, the queue waits, and three in a row stop the round', async () => {
  const people = await Promise.all(Array.from({ length: 5 }, () => mintHybridRecipient()));
  const owner = await mintHybridRecipient();
  const h = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people));
  for (const p of people) h.setRefusing(p.fingerprint, 10, 503);
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.refused, 3, 'round stops after three consecutive refusals');
  assert.equal(report.accepted, 0);
  assert.equal(h.state.row.people.length, 5);
  for (const p of h.state.row.people) {
    assert.equal(p.next_try_at, null, 'nobody grows their own backoff when nobody got through');
    assert.equal(p.tries, 0, 'an unanswered try does not count as a personal one when nobody got through');
  }
  assert.equal(h.state.row.queue_failures, 1);
  assert.ok(h.state.row.queue_next_at, 'the queue itself waits');
  assert.ok(h.state.row.after, 'the round cursor moved behind the last person tried');
});

test('R4 the round order is untried first, then circular behind the stored cursor', () => {
  const ids = ['1'.repeat(64), '2'.repeat(64), '3'.repeat(64)];
  let row = seed(emptyOwedUpdatesRow(), ids.map((id) => ({ fingerprint: id }) as HybridRecipient));
  row = { ...row, people: row.people.map((p) => ({ ...p, ever_tried: true })), after: ids[0] };
  assert.deepEqual(owedRoundOrder(row, 10_000).map((p) => p.person), [ids[1], ids[2], ids[0]]);
});

test('T13 Stop sending it removes the older owed value, so it never goes out', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const stopped = removeOwedEntries(seed(emptyOwedUpdatesRow(), [a], 'signal', 'older-signal'), { method: 'signal', value: 'older-signal' }).row;
  assert.equal(stopped.people.length, 0, 'Stop sending it removes the owed entry itself');
  const h = makeHarness(owner, [a], stopped, { card: { signal: 'older-signal' }, signOnly: true });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.tried, 0);
  assert.equal(h.posts.length, 0, 'the stopped older value never goes out even while the card still allows it');
});

test('R5 a card mismatch waits; a keep-sending pair permits it; a third card value revokes that permission', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  let row = seed(emptyOwedUpdatesRow(), [a]);
  row = { ...row, people: row.people.map((p) => ({ ...p, methods: { signal: { ...p.methods.signal, keep_for: 'second-signal' } } })) };
  const h = makeHarness(owner, [a], row, { card: { signal: 'third-signal' } });
  const waiting = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(waiting.tried, 0);
  assert.equal(h.posts.length, 0, 'nothing goes out while neither value nor keep-pair matches');
  h.card.signal = 'second-signal';
  const sent = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(sent.accepted, 1);
  assert.equal(h.posts.length, 1);
});

test('R6 a blocked person gets nothing and leaves the row before any deposit', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]));
  h.book[0] = rowOf(a, true);
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.tried, 0);
  assert.equal(h.posts.length, 0);
  assert.equal(h.state.row.people.length, 0);
});

test('R7 owed signal and email go out as one update carrying both methods', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  let row = seed(emptyOwedUpdatesRow(), [a], 'signal', '+1555');
  row = mergeOwedSend(row, { method: 'email', value: 'me@example.com', people: [a.fingerprint], at: iso(2000) }).row;
  const h = makeHarness(owner, [a], row, { card: { signal: '+1555', email: 'me@example.com' } });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1);
  assert.equal(h.posts.length, 1, 'one person, one deposit');
  assert.deepEqual(h.posts[0].delta, { handles: { signal: '+1555' }, emails: ['me@example.com'] });
});

test('R8 two rows of one person resolve to one canonical owed recipient', async () => {
  const a = await mintHybridRecipient();
  const row = rowOf(a);
  const twin = { ...row, id: 'twin', fingerprint: a.fingerprint.toUpperCase() } as ContactRecord;
  const resolved = await resolveOwedAudience([row, twin], [a.fingerprint.toUpperCase()]);
  assert.deepEqual(resolved.people, [a.fingerprint]);
  assert.equal(resolved.recipients.length, 1);
  const misfiled = { ...row, id: 'misfiled-row', fingerprint: 'f'.repeat(64) } as ContactRecord;
  const byKeys = await resolveOwedAudience([misfiled], [a.fingerprint]);
  assert.deepEqual(byKeys.people, [a.fingerprint], 'the key-derived person is found even when the row is filed under another full id');
  const byFiled = await resolveOwedAudience([misfiled], ['f'.repeat(64)]);
  assert.deepEqual(byFiled.people, [a.fingerprint], 'selecting the filed row still owes the person its keys name');
  assert.equal((await recipientForPerson([twin, row], a.fingerprint))?.fingerprint, a.fingerprint);
});

test('R9 one person who is always refused is tried again and again: waits grow to about a day, stay there, differ, and never end by themselves', async () => {
  const owner = await mintHybridRecipient();
  const [a] = await mintCrowd(1);
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  let draw = 0;
  h.ports.random = () => (draw = (draw + 0.37) % 1);
  h.setRefusing(a.fingerprint, 10_000);
  const start = h.time();
  const waits: number[] = [];
  let lastTry = -1;
  let after15 = 0;
  let after60 = 0;
  for (let i = 0; i < 400 && h.time() < start + 75 * day; i += 1) {
    const before = h.posts.length;
    await runOwedRound(owner.fingerprint, h.ports);
    if (h.posts.length > before) {
      if (lastTry >= 0) waits.push(h.time() - lastTry);
      lastTry = h.time();
      if (h.time() > start + 15 * day) after15 += 1;
      if (h.time() > start + 60 * day) after60 += 1;
    }
    const p = h.state.row.people[0];
    h.setTime(Math.max(Date.parse(p.next_try_at!), Date.parse(h.state.row.queue_next_at!)) + 1);
  }
  assert.ok(after15 >= 40 && after60 >= 10, `still tried after 15 and 60 days (${after15}, ${after60})`);
  assert.ok(h.posts.length < 120, `and never often (${h.posts.length} tries in 75 days)`);
  const slow = waits.slice(-10);
  for (const w of slow) assert.ok(w >= day && w <= 1.25 * day + 2, `about a day: ${w}`);
  assert.ok(new Set(slow).size > 5, 'the waits differ from each other');
  assert.ok(waits[3] > waits[0] && waits[8] > waits[3], 'and they grew');
  assert.equal(owedPersonAtFloor(h.state.row.people[0]), true, 'a single waiting person reaches the slow pace');
});

test('N1 an outage never makes the shared pause longer than about an hour, and nobody pays for it personally', async () => {
  const [owner, ...people] = await mintCrowd(5);
  const h = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people), { signOnly: true });
  for (const p of people) h.setRefusing(p.fingerprint, 10_000, 0);
  for (let i = 0; i < 40; i += 1) {
    await runOwedRound(owner.fingerprint, h.ports);
    const wait = Date.parse(h.state.row.queue_next_at!) - h.time();
    assert.ok(wait <= 75 * 60_000, `the shared pause stays short: ${wait}`);
    h.setTime(h.time() + wait + 60_001);
  }
  assert.ok(h.state.row.people.every((p) => p.next_try_at === null && p.counted_refusals === 0));
  for (const p of people) h.setRefusing(p.fingerprint, 0);
  await pumpHarness(owner.fingerprint, h);
  assert.equal(h.state.row.people.length, 0, 'everybody gets it as soon as the outage is over');
});

test('N2 a try without an answer still slows the person down when somebody else got through', async () => {
  const [owner, ...people] = await mintCrowd(3);
  const h = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people), { signOnly: true });
  h.setRefusing(people[0].fingerprint, 5, 504);
  await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(h.state.row.people.length, 1);
  assert.ok(h.state.row.people[0].next_try_at, 'not tried again at every poll');
});

test('N2b one person who never answers, while somebody else gets through every time, reaches the slow pace and the question', async () => {
  const [owner, silent, reached] = await mintCrowd(3);
  const h = makeHarness(owner, [silent, reached], seed(emptyOwedUpdatesRow(), [silent]), { signOnly: true });
  h.setRefusing(silent.fingerprint, 10_000, 0);
  const both = new Set([silent.fingerprint, reached.fingerprint]);
  let rounds = 0;
  for (; rounds < 30 && owedPendingAsks(h.state.row, h.time(), both).length === 0; rounds += 1) {
    h.state.row = seed(h.state.row, [reached], 'email', 'old@example.com', h.time());
    const before = h.posts.length;
    await runOwedRound(owner.fingerprint, h.ports);
    assert.equal(h.posts.length, before + 2, 'control: both were tried');
    assert.deepEqual(h.state.row.people.map((p) => p.person), [silent.fingerprint], 'control: the other one got it');
    assert.equal(h.state.row.queue_next_at, null, 'nobody else has to wait for the silent one');
    h.setTime(Date.parse(h.state.row.people[0].next_try_at!) + 60_001);
  }
  assert.equal(rounds, 13, 'thirteen doublings from 30 seconds to a day');
  assert.equal(owedPersonAtFloor(h.state.row.people[0]), true);
  const [question] = owedPendingAsks(h.state.row, h.time(), both);
  assert.deepEqual([question.people, question.mayHave], [[silent.fingerprint], [silent.fingerprint]]);
});

test('N3 what an earlier try may have done: both orders, a clear refusal alone, and a missing mark', async () => {
  const owner = await mintHybridRecipient();
  const [a] = await mintCrowd(1);
  const run = async (statuses: number[], start = seed(emptyOwedUpdatesRow(), [a])) => {
    const h = makeHarness(owner, [a], settleOwedTrying(start, a.fingerprint, start.people[0].methods, 'not-sent'), { signOnly: true });
    for (const status of statuses) {
      h.setRefusing(a.fingerprint, 1, status);
      const before = h.posts.length;
      await runOwedRound(owner.fingerprint, h.ports);
      assert.equal(h.posts.length, before + 1, 'control: this round really tried');
      h.setTime(h.time() + 2 * day);
    }
    return h.state.row.people[0].methods.signal.reached;
  };
  assert.equal(await run([429]), 'no');
  assert.equal(await run([429, 413, 403]), 'no');
  for (const unclear of [0, 408, 500, 503]) {
    assert.equal(await run([unclear, 429]), 'maybe', `${unclear} then 429`);
    assert.equal(await run([429, unclear]), 'maybe', `429 then ${unclear}`);
  }
  const old = seed(emptyOwedUpdatesRow(), [a]);
  delete old.people[0].methods.signal.reached;
  assert.equal(await run([429], old), 'maybe', 'a list from before the mark can not say, and a clear refusal does not make it say no');
});

test('N4 the mark is stored before the deposit leaves; if that write fails nothing is sent; if the app stops in between the person counts as maybe', async () => {
  const owner = await mintHybridRecipient();
  const [a] = await mintCrowd(1);
  const start = seed(emptyOwedUpdatesRow(), [a]);
  const clean = settleOwedTrying(start, a.fingerprint, start.people[0].methods, 'not-sent');
  assert.equal(clean.people[0].methods.signal.reached, 'no', 'control');

  const stopped = makeHarness(owner, [a], clean, { signOnly: true });
  let atSend: string | undefined;
  const send = stopped.ports.send;
  stopped.ports.send = async (...args) => { atSend = stopped.state.row.people[0].methods.signal.reached; return send(...args); };
  stopped.lockDuringNextPost();
  assert.equal((await runOwedRound(owner.fingerprint, stopped.ports)).kind, 'interrupted');
  assert.equal(atSend, 'trying', 'durable before the send');
  const left = stopped.state.row;
  assert.equal(owedPendingAsks(atFloor(left), 0, new Set([a.fingerprint]))[0].mayHave.length, 1, 'after the restart the person counts as maybe');
  const next = makeHarness(owner, [a], left, { signOnly: true });
  next.setRefusing(a.fingerprint, 1);
  await runOwedRound(owner.fingerprint, next.ports);
  assert.equal(next.state.row.people[0].methods.signal.reached, 'maybe', 'a later clear refusal does not undo it');

  const failing = makeHarness(owner, [a], clean, { signOnly: true });
  failing.ports.mutateRow = async () => { throw new Error('the disk is full'); };
  await assert.rejects(runOwedRound(owner.fingerprint, failing.ports), /disk is full/);
  assert.equal(failing.posts.length, 0, 'nothing was sent without its mark');
});

/** Everybody in the row slowed to the longest step. */
function atFloor(row: OwedUpdatesRow): OwedUpdatesRow {
  return { ...row, people: row.people.map((p) => ({ ...p, counted_refusals: 13 })) };
}
const person = (n: number) => n.toString(16).padStart(64, '0');
const waitingFor = (method: string, value: string, people: string[], row = emptyOwedUpdatesRow()) => mergeOwedSend(row, { method, value, people, at: iso(1_000) }).row;

test('N5 one question per changed detail with the people it counts; none before the slow pace, none for blocked people or an unreadable book', () => {
  const people = [1, 2, 3].map(person);
  const row = waitingFor('email', 'me@new.example', people);
  const all = new Set(people);
  assert.deepEqual(owedPendingAsks(row, 0, all), [], 'nobody has slowed down yet');
  const step12 = { ...row, people: row.people.map((p) => ({ ...p, counted_refusals: 12 })) };
  assert.deepEqual(owedPendingAsks(step12, 0, all), [], 'and not one step before it either');
  const asks = owedPendingAsks(atFloor(row), 0, all);
  assert.equal(asks.length, 1);
  assert.deepEqual(asks[0].people, people);
  assert.deepEqual(owedPendingAsks(atFloor(row), 0, new Set(people.slice(1)))[0].people, people.slice(1), 'a blocked or removed person is not in the number');
  assert.deepEqual(owedPendingAsks(atFloor(row), 0, null), []);
  assert.equal(owedPendingAsks(atFloor(waitingFor('signal', '+1', people, row)), 0, all).length, 2, 'two details, two questions');
});

test('N6 Keep trying asks again after 7 days, Remind me after 1; the tries go on; a clock that stood wrong does not silence the question', () => {
  const people = [1, 2].map(person);
  const row = atFloor(waitingFor('email', 'me@new.example', people));
  const ask = { method: 'email', value: 'me@new.example', people };
  for (const [choice, days] of [['keep', 7], ['remind', 1]] as const) {
    const answered = answerOwedPendingAsk(row, { ...ask, choice, nowMs: 5_000 });
    assert.deepEqual(answered.people.map((p) => [p.next_try_at, p.counted_refusals]), row.people.map((p) => [p.next_try_at, p.counted_refusals]), 'the schedule is untouched');
    assert.equal(answered.people.length, 2, 'nobody is dropped');
    assert.deepEqual(owedPendingAsks(answered, 5_000 + days * day - 1, new Set(people)), []);
    assert.equal(owedPendingAsks(answered, 5_000 + days * day, new Set(people)).length, 1);
    assert.equal(owedPendingAsks(answered, 5_000 - 1, new Set(people)).length, choice === 'keep' ? 1 : 0, 'an answer from the future counts as no answer once it is out of reach');
    assert.ok(parseOwedUpdatesRow(JSON.parse(JSON.stringify(answered))), 'the reader takes what the answer wrote');
  }
});

test('N7 stopping acts on the people the question counted, not on somebody who joined before the tap', () => {
  const row = atFloor(waitingFor('email', 'me@new.example', [1, 2, 3].map(person)));
  const [ask] = owedPendingAsks(row, 0, new Set([1, 2, 3].map(person)));
  const grown = atFloor({ ...row, people: [...row.people, ...waitingFor('email', 'me@new.example', [4, 5].map(person)).people] });
  const out = removeOwedEntries(grown, { method: ask.method, value: ask.value, people: ask.people }).row;
  assert.deepEqual(out.people.map((p) => p.person), [4, 5].map(person));
});

test('N8 an answer belongs to one value: the next change of the same detail goes out and is asked about afresh, and other details keep theirs', () => {
  const people = [person(1)];
  let row = atFloor(waitingFor('signal', '+1', people, waitingFor('email', 'one@new.example', people)));
  row = answerOwedPendingAsk(row, { method: 'email', value: 'one@new.example', people, choice: 'keep', nowMs: 0 });
  assert.deepEqual(owedPendingAsks(row, 1, new Set(people)).map((a) => a.method), ['signal'], 'the number is still asked about');
  const stopped = removeOwedEntries(row, { method: 'email', value: 'one@new.example', people }).row;
  const again = waitingFor('email', 'two@new.example', people, stopped);
  assert.equal(owedRoundOrder(again, 10_000).length, 1, 'the new value is due at once');
  assert.equal(again.people[0].methods.email.asked, undefined);
  assert.equal(again.people[0].methods.email.reached, 'trying', 'and it starts without the old mark');
  assert.ok(owedPendingAsks(atFloor(again), 1, new Set(people)).some((a) => a.value === 'two@new.example'));
});

test('N9 the reader takes a closed set of values only, and still opens a list from before the two members', () => {
  const row = waitingFor('email', 'me@new.example', [person(1)]);
  const read = (extra: Record<string, unknown>) => {
    const copy = JSON.parse(JSON.stringify(row));
    copy.people[0].methods.email = { value: 'me@new.example', at: iso(1_000), ...extra };
    return parseOwedUpdatesRow(copy);
  };
  assert.ok(read({}), 'today\'s stored list');
  assert.ok(read({ reached: 'maybe', asked: { choice: 'remind', again_at: iso(5) } }), 'control');
  for (const bad of [{ reached: 'yes' }, { reached: null }, { asked: 'stop' }, { asked: { choice: 'stop', again_at: iso(5) } }, { asked: { choice: 'keep' } }, { asked: { choice: 'keep', again_at: 'soon' } }, { asked: { choice: 'keep', again_at: iso(5), more: 1 } }, { other: 1 }]) {
    assert.equal(read(bad), null, JSON.stringify(bad));
  }
});

test('N10 a list from before the mark still says maybe after an ordinary write for somebody else', () => {
  const people = [1, 2].map(person);
  const old = waitingFor('email', 'me@new.example', people);
  for (const p of old.people) { delete p.methods.email.reached; p.ever_tried = true; }
  const written = parseOwedUpdatesRow(JSON.parse(JSON.stringify(settleOwedTrying(markOwedTrying(old, people[1], old.people[1].methods), people[1], old.people[1].methods, 'refused'))))!;
  assert.deepEqual(owedPendingAsks(atFloor(written), 0, new Set(people))[0].mayHave, people);
});

test('N11 blocked, removed and forgotten people leave the list after 60 days too, also after Keep trying', async () => {
  const owner = await mintHybridRecipient();
  const people = await mintCrowd(2);
  const ids = people.map((p) => p.fingerprint);
  const kept = answerOwedPendingAsk(atFloor(seed(emptyOwedUpdatesRow(), people)), { method: 'signal', value: 'old-signal', people: ids, choice: 'keep', nowMs: 0 });
  const h = makeHarness(owner, people, kept, { signOnly: true });
  h.setTime(60 * day);
  h.book[0] = rowOf(people[0], true);
  h.setRefusing(ids[1], 5);
  await runOwedRound(owner.fingerprint, h.ports);
  assert.deepEqual(h.state.row.people.map((p) => p.person), [ids[1]], 'the blocked one left, the other one stays');
  assert.equal(h.posts.length, 1, 'and nothing was sent to them');
  assert.equal(removeOwedPeople(kept, [ids[0]]).people.length, 1);
  assert.equal(removeOwedEntries(kept, { method: 'signal', value: 'old-signal' }).row.people.length, 0);
});

test('R10 exact method+value forget leaves another value of the same method in place', () => {
  const a = 'a'.repeat(64);
  let row = mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: 'one', people: [a], at: iso(0) }).row;
  row = mergeOwedSend(row, { method: 'email', value: 'me@example.com', people: [a], at: iso(1) }).row;
  const out = removeOwedEntries(row, { method: 'signal', value: 'one', people: [a] });
  assert.equal(out.row.people.length, 1);
  assert.deepEqual(Object.keys(out.row.people[0].methods), ['email']);
});

test('R11 queue-level backoff doubles and an unanswered try counts for the person only after a round with an acceptance', () => {
  const a = 'a'.repeat(64);
  const row = seed(emptyOwedUpdatesRow(), [{ fingerprint: a } as HybridRecipient]);
  const clear = finishOwedRound(row, { refused: [a], someoneAccepted: false, lastTried: a, now: iso(10_000), random: () => 0 });
  assert.equal(Date.parse(clear.people[0].next_try_at!) - 10_000, 30_000, 'a clear refusal counts for the person even when nobody got through');
  const nobody = finishOwedRound(row, { refused: [a], unanswered: [a], someoneAccepted: false, lastTried: a, now: iso(10_000), random: () => 0 });
  assert.equal(nobody.queue_failures, 1);
  assert.equal(Date.parse(nobody.queue_next_at!) - 10_000, 30_000);
  assert.equal(nobody.people[0].next_try_at, null);
  assert.equal(nobody.people[0].tries, 0);
  const somebody = finishOwedRound(row, { refused: [a], someoneAccepted: true, lastTried: a, now: iso(10_000), random: () => 0 });
  assert.equal(Date.parse(somebody.people[0].next_try_at!) - 10_000, 30_000);
  assert.equal(somebody.people[0].tries, 1);
  assert.equal(somebody.queue_failures, 0);
});

test('R12 full canonical ids only: a prefix cannot be queued as a person', () => {
  assert.equal(canonicalPersonId('abcd1234'), null);
  assert.throws(() => mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: 'x', people: ['abcd1234'], at: iso(0) }));
});


test('R13 the durable four-per-minute budget waits only after four relay posts in the rolling minute', () => {
  let row = emptyOwedUpdatesRow();
  for (const n of [0, 1, 2, 3]) {
    assert.equal(owedQueueBudgetWaitMs(row, 60_000), 0);
    row = recordOwedAttempt(row, iso(60_000 + n));
  }
  assert.ok(owedQueueBudgetWaitMs(row, 60_003) > 0, 'the fifth post waits');
  assert.equal(owedQueueBudgetWaitMs(row, 120_001), 0, 'the first post has aged out');
});

test('R14 a lock during a deposit discards the answer: nothing is written, and the next unlock goes on from the row', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]));
  h.lockDuringNextPost();
  const first = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(first.kind, 'interrupted');
  assert.equal(h.state.row.people.length, 1, 'the late answer neither removes nor marks the person');
  assert.equal(h.state.row.people[0].tries, 0);
  h.setAlive(true);
  const second = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(second.accepted, 1);
  assert.equal(h.state.row.people.length, 0);
});

test('R15 concurrent card-version bumps are serialized: no version is used twice', async () => {
  let version = 7;
  const bump = async () => {
    const current = version;
    await new Promise((r) => setTimeout(r, 5));
    version += 1;
    return { card_version: version, read: current };
  };
  const fp = 'f'.repeat(64);
  const [a, b] = await Promise.all([
    nextCardVersionLocked(fp, { bump }),
    nextCardVersionLocked(fp, { bump }),
  ]);
  assert.notEqual(a.version, b.version);
  assert.deepEqual([a.version, b.version].sort((x, y) => x - y), [8, 9]);
  assert.equal(version, 9);
});

test('R16 two owed messengers compose as one handles map with both keys', () => {
  const a = 'a'.repeat(64);
  let row = mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: '+1', people: [a], at: iso(0) }).row;
  row = mergeOwedSend(row, { method: 'whatsapp', value: '+2', people: [a], at: iso(1) }).row;
  assert.deepEqual(buildOwedDelta(row.people[0].methods), { handles: { signal: '+1', whatsapp: '+2' } });
});


async function scaleAccepted(count: number): Promise<void> {
  const crowd = await mintCrowd(count + 1);
  const owner = crowd[0];
  const people = crowd.slice(1);
  const h = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people), { signOnly: true });
  await pumpHarness(owner.fingerprint, h, Math.ceil(count / 2) + 10);
  assert.equal(h.state.row.people.length, 0);
  assert.equal(h.posts.length, count);
  assert.equal(h.state.row.people.length, 0);
  assert.equal(new Set(h.versions).size, count, `no version used twice across ${count}`);
  assert.deepEqual(h.versions, Array.from({ length: count }, (_, i) => i + 1));
}

test('R17a scale: 25 contacts with every deposit accepted all leave the queue, with no version reused', { timeout: 300_000 }, async () => {
  await scaleAccepted(25);
});

test('R17b scale: 200 contacts with every deposit accepted all leave the queue, with no version reused', { timeout: 300_000 }, async () => {
  await scaleAccepted(200);
});


test('R18 the first 3 and the first 10 refusals do not leave anybody else out; retries survive a reload-shaped round boundary', { timeout: 120_000 }, async () => {
  for (const refusals of [3, 10]) {
    const crowd = await mintCrowd(refusals + 3);
    const owner = crowd[0];
    const people = crowd.slice(1);
    const h = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people), { signOnly: true });
    for (const p of people.slice(0, refusals)) h.setRefusing(p.fingerprint, 1);
    let rounds = 0;
    while (h.state.row.people.length > 0 && rounds < 12) {
      rounds += 1;
      // runOwedRound keeps no in-memory cursor or backoff: every round starts from the durable row, as a reload does.
      // The strict parser must accept the exact JSON shape after every round boundary; nothing needed lives only in memory.
      h.state.row = parseOwedUpdatesRow(JSON.parse(JSON.stringify(h.state.row)))!;
      const waits = [h.state.row.queue_next_at, ...h.state.row.people.map((p) => p.next_try_at)]
        .filter((at): at is string => typeof at === 'string')
        .map((at) => Date.parse(at))
        .filter((at) => at > h.time())
        .sort((a, b) => a - b);
      // A durable wait starts the next round at its time. The rolling-minute budget has no timestamp, so the poll-shaped loop advances one minute for it.
      h.setTime(waits[0] !== undefined ? waits[0] + 1 : h.time() + 60_001);
      await runOwedRound(owner.fingerprint, h.ports);
    }
    assert.equal(h.state.row.people.length, 0, `${refusals} initial refusals: everybody is accepted eventually`);
    assert.equal(rounds > 1, true, 'the retry really happened after the stopped round');
    for (const p of people) assert.ok(h.posts.some((post) => post.recipient === p.fingerprint), 'nobody was left out');
  }
});

test('T03 a reload in the middle goes on from the durable row and leaves nobody out', { timeout: 120_000 }, async () => {
  const crowd = await mintCrowd(6);
  const owner = crowd[0];
  const people = crowd.slice(1);
  const firstTab = makeHarness(owner, people, seed(emptyOwedUpdatesRow(), people), { signOnly: true });
  for (const p of people.slice(0, 3)) firstTab.setRefusing(p.fingerprint, 1);
  const first = await runOwedRound(owner.fingerprint, firstTab.ports);
  assert.equal(first.refused, 3, 'control: the first round really stopped in the middle');
  assert.equal(firstTab.state.row.people.length, 5);
  assert.equal(firstTab.state.row.people.filter((p) => p.ever_tried).length, 3, 'the refusals were durable before the reload');
  assert.ok(firstTab.state.row.queue_next_at, 'the all-refused round wait was durable before the reload');

  // A reload keeps the strict durable JSON only. No cursor, backoff, refusal count or version may live in memory.
  const durable = parseOwedUpdatesRow(JSON.parse(JSON.stringify(firstTab.state.row)))!;
  const reloaded = makeHarness(owner, people, durable, { signOnly: true, initialVersion: firstTab.versions.length });
  reloaded.setTime(Date.parse(durable.queue_next_at!) + 1);
  await pumpHarness(owner.fingerprint, reloaded, 8);
  assert.equal(reloaded.state.row.people.length, 0);
  for (const p of people) assert.ok(reloaded.posts.some((post) => post.recipient === p.fingerprint), `reload left out ${p.fingerprint.slice(0, 8)}`);
  assert.equal(new Set([...firstTab.versions, ...reloaded.versions]).size, firstTab.versions.length + reloaded.versions.length, 'no version was reused across the reload');
});

test('T05 two changes in a row end every selected person on the newer value', async () => {
  const crowd = await mintCrowd(3);
  const [owner, a, b] = crowd;
  const older = seed(emptyOwedUpdatesRow(), [a, b], 'signal', 'older-signal');
  const newer = mergeOwedSend(older, { method: 'signal', value: 'newer-signal', people: [a.fingerprint, b.fingerprint], at: iso(2_000) }).row;
  const h = makeHarness(owner, [a, b], newer, { card: { signal: 'newer-signal' }, signOnly: true });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 2);
  assert.equal(h.posts.length, 2);
  for (const post of h.posts) assert.deepEqual(post.delta, { handles: { signal: 'newer-signal' } });
  assert.equal(h.state.row.people.length, 0);
});

test('T08 a second tab observes the round lock busy and cannot run a concurrent round', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  let held = false;
  h.ports.roundLock = async (fn) => {
    if (held) return { kind: 'busy' as const };
    held = true;
    try { return await fn(); } finally { held = false; }
  };
  const [one, two] = await Promise.all([
    runOwedRound(owner.fingerprint, h.ports),
    runOwedRound(owner.fingerprint, h.ports),
  ]);
  const kinds = [one.kind, two.kind].sort();
  assert.deepEqual(kinds, ['busy', 'done']);
  assert.equal(new Set(h.versions).size, h.versions.length, 'no version used twice');
});

test('T18 two contact rows for one person still produce exactly one retry update', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  h.book.push({ ...rowOf(a), id: 'duplicate-row', fingerprint: a.fingerprint.toUpperCase() } as ContactRecord);
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1);
  assert.equal(h.posts.length, 1, 'the duplicate row did not become a second deposit');
  assert.equal(h.posts[0].recipient, a.fingerprint);
});

test('R19 a missed Signal value and a newer email value are carried in the same retry update', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  let row = seed(emptyOwedUpdatesRow(), [a], 'signal', 'missed-signal');
  row = mergeOwedSend(row, { method: 'email', value: 'new@example.com', people: [a.fingerprint], at: iso(2_000) }).row;
  const h = makeHarness(owner, [a], row, { card: { signal: 'missed-signal', email: 'new@example.com' } });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1);
  assert.equal(h.posts.length, 1);
  assert.deepEqual(h.posts[0].delta, { handles: { signal: 'missed-signal' }, emails: ['new@example.com'] });
});


test('R20 an unreadable row is ignored by the runner: nothing is sent and nothing is written', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]));
  h.ports.readRow = async () => ({ state: 'unreadable' as const });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.kind, 'unreadable');
  assert.equal(h.posts.length, 0);
  assert.equal(h.state.row.people.length, 1, 'the stored row object was not replaced by the round');
});

test('R21 a locked app sends nothing and loses nothing; the next unlocked round goes on from the row', async () => {
  const [owner, a] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]));
  h.setAlive(false);
  const locked = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(locked.kind, 'interrupted');
  assert.equal(h.posts.length, 0);
  assert.equal(h.state.row.people.length, 1);
  assert.equal(h.state.row.people[0].tries, 0);
  h.setAlive(true);
  const unlocked = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(unlocked.accepted, 1);
  assert.equal(h.state.row.people.length, 0);
});


test('R22 a person blocked between two attempts gets nothing; the count leaves with them', async () => {
  const crowd = await mintCrowd(3);
  const [owner, a, b] = crowd;
  const h = makeHarness(owner, [a, b], seed(emptyOwedUpdatesRow(), [a, b]), { signOnly: true });
  h.setRefusing(b.fingerprint, 1);
  const first = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(first.accepted, 1);
  assert.equal(first.refused, 1);
  assert.equal(first.accepted + h.state.row.people.length, 2, 'a+b=n after the first answers');
  assert.equal(h.posts.length, 2);

  h.book[1] = rowOf(b, true);
  const retryAt = h.state.row.people[0].next_try_at;
  assert.ok(retryAt, 'control: the refused person was due to be retried');
  h.setTime(Date.parse(retryAt!) + 1);
  const second = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(second.tried, 0);
  assert.equal(h.posts.length, 2, 'no second deposit reached the blocked person');
  assert.equal(h.state.row.people.length, 0, 'the blocked person leaves the owed count');
});

test('R23 a newer send ends selected people on the newer value; an unselected older-owed person gets neither value', async () => {
  const crowd = await mintCrowd(3);
  const [owner, a, b] = crowd;
  const older = seed(emptyOwedUpdatesRow(), [a, b], 'signal', 'older-signal');
  assert.equal(unselectedOwedCount(older, 'signal', [a.fingerprint]), 1, 'L7 counted the one unselected person before the tap');
  const newer = mergeOwedSend(older, { method: 'signal', value: 'newer-signal', people: [a.fingerprint], at: iso(2_000) }).row;
  assert.equal(newer.people.some((p) => p.person === b.fingerprint), false, 'the unselected older value is dropped before any newer deposit');
  const h = makeHarness(owner, [a, b], newer, { card: { signal: 'newer-signal' }, signOnly: true });
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1);
  assert.equal(h.posts.length, 1);
  assert.equal(h.posts[0].recipient, a.fingerprint);
  assert.deepEqual(h.posts[0].delta, { handles: { signal: 'newer-signal' } });
  assert.equal(h.posts.some((post) => post.recipient === b.fingerprint), false, 'the unselected person got neither the older nor the newer value');
});

test('R24 owed A with card B: Keep sending is pair-bound, card C revokes it, and the standing question names A', async () => {
  const person = 'a'.repeat(64);
  let row = seed(emptyOwedUpdatesRow(), [{ fingerprint: person } as HybridRecipient], 'signal', 'A');
  const owed = row.people[0].methods.signal;
  assert.equal(owedValueAllowed(owed, 'B'), false, 'A does not go out merely because the card shows B');
  row = mergeOwedSend(row, { method: 'email', value: 'control@example.com', people: [person], at: iso(2_000) }).row; // control: other methods are unrelated
  row = keepSendingOwedValue(row, { method: 'signal', owedValue: 'A', cardValue: 'B' });
  assert.equal(owedValueAllowed(row.people[0].methods.signal, 'B'), true, 'the exact A+pair-B answer permits the send');
  assert.equal(owedValueAllowed(row.people[0].methods.signal, 'C'), false, 'a third card value revokes the pair');
  const question = owedPermissionQuestion(row, (method) => method === 'signal' ? 'C' : 'control@example.com');
  assert.deepEqual(question, { method: 'signal', owedValue: 'A', people: 1 });
});



test('Q/K-LIVE only an accepting answer enters the numerator; leaving the row for any other reason leaves n too', () => {
  const a = 'a'.repeat(64);
  const b = 'b'.repeat(64);
  const c = 'c'.repeat(64);
  const row = seed(emptyOwedUpdatesRow(), [{ fingerprint: a } as HybridRecipient, { fingerprint: b } as HybridRecipient, { fingerprint: c } as HybridRecipient], 'signal', '+new');
  const input = {
    row,
    method: 'signal',
    value: '+new',
    people: [a, b, c],
    acceptedPeople: [a],
    waitingPeople: [b, c],
    admittedPeople: new Set([a, b, c]),
  };
  assert.deepEqual(owedLiveCounts(input), { accepted: 1, waiting: 2, total: 3 });

  const bLeft = { ...row, people: row.people.filter((p) => p.person !== b) };
  assert.deepEqual(owedLiveCounts({ ...input, row: bLeft }), { accepted: 1, waiting: 1, total: 2 }, 'planted fault: inferring acceptance merely because b left the row');
  assert.deepEqual(
    owedLiveCounts({ ...input, row: bLeft, acceptedAnswerPeople: [b, 'd'.repeat(64)] }),
    { accepted: 2, waiting: 1, total: 3 },
    'a later accepting answer is the one thing that moves b into the numerator; an answer outside this audience does not',
  );
  assert.deepEqual(
    owedLiveCounts({ ...input, row: emptyOwedUpdatesRow() }),
    { accepted: 1, waiting: 0, total: 1 },
    'stop, forget, give-up, a newer value or an unreadable row never becomes sent-to-3-of-3',
  );

  assert.deepEqual(
    owedLiveCounts({ ...input, admittedPeople: new Set([a, b]) }),
    { accepted: 1, waiting: 1, total: 2 },
    'a blocked or removed person leaves the numerator, the waiting side and n',
  );
  assert.deepEqual(
    owedLiveCounts({ ...input, acceptedPeople: undefined, acceptedAnswerPeople: undefined }),
    { accepted: 0, waiting: 2, total: 2 },
    'no accepted-person list is never the old deposited-minus-waiting guess',
  );
  for (const count of [owedLiveCounts(input), owedLiveCounts({ ...input, row: bLeft }), owedLiveCounts({ ...input, admittedPeople: new Set([a, b]) })]) {
    assert.equal(count.accepted + count.waiting, count.total, 'a+b=n at every moment');
  }
});

test('R25 a value written before the version lock is the value signed inside it; nothing owed any more means no send', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const older = seed(emptyOwedUpdatesRow(), [a], 'signal', 'older-signal');
  const h = makeHarness(owner, [a], older, { card: { signal: 'older-signal' }, signOnly: true });
  h.ports.withVersion = async (fn) => {
    const version = await h.ports.nextVersion();
    // This is the direct Send's ordering: its row write lands first, then it takes the version. The round must sign what the row holds NOW.
    h.card.signal = 'newer-signal';
    h.state.row = mergeOwedSend(h.state.row, { method: 'signal', value: 'newer-signal', people: [a.fingerprint], at: iso(2_000) }).row;
    return fn(version);
  };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1);
  assert.deepEqual(h.posts[0]?.delta, { handles: { signal: 'newer-signal' } }, 'the older value cannot win after the newer send wrote its row');

  const emptying = makeHarness(owner, [a], older, { card: { signal: 'older-signal' }, signOnly: true });
  emptying.ports.withVersion = async (fn) => {
    const version = await emptying.ports.nextVersion();
    emptying.state.row = emptyOwedUpdatesRow();
    return fn(version);
  };
  const second = await runOwedRound(owner.fingerprint, emptying.ports);
  assert.equal(second.tried, 0);
  assert.equal(emptying.posts.length, 0, 'nothing owed any more: no update is sent');
});



test('R31 an encrypt-failed/local composer failure gets personal backoff instead of burning a version every poll', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  h.ports.send = async (change) => {
    h.versions.push(change.version);
    return { deposited: [], skipped: [{ fingerprint: a.fingerprint, reason: 'encrypt-failed' }], failed: [] };
  };
  const first = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(first.tried, 1);
  assert.equal(h.versions.length, 1, 'control: the first real attempt took one version');
  assert.ok(h.state.row.people[0]?.next_try_at, 'the local failure has the person\'s own backoff');
  assert.equal(h.state.row.queue_next_at, null, 'a local failure is not evidence that the relay or queue is down');
  const second = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(second.tried, 0);
  assert.equal(h.versions.length, 1, 'planted fault: ten immediate polls would burn ten versions');

  const throwing = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  throwing.ports.send = async (change) => { throwing.versions.push(change.version); throw new Error('composer exploded'); };
  await runOwedRound(owner.fingerprint, throwing.ports);
  assert.ok(throwing.state.row.people[0]?.next_try_at, 'a throwing composer gets the same personal backoff');
  await runOwedRound(owner.fingerprint, throwing.ports);
  assert.equal(throwing.versions.length, 1, 'the throwing composer is not retried at the next 1.5s poll');
});

test('R4-LOCK-PERMISSION a method added before the version lock is permission-checked from the current row entry', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const initial = seed(emptyOwedUpdatesRow(), [a], 'signal', 'old-signal');
  const h = makeHarness(owner, [a], initial, { signOnly: true });
  const cardReads = new Map<string, number>();
  const cardPort = h.ports.cardValue;
  h.ports.cardValue = async (method) => {
    cardReads.set(method, (cardReads.get(method) ?? 0) + 1);
    return cardPort(method);
  };
  h.ports.withVersion = async (fn) => {
    const version = await h.ports.nextVersion();
    h.state.row = mergeOwedSend(h.state.row, { method: 'email', value: 'added@example.com', people: [a.fingerprint], at: iso(2_000) }).row;
    return fn(version);
  };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.tried, 0);
  assert.equal(h.posts.length, 0, 'planted fault: the old person permission is reused inside the lock and the new email goes out');
  assert.equal(cardReads.get('email'), 1, 'the method that arrived in between is read inside the lock');
  assert.equal(h.state.row.people[0]?.methods.email?.value, 'added@example.com', 'the refused permission does not delete the owed work');

  const allowed = makeHarness(owner, [a], initial, { signOnly: true });
  allowed.ports.withVersion = async (fn) => {
    const version = await allowed.ports.nextVersion();
    allowed.state.row = mergeOwedSend(allowed.state.row, { method: 'email', value: 'old@example.com', people: [a.fingerprint], at: iso(2_000) }).row;
    return fn(version);
  };
  const control = await runOwedRound(owner.fingerprint, allowed.ports);
  assert.equal(control.accepted, 1, 'control: the same added method goes out when the card allows it');
  assert.deepEqual(allowed.posts[0]?.delta, { handles: { signal: 'old-signal' }, emails: ['old@example.com'] });
});

test('R4-LOCAL-FAILURE-ORDER a composer failure after the session changed writes no local-failure outcome', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  h.ports.send = async () => {
    h.setAlive(false);
    throw new Error('composer exploded as the app locked');
  };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.kind, 'interrupted');
  assert.equal(h.state.row.people[0]?.ever_tried, false, 'planted fault: the local-failure row write happens before the same-session check');
  assert.equal(h.state.row.people[0]?.next_try_at, null);
});

test('R4-EARLY-BACKOFF a local failure keeps its backoff when the round then ends interrupted', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  h.ports.send = async () => ({ deposited: [], skipped: [{ fingerprint: a.fingerprint, reason: 'encrypt-failed' }], failed: [] });
  const mutate = h.ports.mutateRow;
  h.ports.mutateRow = async (decide) => {
    const out = await mutate(decide);
    if (h.state.row.people[0]?.ever_tried) h.setAlive(false); // the write that records the failed try landed; the round only now discovers that this session is over
    return out;
  };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.kind, 'interrupted');
  assert.ok(h.state.row.people[0]?.next_try_at, 'planted fault: the early return skips the personal backoff and the next poll retries immediately');
});

test('U/R4-ROUND-BUSY a round through the production lock is busy while the first batch holds it', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  h.ports.roundLock = productionOwedRoundPorts(owner.fingerprint).roundLock;
  let entered = false;
  let release!: () => void;
  const inside = new Promise<void>((resolve) => { release = resolve; });
  const held = withInitialOwedSendLock(owner.fingerprint, async () => {
    entered = true;
    await inside;
  });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(entered, true, 'control: the first batch is holding its lock');
  const busy = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(busy.kind, 'busy', 'planted fault: one side uses another lock name');
  assert.equal(h.posts.length, 0, 'the busy round deposits nothing');
  release();
  await held;
  const done = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(done.kind, 'done');
  assert.equal(done.accepted, 1, 'control: without the first-batch lock the same round deposits');
  assert.equal(h.posts.length, 1);
});

test('V/R32 permission is checked before the book, and each card value is read once per round', async () => {
  const crowd = await mintCrowd(4);
  const [owner, a, b, c] = crowd;
  const initial = seed(emptyOwedUpdatesRow(), [a, b, c], 'signal', 'owed-signal');
  const h = makeHarness(owner, [a, b, c], initial, { card: { signal: 'different-on-card' }, signOnly: true });
  let bookReads = 0;
  let cardReads = 0;
  const bookPort = h.ports.book;
  const cardPort = h.ports.cardValue;
  h.ports.book = async () => { bookReads += 1; return bookPort(); };
  h.ports.cardValue = async (method) => { cardReads += 1; return cardPort(method); };
  const refusedByCard = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(refusedByCard.tried, 0);
  assert.equal(bookReads, 0, 'planted fault: the whole book is opened once per waiting person while the permission question is open');
  assert.equal(cardReads, 1, 'the one method\'s card value is read once for the round, not once per person');

  h.card.signal = 'owed-signal';
  h.state.row.people.forEach((p) => { p.next_try_at = null; });
  const allowed = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(allowed.accepted, 3);
  assert.equal(cardReads, 2, 'the same method is still read only once in the sending round');
  assert.equal(bookReads, 3, 'the gate is fresh for every person really sent to');
});

test('T/R33 a retry answer after Forget writes no outcome line and cannot write the id back', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  const outcomes: string[] = [];
  h.ports.outcome = async (event) => { outcomes.push(`${event.kind}:${event.person.person}`); };
  const sendPort = h.ports.send;
  h.ports.send = async (change, signer, recipient, admit) => {
    h.state.row = emptyOwedUpdatesRow(); // Forget settled while the deposit was under way.
    return sendPort(change, signer, recipient, admit);
  };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.accepted, 1, 'control: the relay answer really was an acceptance');
  assert.deepEqual(outcomes, [], 'planted fault: the late accepting answer writes the forgotten id into history');
  assert.equal(h.state.row.people.length, 0, 'the owed row is not resurrected either');
});

test('U/R34 the first-batch lock is the same exclusion the background round uses', async () => {
  const owner = 'f'.repeat(64);
  let release!: () => void;
  const inside = new Promise<void>((resolve) => { release = resolve; });
  let entered = false;
  const held = withInitialOwedSendLock(owner, async () => {
    entered = true;
    await inside;
    return 'done';
  });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(entered, true, 'control: the first-batch lock body is running');
  // The production round runner reaches withOwedRoundLock through productionOwedRoundPorts; the source pin in
  // owed-static proves the first batch is wired to this helper. Here the helper itself must exclude a second blocking user.
  let secondEntered = false;
  const second = withInitialOwedSendLock(owner, async () => { secondEntered = true; return 'second' });
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(secondEntered, false, 'a concurrent user of the round lock cannot enter while the first batch is depositing/settling');
  release();
  assert.equal(await held, 'done');
  assert.equal(await second, 'second');
});

test('R30 a future queue wait ends the round without sleeping, burning a version or losing the row', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  const before = structuredClone(h.state.row);
  const due = iso(h.time() + 60_000);
  h.state.row = { ...h.state.row, queue_next_at: due };
  let sleeps = 0;
  const sleep = h.ports.sleep;
  h.ports.sleep = async (ms) => { sleeps += 1; await sleep(ms); };
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.kind, 'done');
  assert.equal(report.tried, 0);
  assert.equal(sleeps, 0, 'the wait is not taken inside the round lock');
  assert.equal(h.posts.length, 0);
  assert.equal(h.versions.length, 0);
  assert.equal(h.state.row.queue_next_at, due, 'the durable wait itself is left for the next poll');
  assert.deepEqual(
    { ...h.state.row, queue_next_at: before.queue_next_at ?? null },
    { ...before, queue_next_at: null },
    'the row apart from the due time is unchanged',
  );

  const budgeted = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  budgeted.state.row = { ...budgeted.state.row, attempted_at: [iso(budgeted.time()), iso(budgeted.time()), iso(budgeted.time()), iso(budgeted.time())] };
  let budgetSleeps = 0;
  const budgetSleep = budgeted.ports.sleep;
  budgeted.ports.sleep = async (ms) => { budgetSleeps += 1; await budgetSleep(ms); };
  const budgetReport = await runOwedRound(owner.fingerprint, budgeted.ports);
  assert.equal(budgetReport.kind, 'done');
  assert.equal(budgetReport.tried, 0);
  assert.equal(budgetSleeps, 0, 'the rolling-minute budget is not waited out inside the round lock');
  assert.equal(budgeted.posts.length, 0);
  assert.equal(budgeted.versions.length, 0);
});


test('H-DIRECT a person without a message key is neither queued nor counted in n', () => {
  const ok = 'a'.repeat(64);
  const noPq = 'b'.repeat(64);
  const noClassical = 'c'.repeat(64);
  const blocked = 'd'.repeat(64);
  const resolved = {
    people: [ok, noPq, noClassical, blocked],
    recipients: [
      { fingerprint: ok, publicKeyArmored: 'pub', pqKemPublicKey: 'kem' },
      { fingerprint: noPq, publicKeyArmored: 'pub' },
      { fingerprint: noClassical, publicKeyArmored: '', pqKemPublicKey: 'kem' },
      { fingerprint: blocked, publicKeyArmored: 'pub', pqKemPublicKey: 'kem' },
    ],
  };
  const partitioned = partitionOwedAudience(resolved, (person) => person !== blocked);
  assert.deepEqual(partitioned.people, [ok], 'only the fully keyed admitted person can enter the row or n');
  assert.deepEqual(partitioned.skipped, [
    { fingerprint: noPq, reason: 'no-pq-kem' },
    { fingerprint: noClassical, reason: 'no-public-key' },
    { fingerprint: blocked, reason: 'blocked' },
  ], 'the existing honest skip words still have their reasons');
});

test('R26 a legacy row entry without message keys leaves before a version is taken', async () => {
  const crowd = await mintCrowd(2);
  const [owner, a] = crowd;
  const h = makeHarness(owner, [a], seed(emptyOwedUpdatesRow(), [a]), { signOnly: true });
  delete h.book[0].pq_kem_public_key;
  const report = await runOwedRound(owner.fingerprint, h.ports);
  assert.equal(report.tried, 0);
  assert.equal(h.posts.length, 0);
  assert.equal(h.versions.length, 0, 'no card version is burned for a send that cannot go out');
  assert.equal(h.state.row.people.length, 0, 'the undeliverable legacy entry is not retried forever');
});

test('R27 writer and reader share the 9,000-person cap; 9,001 is refused before a row write', () => {
  assert.equal(OWED_MAX_PEOPLE, 9_000);
  const ids = (n: number) => Array.from({ length: n }, (_, i) => i.toString(16).padStart(64, '0'));
  const at = iso(0);
  const full = mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: '+1', people: ids(OWED_MAX_PEOPLE), at }).row;
  assert.equal(full.people.length, OWED_MAX_PEOPLE);
  assert.deepEqual(parseOwedUpdatesRow(JSON.parse(JSON.stringify(full))), full, 'the shared reader accepts what the shared writer can write');
  assert.throws(() => mergeOwedSend(emptyOwedUpdatesRow(), { method: 'signal', value: '+1', people: ids(OWED_MAX_PEOPLE + 1), at }), /too many people/);
});

test('R28 a clock that stood ahead does not stop the queue; future attempt times do not count against the minute budget', () => {
  const now = 10_000_000;
  for (const kind of ['person', 'queue'] as const) {
    assert.equal(storedRetryTimeDue(iso(now + OWED_MAX_STORED_WAIT_MS[kind] - 1), now, kind), false, 'a legitimate backoff still waits');
    assert.equal(storedRetryTimeDue(iso(now + OWED_MAX_STORED_WAIT_MS[kind] + 1), now, kind), true, 'a farther stored time can only be a corrected clock');
  }
  assert.equal(storedRetryTimeDue(iso(now + 22 * 60 * 60 * 1000), now, 'person'), false, 'a person\'s wait of a day is not due after two hours');
  assert.equal(storedRetryTimeDue(iso(now + 22 * 60 * 60 * 1000), now, 'queue'), true, 'the same time as a shared pause can only be a corrected clock');
  const row = { ...emptyOwedUpdatesRow(), attempted_at: [iso(now + 24 * 60 * 60 * 1000), iso(now - 1)] };
  assert.equal(owedQueueBudgetWaitMs(row, now) < 60_000, true, 'the future attempt is ignored rather than blocking for a day');
});


test('R29 a replacement value starts its own waiting time', () => {
  const person = 'a'.repeat(64);
  const start = 1_000;
  const oldRow = seed(emptyOwedUpdatesRow(), [{ fingerprint: person } as HybridRecipient], 'signal', 'old', start);
  const day13 = start + 13 * day;
  const newer = mergeOwedSend(oldRow, { method: 'signal', value: 'new', people: [person], at: iso(day13) }).row;
  const held = newer.people[0];
  assert.equal(held.methods.signal.value, 'new');
  assert.equal(held.first_at, iso(day13), 'the replacement starts its own person waiting time');
  assert.equal(held.counted_refusals, 0);
  assert.equal(held.next_try_at, null);
});
