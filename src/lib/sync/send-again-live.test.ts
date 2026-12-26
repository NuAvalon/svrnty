// src/lib/sync/send-again-live.test.ts
// Before EVERY letter that goes once more the book, the identity and the session are asked again; and the poll's seam for a restored phone's request.
// Run: npx tsx --test src/lib/sync/send-again-live.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { SendAgainPorts } from '@/lib/messaging/send-again';
import { NoteSendError, type SendNoteToPeerArgs } from '@/lib/messaging/transport';
import type { NoteRecord, NoteWireV0 } from '@/lib/messaging/types';
import { buildNoteSeam, type NoteSeamDeps } from './live-book-poll';
import { queueSendAgain, sendOneAgain, type SendOneReads } from './send-again-live';

type Id = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
const idOf = (a: Awaited<ReturnType<typeof mintHeadlessAgent>>) => a.introduction.card.identity as unknown as Id;
const OWNER = { fingerprint: 'ab'.repeat(32), publicKeyArmored: 'pub', privateKeyArmored: 'priv', passphrase: 'pw', kemPublicKey: 'k', sigPublicKey: 's' };
const NOTE = { note_id: 'n1', thread_id: 't1', direction: 'outbound', body: 'text', participant_kind: 'human' } as NoteRecord;
let peer: Id, other: Id;
before(async () => { peer = idOf(await mintHeadlessAgent({ throwaway: true })); other = idOf(await mintHeadlessAgent({ throwaway: true })); });

function reads(over: Partial<SendOneReads> = {}) {
  const sent: SendNoteToPeerArgs[] = [];
  const io: SendOneReads = {
    book: async () => [{ ...peer }], contact: async () => ({ ...peer }),
    key: (async () => ({ privateKey: 'priv', passphrase: 'pw' })) as never, ownRatchet: (async () => ({})) as never,
    send: (async (a: SendNoteToPeerArgs) => { sent.push(a); return { note_id: 'n1', thread_id: 't1', deposited: true }; }) as never,
    ...over,
  };
  return { sent, io, go: () => sendOneAgain(OWNER, NOTE, peer.fingerprint, undefined, io) };
}

test('L1 the row itself goes, sealed for the keys in the book, with the book\'s own gate', async () => {
  const x = reads();
  assert.equal(await x.go(), 'taken');
  const [a] = x.sent;
  assert.equal(a.again, NOTE);
  assert.deepEqual([a.peerFingerprint, a.peerPublicKeyArmored, a.peerPqKemPublicKey], [peer.fingerprint, peer.public_key, peer.pq_kem_public_key]);
  assert.ok(a.ownerRatchet && a.peerRatchet);
  assert.equal(a.admit(peer.fingerprint), true);
  assert.equal(a.admit(other.fingerprint), false);
});

test('L2 blocked, removed, another identity under the name, or locked: nothing is sent and the round stops', async () => {
  for (const [why, over] of Object.entries({
    blocked: { book: async () => [{ ...peer, blocked: true }] },
    'blocked in one of two rows': { book: async () => [{ ...peer }, { ...peer, blocked: true }] },
    removed: { book: async () => [] },
    'no row to read': { contact: async () => null },
    'other keys under this id': { contact: async () => ({ ...other, fingerprint: peer.fingerprint }) },
    locked: { key: (async () => null) as never },
    'no chat keys of our own': { ownRatchet: (async () => null) as never },
  } satisfies Record<string, Partial<SendOneReads>>)) {
    const x = reads(over);
    assert.equal(await x.go(), 'stop', why);
    assert.equal(x.sent.length, 0, why);
  }
});

test('L3 the relay\'s answer: refused, unclear, and a fault before the POST', async () => {
  assert.equal(await reads({ send: (async () => ({ deposited: false, refusedStatus: 429 })) as never }).go(), 'refused');
  const fails = (kind: 'unconfirmed' | 'not-sent' | 'blocked') => reads({ send: (async () => { throw new NoteSendError(kind, new Error('x'), { note_id: 'n1', thread_id: 't1' }); }) as never }).go();
  assert.equal(await fails('unconfirmed'), 'unclear');
  assert.equal(await fails('not-sent'), 'stop');
  assert.equal(await fails('blocked'), 'stop');
});

test('L4 one round at a time in this tab, and a second request for the same person while one runs or waits is dropped', async () => {
  const log: string[] = [];
  const ports = (who: string): SendAgainPorts => ({
    now: () => Date.parse('2026-12-26T12:00:00.000Z'), pause: async () => {},
    getNote: async (id) => { log.push(`${who} start`); await new Promise((r) => setTimeout(r, 15)); log.push(`${who} end`); return { ...NOTE, note_id: id, to_fingerprints: [], sent_at: '' } as NoteRecord; },
    update: async () => true, send: async () => 'taken',
  });
  const p1 = 'c1'.repeat(32), p2 = 'c2'.repeat(32);
  await Promise.all([queueSendAgain(OWNER, p1, ['a'], ports('one')), queueSendAgain(OWNER, p2, ['a'], ports('two')), queueSendAgain(OWNER, p1, ['a'], ports('again'))]);
  assert.deepEqual(log, ['one start', 'one end', 'two start', 'two end']);
});

const WIRE = { type: NOTE_WIRE_TYPE, note_id: 'r1', thread_id: 't', from_fingerprint: 'cd'.repeat(32), sent_at: '2026-12-26T12:00:00.000Z', body: 'b', participant_kind: 'human', missing: ['a'] } as NoteWireV0;
type Port = { accepted: (id: string, m: unknown) => void; passed: () => void; raiseFloor: (fp: string, t: string) => Promise<boolean> };
function seam(act: (p: Port, onDrop: (r: string) => void) => void | Promise<void>, sendAgain: NoteSeamDeps['sendAgain']) {
  const receipts: unknown[] = [];
  const accept = (async (a: { resendRequest: Port; onDrop: (r: string) => void }) => { await act(a.resendRequest, a.onDrop); return null; }) as never;
  const s = buildNoteSeam(OWNER, { openOwner: () => OWNER.fingerprint, accept, getBook: async () => [], receiptAllowed: async () => true, sendAgain } as NoteSeamDeps, undefined, async (w) => { receipts.push(w); });
  return { s, receipts };
}

test('L5 the poll: an accepted request starts the sending with the VERIFIED id and is not waited for; a passed one starts nothing; neither gets a receipt', async () => {
  const calls: unknown[][] = [];
  const a = seam((p) => p.accepted('ef'.repeat(32), WIRE.missing), (...x) => { calls.push(x); });
  assert.deepEqual(await a.s.accept(WIRE), { resendRequest: true });
  assert.deepEqual(calls, [['ef'.repeat(32), ['a']]] as unknown[][]);
  const b = seam((p) => p.passed(), (...x) => { calls.push(x); });
  assert.deepEqual(await b.s.accept(WIRE), { resendRequest: true });
  const c = seam((p) => p.accepted('ef'.repeat(32), []), () => { throw new Error('x'); });
  assert.deepEqual(await c.s.accept(WIRE), { resendRequest: true }, 'a fault in the sending never fails the poll');
  const d = seam((_p, drop) => drop('not-in-book'), (...x) => { calls.push(x); });
  assert.deepEqual(await d.s.accept(WIRE), { dropped: 'not-in-book', fp: WIRE.from_fingerprint });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.length, 1);
  assert.deepEqual([a.receipts, b.receipts, c.receipts, d.receipts], [[], [], [], []]);
});

test('L6 STATIC: the floor of a request is awaited in the live seam (no catch around it), and the consumer files a request as no lost message', () => {
  const src = (f: string) => readFileSync(new URL(f, import.meta.url), 'utf8');
  assert.match(src('./live-book-poll.ts'), /raiseFloor: async \(fp, signedSentAt\) => \{\s*const \{ raiseAdoptFloor \} = await import\('@\/lib\/messaging\/adopt-floor-store'\);\s*return raiseAdoptFloor\(fp, signedSentAt\);\s*\},/);
  assert.match(src('./consume-mailbox.ts'), /if \(accepted && 'resendRequest' in accepted\) return \{ kind: 'terminal', cls: \{ benign: 'resend-request' \} \};/);
});
