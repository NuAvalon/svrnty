// src/lib/sync/consume-mailbox-v2.test.ts
// 2B-4b-2a: the CONSUME side of the v2 mailbox. deps.v2 carries the v2 id, both signers and the gate's verdict per blob; consume never imports the transport.
// POLICY verdict => acked, counted, NO row (benign 'gate-refused'), except 'epoch-window' (counted, NOT acked). FAULT => never acked, retried.
// Run: npx tsx --test src/lib/sync/consume-mailbox-v2.test.ts

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readKey } from 'openpgp';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { consumeInboundContactUpdates, HELD_UNKNOWN_MAX, heldUnknownOverflow, envelopeDedupeKey, type ConsumeDeps, type ConsumeV2, type ConsumeV2Verdict, type DeadLetterSink, type NoteResponseSeam } from './consume-mailbox';
import { createAttributionBook, type AttributionBook } from './attribution-book';
import type { DeadLetterRow } from './dead-letter';

let OWNER: { fingerprint: string; publicKeyArmored: string; privateKeyArmored: string; passphrase: string };
before(async () => {
  const passphrase = 'pw-v2';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'v2', email: 'v2@x.test' }],
    passphrase,
    format: 'armored',
  });
  OWNER = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});

const REPO = join(__dirname, '..', '..', '..');
const NOW = '2026-10-30T12:00:00.000Z';
const V2ID = 'mbx2_test_id';
const HYBRID = JSON.stringify({ v: 1, alg: 'X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM', mailbox_fp: 'ab'.repeat(32), epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' });
const POLICY_REASONS = ['not-hybrid', 'not-opened', 'no-frame', 'short-frame', 'bad-version', 'bad-epoch', 'unknown-pass', 'no-match', 'duplicate'];
const FAULT_CAUSES = ['book', 'dedupe', 'opener', 'gate', 'clock'] as const;

type Ev = { t: 'record'; id: string; row: DeadLetterRow } | { t: 'clear'; id: string } | { t: 'ack'; ids: string[]; mailbox: string; header: string | null } | { t: 'settle'; blob: string };
interface PollCall { url: string; header: string | null }

/** A relay + a sink sharing ONE ordered event log. Records which mailbox and which header each request used. */
function world(envs: Array<{ envelope_id: string; blob: string }>) {
  const events: Ev[] = [];
  const polls: PollCall[] = [];
  const hdr = (init?: RequestInit): string | null => {
    const h = (init?.headers ?? {}) as Record<string, string>;
    return h['x-owner-auth-v2'] ?? null;
  };
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/queue')) {
      polls.push({ url: String(url), header: hdr(init) });
      return new Response(JSON.stringify(envs), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (String(url).includes('/ack')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as { envelope_ids: string[]; mailbox_id: string };
      events.push({ t: 'ack', ids: body.envelope_ids, mailbox: body.mailbox_id, header: hdr(init) });
      return new Response(JSON.stringify({ deleted: body.envelope_ids.length }), { status: 200 });
    }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const sink: DeadLetterSink = {
    record: async (row) => {
      events.push({ t: 'record', id: row.envelope_id, row });
      return row;
    },
    clear: async (id) => {
      events.push({ t: 'clear', id });
    },
  };
  return { events, polls, fetchImpl, sink };
}
const acked = (events: Ev[]) => events.flatMap((e) => (e.t === 'ack' ? e.ids : []));
const recorded = (events: Ev[]) => events.flatMap((e) => (e.t === 'record' ? [e.row] : []));

const NOBOOK: AttributionBook = { note: () => {}, settle: () => [] };
/** The gate's verdict per blob, as the transport's session would answer; it counts policy drops on EVERY call, like the real session does. */
function fakeV2(verdict: (blob: string) => ConsumeV2Verdict | null, book: AttributionBook = NOBOOK) {
  const calls: string[] = [];
  let counts: Record<string, number> = {};
  const v2: ConsumeV2 = {
    mailboxId: V2ID,
    signPoll: async () => ({ 'x-owner-auth-v2': 'poll-hdr' }),
    signAck: async (ids) => ({ 'x-owner-auth-v2': `ack-hdr:${ids.length}` }),
    verdictOf: (blob) => {
      calls.push(blob);
      const v = verdict(blob);
      if (v?.kind === 'policy') counts[v.reason] = (counts[v.reason] ?? 0) + 1;
      return v;
    },
    takeCounts: () => {
      const out = counts;
      counts = {};
      return out;
    },
    attribution: book,
  };
  return { v2, calls };
}

// v1 signing would THROW with this key: a v2 cycle that touched the v1 signers would reject.
const POISONED = () => ({ ...OWNER, privateKeyArmored: 'not a key' });
function deps(over: Partial<ConsumeDeps>): ConsumeDeps {
  return { owner: POISONED(), decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', now: () => NOW, ...over };
}
const okNote = (id: string) => ({ note_id: id, thread_id: 't1', from_fingerprint: 'AB'.repeat(20) });
/** A note seam that ACCEPTS exactly the listed blobs (the gate accepted them) and answers null for every other blob. */
const acceptsNotes = (blobs: string[]): NoteResponseSeam => ({
  verify: async (blob) => (blobs.includes(blob) ? ({ type: NOTE_WIRE_TYPE, note_id: `n-${blob}`, thread_id: 't1', from_fingerprint: 'CLAIMED', sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null),
  accept: async (w) => okNote(w.note_id) as never,
});
const E = (id: string, blob: string = id) => ({ envelope_id: id, blob });
const policy = (reason: string): ConsumeV2Verdict => ({ kind: 'policy', reason });
const fault = (cause: (typeof FAULT_CAUSES)[number]): ConsumeV2Verdict => ({ kind: 'fault', cause });
// verdictOf: { kind: 'accepted' } = the gate CLEARED the blob; null = UNSEEN (the gate never decided it). A blob a seam accepts must carry 'accepted' (2a-1).
const accepted: ConsumeV2Verdict = { kind: 'accepted' };

test('V2-1 the v2 seam is used end to end: the poll hits the v2 mailbox with the v2 header, the ack posts the v2 ack header per 20-id chunk; the v1 signers are never touched (a poisoned v1 key would reject); without deps.v2 the v1 mailbox is used (control)', async () => {
  const envs = Array.from({ length: 25 }, (_, i) => E(`p${i}`));
  const w = world(envs);
  const f = fakeV2(() => policy('unknown-pass'));
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.equal(w.polls.length, 2);
  for (const p of w.polls) {
    assert.match(p.url, new RegExp(`mailbox_id=${V2ID}&after=$`), 'polled the v2 mailbox');
    assert.equal(p.header, 'poll-hdr', 'with the v2 poll header');
  }
  const acks = w.events.filter((e): e is Extract<Ev, { t: 'ack' }> => e.t === 'ack');
  assert.deepEqual(acks.map((a) => a.ids.length), [20, 5]);
  assert.deepEqual(acks.map((a) => [a.mailbox, a.header]), [[V2ID, 'ack-hdr:20'], [V2ID, 'ack-hdr:5']], 'each chunk acked on the v2 mailbox with a header signed for exactly its ids');
  assert.equal(s.acked, 25);
  // control: no deps.v2 => the v1 id and the v1 signers (a real owner key signs; the v2 header is absent)
  const w1 = world([]);
  await consumeInboundContactUpdates(deps({ owner: OWNER, fetchImpl: w1.fetchImpl }));
  assert.equal(w1.polls.length, 1);
  assert.doesNotMatch(w1.polls[0].url, new RegExp(V2ID), 'v1 polls the v1 mailbox');
  assert.equal(w1.polls[0].header, null, 'and carries no v2 header');
});

test('V2-2 POLICY: every policy reason is acked, counted by reason, writes NO row, counts as nothing lost; verdictOf is called exactly ONCE per blob', async () => {
  const envs = POLICY_REASONS.map((r) => E(`id-${r}`, `blob-${r}`));
  const w = world(envs);
  const f = fakeV2((b) => policy(b.slice('blob-'.length)));
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.deepEqual([...acked(w.events)].sort(), envs.map((e) => e.envelope_id).sort(), 'every policy drop is acked');
  assert.equal(recorded(w.events).length, 0, 'and none writes a dead-letter row');
  assert.deepEqual(s.gateRefused, Object.fromEntries(POLICY_REASONS.map((r) => [r, 1])), 'counted by reason, numbers only');
  assert.equal(s.deadLettered, 0);
  assert.deepEqual(s.lost, {});
  assert.deepEqual([...f.calls].sort(), envs.map((e) => e.blob).sort(), 'one verdictOf call per blob, not two');
});

test('V2-3 (A2) the verdict is read BEFORE every path that would write a row: for a refused blob and each seam alone (decrypt only, note, receipt, lens, a present joiner) the sink records NOTHING and the id is acked', async () => {
  const nullVerify = { verify: async () => null, accept: async () => null } as never;
  const seams: Array<[string, Partial<ConsumeDeps>]> = [
    ['decrypt only', {}],
    ['note seam answers null', { note: nullVerify }],
    ['receipt seam answers null', { receipt: nullVerify }],
    ['lens seam answers null', { lens: nullVerify }],
    ['a joiner seam is present and answers null', { joiner: nullVerify }],
  ];
  for (const [name, over] of seams) {
    const w = world([E('r1', 'refused-blob')]);
    const f = fakeV2(() => policy('unknown-pass'));
    const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, ...over }));
    assert.equal(recorded(w.events).length, 0, `${name}: no row for a gate-refused blob`);
    assert.deepEqual(acked(w.events), ['r1'], `${name}: acked`);
    assert.deepEqual(s.gateRefused, { 'unknown-pass': 1 }, name);
    assert.equal(s.deadLettered, 0, name);
  }
});

test('V2-4 a missing hybrid secret on v2 is a LOCAL fault: no verdict is asked, NOT acked, NO row of any kind, NOT held (the v1 \'missing-key\' record stays v1-only), counted as a fault; once the secret is back the verdict decides normally (accepted, or refused with no row)', async () => {
  const w = world([E('h1', HYBRID)]);
  const f = fakeV2(() => {
    throw new Error('verdictOf must not be asked for a blob this device cannot open yet');
  });
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, hybridSecretMissing: true }));
  assert.equal(f.calls.length, 0, 'the verdict was not asked');
  assert.deepEqual(acked(w.events), [], 'not acked: it waits on the relay');
  assert.equal(recorded(w.events).length, 0, 'NO row of any kind: a blocked sender leaves nothing on this device');
  assert.equal(s.held, 0, 'not the v1 "held" state (that path writes the missing-key record)');
  assert.deepEqual(s.gateFaults, { 'secret-missing': 1 }, 'a count at most');
  // the secret is back: the verdict decides, a refusal still writes no row
  const w2 = world([E('h1', HYBRID)]);
  const f2 = fakeV2(() => policy('no-match'));
  const s2 = await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink, hybridSecretMissing: false }));
  assert.deepEqual(acked(w2.events), ['h1']);
  assert.equal(recorded(w2.events).length, 0);
  assert.deepEqual(s2.gateRefused, { 'no-match': 1 });
  // ... and an accepted one is stored
  const w3 = world([E('h1', HYBRID)]);
  const f3 = fakeV2(() => accepted);
  const s3 = await consumeInboundContactUpdates(deps({ v2: f3.v2, fetchImpl: w3.fetchImpl, deadLetter: w3.sink, hybridSecretMissing: false, note: acceptsNotes([HYBRID]) }));
  assert.equal(s3.notes, 1);
  // control: the SAME situation on v1 keeps its record path (held), so the v2 rule is a deliberate difference, not a regression
  const w4 = world([E('h1', HYBRID)]);
  const s4 = await consumeInboundContactUpdates(deps({ owner: OWNER, fetchImpl: w4.fetchImpl, deadLetter: w4.sink, hybridSecretMissing: true }));
  assert.equal(s4.held, 1, 'v1: held, as before');
});

test('V2-5 epoch-window is COUNTED and NOT acked: no row; polled > acked (never "caught up"); once the verdict clears the SAME envelope is accepted; a stale one is never acked by consume', async () => {
  const w = world([E('ew', 'late-blob')]);
  const f = fakeV2(() => policy('epoch-window'));
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.deepEqual(acked(w.events), [], 'not acked: the relay keeps it until its own TTL');
  assert.equal(recorded(w.events).length, 0, 'no row');
  assert.deepEqual(s.gateRefused, { 'epoch-window': 1 }, 'counted once for this poll');
  assert.equal(s.polled, 1);
  assert.equal(s.acked, 0, 'polled > acked: the poll status stays "checked-waiting", never "Caught up"');
  // the receiver's clock is corrected: the verdict is null (accepted) and the note seam accepts it
  const w2 = world([E('ew', 'late-blob')]);
  const f2 = fakeV2(() => accepted);
  const s2 = await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink, note: acceptsNotes(['late-blob']) }));
  assert.equal(s2.notes, 1);
  assert.deepEqual(acked(w2.events), ['ew'], 'the SAME envelope is accepted and acked once the window admits it');
});

test('V2-6 a FAULT (book, dedupe, clock, opener, gate) is never acked, writes no row, is counted as a fault (not a refusal); R-a: a thrower BETWEEN two good envelopes skips only itself, both good are accepted AND acked in the same cycle', async () => {
  for (const cause of FAULT_CAUSES) {
    const w = world([E('f1', 'fault-blob')]);
    const f = fakeV2(() => fault(cause));
    const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
    assert.deepEqual(acked(w.events), [], `${cause}: not acked`);
    assert.equal(recorded(w.events).length, 0, `${cause}: no row`);
    assert.deepEqual(s.gateFaults, { [cause]: 1 }, `${cause}: counted as a fault`);
    assert.deepEqual(s.gateRefused ?? {}, {}, `${cause}: not a refusal`);
  }
  const w = world([E('g1', 'good-1'), E('bad', 'thrower'), E('g2', 'good-2')]);
  const f = fakeV2((b) => (b === 'thrower' ? fault('opener') : accepted));
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['good-1', 'good-2']) }));
  assert.equal(s.notes, 2, 'both good envelopes accepted in the same cycle');
  assert.deepEqual([...acked(w.events)].sort(), ['g1', 'g2'], 'and acked; the thrower stays on the relay');
});

test('V2-7 (A3) the ack list is built ONLY from accepted envelopes and policy drops: over a mixed batch bigger than one chunk, the acked ids equal accept U policy EXACTLY (set equality, no duplicates); epoch-window and every fault kind are never in it', async () => {
  const accList = Array.from({ length: 26 }, (_, i) => E(`a${i}`, `acc-${i}`));
  const pol = POLICY_REASONS.map((r) => E(`p-${r}`, `pol-${r}`));
  const ew = [E('ew1', 'ew-1'), E('ew2', 'ew-2'), E('ew3', 'ew-3')];
  const flt = FAULT_CAUSES.flatMap((c) => [E(`f-${c}-1`, `flt-${c}-1`), E(`f-${c}-2`, `flt-${c}-2`)]);
  const all = [...flt, ...ew, ...accList, ...pol];
  const w = world(all);
  const f = fakeV2((b) => {
    if (b.startsWith('pol-')) return policy(b.slice(4));
    if (b.startsWith('ew-')) return policy('epoch-window');
    if (b.startsWith('flt-')) return fault(b.split('-')[1] as (typeof FAULT_CAUSES)[number]);
    return accepted;
  });
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(accList.map((a) => a.blob)) }));
  const got = acked(w.events);
  assert.equal(got.length, new Set(got).size, 'no id acked twice');
  assert.deepEqual(new Set(got), new Set([...accList, ...pol].map((e) => e.envelope_id)), 'acked == accept U policy, exactly');
  assert.equal(s.notes, 26);
  assert.equal(recorded(w.events).length, 0, 'no row for anything in the batch');
  assert.equal(s.gateRefused!['epoch-window'], 3);
  assert.deepEqual(s.gateFaults, Object.fromEntries(FAULT_CAUSES.map((c) => [c, 2])));
});

test('V2-8 (R-b, R-c) K=3: a single opener-thrower beside good envelopes is not acked in cycles 1 and 2 and is DROPPED in cycle 3 as policy \'undecodable\' (ack, no row, counted), good ones accepted every cycle; an ALL-throw cycle counts nothing; book, dedupe and clock faults never reach K', async () => {
  const book = createAttributionBook();
  const run = async (envs: Array<{ envelope_id: string; blob: string }>, verdict: (b: string) => ConsumeV2Verdict | null) => {
    const w = world(envs);
    const f = fakeV2(verdict, book);
    const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(envs.filter((e) => e.blob.startsWith('good')).map((e) => e.blob)) }));
    return { s, w };
  };
  const vOpener = (b: string) => (b === 'thrower' ? fault('opener') : accepted);
  for (const cycle of [1, 2]) {
    const { s, w } = await run([E('t', 'thrower'), E(`g${cycle}`, `good-${cycle}`)], vOpener);
    assert.deepEqual(acked(w.events), [`g${cycle}`], `cycle ${cycle}: only the good one is acked`);
    assert.equal(s.notes, 1);
  }
  const third = await run([E('t', 'thrower'), E('g3', 'good-3')], vOpener);
  assert.deepEqual([...acked(third.w.events)].sort(), ['g3', 't'], 'cycle 3: dropped in THAT cycle');
  assert.equal(recorded(third.w.events).length, 0, 'no row');
  assert.equal(third.s.gateRefused!['undecodable'], 1, 'counted as undecodable');
  // an ALL-throw cycle proves nothing about the opener: nothing is counted, then healthy cycles count from zero
  const book2 = createAttributionBook();
  const run2 = async (envs: Array<{ envelope_id: string; blob: string }>) => {
    const w = world(envs);
    const f = fakeV2(vOpener, book2);
    await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(envs.filter((e) => e.blob.startsWith('good')).map((e) => e.blob)) }));
    return acked(w.events);
  };
  for (let i = 0; i < 6; i++) assert.deepEqual(await run2([E('t', 'thrower')]), [], `all-throw cycle ${i + 1}: nothing counted, nothing acked`);
  assert.deepEqual(await run2([E('t', 'thrower'), E('h1', 'good-h1')]), ['h1'], 'healthy 1');
  assert.deepEqual(await run2([E('t', 'thrower'), E('h2', 'good-h2')]), ['h2'], 'healthy 2');
  assert.deepEqual([...(await run2([E('t', 'thrower'), E('h3', 'good-h3')]))].sort(), ['h3', 't'], 'healthy 3: dropped, none of the six all-throw cycles counted');
  // the faults of OUR side are never attributed to the envelope, however long they last
  for (const cause of ['book', 'dedupe', 'clock'] as const) {
    const bk = createAttributionBook();
    for (let i = 0; i < 10; i++) {
      const w = world([E('t', 'thrower'), E(`ok${i}`, `good-${i}`)]);
      const f = fakeV2((b) => (b === 'thrower' ? fault(cause) : accepted), bk);
      await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes([`good-${i}`]) }));
      assert.equal(acked(w.events).includes('t'), false, `${cause}: still on the relay after ${i + 1} cycles`);
    }
  }
});

test('V2-8b a cycle whose only other envelope is not even a PACKAGE (\'not-hybrid\') proves nothing about the opener: throwers beside it are not counted; real healthy cycles then count from zero', async () => {
  const book = createAttributionBook();
  const verdict = (b: string): ConsumeV2Verdict | null => (b === 'thrower' ? fault('opener') : b === 'junk' ? policy('not-hybrid') : accepted);
  const run = async (envs: Array<{ envelope_id: string; blob: string }>) => {
    const w = world(envs);
    const f = fakeV2(verdict, book);
    await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(envs.filter((e) => e.blob.startsWith('good')).map((e) => e.blob)) }));
    return acked(w.events);
  };
  for (let i = 0; i < 6; i++) assert.deepEqual(await run([E('t', 'thrower'), E('j', 'junk')]), ['j'], `junk-only cycle ${i + 1}: the thrower is not counted and stays`);
  assert.deepEqual(await run([E('t', 'thrower'), E('h1', 'good-1')]), ['h1'], 'healthy 1');
  assert.deepEqual(await run([E('t', 'thrower'), E('h2', 'good-2')]), ['h2'], 'healthy 2');
  assert.deepEqual([...(await run([E('t', 'thrower'), E('h3', 'good-3')]))].sort(), ['h3', 't'], 'healthy 3: dropped');
});

// verdictOf: null = UNSEEN (the gate never decided this blob); { kind: 'accepted' } = the gate cleared it (a live, unblocked pass holder).
const rowsOf = (w: ReturnType<typeof world>) => recorded(w.events);

test('V2-9a an UNSEEN package blob (decrypt died before the gate) writes NO row, is not acked, is not attributed to the envelope, and does NOT make the cycle healthy: three cycles beside an opener-thrower never drop it', async () => {
  const noted: string[] = [];
  const spy: AttributionBook = { note: (id) => void noted.push(id), settle: () => [] };
  const w = world([E('u1', HYBRID)]);
  const f = fakeV2(() => null, spy);
  const dies = async () => {
    throw new Error('decrypt died before the gate');
  };
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, decrypt: dies }));
  assert.equal(rowsOf(w).length, 0, 'no row for a blob the gate never cleared (it may be a blocked sender\'s)');
  assert.deepEqual(acked(w.events), [], 'not acked: it waits on the relay');
  assert.deepEqual(noted, [], 'not attributed to the envelope: it is a local fault');
  assert.deepEqual(s.gateFaults, { unseen: 1 });
  assert.deepEqual(s.gateRefused ?? {}, {});
  // R-b: nothing opened, so the cycle proves nothing about the opener: a real thrower beside it is never dropped
  const book = createAttributionBook();
  for (let i = 0; i < 4; i++) {
    const w2 = world([E('t', 'thrower'), E('u', HYBRID)]);
    const f2 = fakeV2((b) => (b === 'thrower' ? fault('opener') : null), book);
    await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink, decrypt: dies }));
    assert.equal(acked(w2.events).includes('t'), false, `cycle ${i + 1}: the thrower is not counted, so it stays on the relay`);
    assert.equal(rowsOf(w2).length, 0);
  }
});

test('V2-9b an UNSEEN blob that is not even a package is acked as not-hybrid, counted, with no row, and does not make the cycle healthy', async () => {
  const w = world([E('n1', 'not-a-package')]);
  const f = fakeV2(() => null);
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.deepEqual(acked(w.events), ['n1']);
  assert.equal(rowsOf(w).length, 0);
  assert.deepEqual(s.gateRefused, { 'not-hybrid': 1 }, 'consume counts it itself: the session never saw it');
  const book = createAttributionBook();
  for (let i = 0; i < 4; i++) {
    const w2 = world([E('t', 'thrower'), E('n', 'not-a-package')]);
    const f2 = fakeV2((b) => (b === 'thrower' ? fault('opener') : null), book);
    await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink }));
    assert.equal(acked(w2.events).includes('t'), false, `cycle ${i + 1}: not-a-package proves nothing about the opener`);
  }
});

test('V2-9c CONTROL: a body the gate ACCEPTED that still fails to parse keeps its v1 row (a live, unblocked pass holder), and that cycle IS healthy: a thrower beside it is dropped on its third', async () => {
  const w = world([E('a1', 'accepted-junk')]);
  const f = fakeV2(() => accepted);
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.equal(rowsOf(w).length, 1, 'the existing loss row');
  assert.deepEqual(acked(w.events), ['a1']);
  assert.equal(s.deadLettered, 1);
  const book = createAttributionBook();
  const results: string[][] = [];
  for (let i = 0; i < 3; i++) {
    const w2 = world([E('t', 'thrower'), E('a', 'accepted-junk')]);
    const f2 = fakeV2((b) => (b === 'thrower' ? fault('opener') : accepted), book);
    await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink }));
    results.push(acked(w2.events).filter((x) => x === 't'));
  }
  assert.deepEqual(results, [[], [], ['t']], 'healthy cycles count: dropped on the third');
});

// ---- 2a-1, the SUCCESS side (G-INV): on v2 nothing is applied unless the gate ACCEPTED the blob; one verdict read per call; the joiner seam never runs ----
const FPX = 'AB'.repeat(20);
const spyNote = (blob: string) => {
  const c = { verify: 0, accept: 0 };
  const seam: NoteResponseSeam = {
    verify: async (b) => {
      c.verify++;
      return b === blob ? ({ type: NOTE_WIRE_TYPE, note_id: `n-${blob}`, thread_id: 't1', from_fingerprint: 'CLAIMED', sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null;
    },
    accept: async (w) => {
      c.accept++;
      return okNote(w.note_id) as never;
    },
  };
  return { seam, c };
};
const spyReceipt = (blob: string) => {
  const c = { verify: 0, accept: 0 };
  const seam = {
    verify: async (b: string) => {
      c.verify++;
      return b === blob ? ({ code: 'delivered' } as never) : null;
    },
    accept: async () => {
      c.accept++;
      return { note_id: 'n1', thread_id: 't1', from_fingerprint: FPX } as never;
    },
  };
  return { seam: seam as never, c };
};
const spyLens = (blob: string) => {
  const c = { verify: 0, accept: 0 };
  const seam = {
    verify: async (b: string) => {
      c.verify++;
      return b === blob ? new Uint8Array([1]) : null;
    },
    accept: async () => {
      c.accept++;
      return { applied: true, id: 'x', fingerprint: FPX, ignited: false } as never;
    },
  };
  return { seam: seam as never, c };
};
const spyStore = () => {
  const c = { lookup: 0 };
  return { c, store: { lookup: async () => { c.lookup++; return null; }, persist: async () => {} } as ConsumeDeps['store'] };
};
const opensSigned = (blob: string) => async (b: string) => (b === blob ? ({ envelope: { fingerprint: FPX } } as never) : null);

test('V2-9d an UNWRAPPED decrypt that opens a blob the gate never saw is NOT applied: the contact lookup is never reached, the envelope is acked as \'ungated\' with no row and counted as a builder-bug signal; the wrapped + accepted path still proceeds (V2-9f control)', async () => {
  const st = spyStore();
  const w = world([E('d1', 'open-blob')]);
  const f = fakeV2(() => null);
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, decrypt: opensSigned('open-blob'), store: st.store }));
  assert.equal(st.c.lookup, 0, 'the open succeeded but nothing was applied');
  assert.deepEqual(acked(w.events), ['d1']);
  assert.equal(recorded(w.events).length, 0, 'no row');
  assert.deepEqual(s.gateFaults, { ungated: 1 }, 'loud, and not a refusal');
  assert.deepEqual(s.gateRefused ?? {}, {});
  assert.equal(s.applied, 0);
});

test('V2-9e the JOINER seam never runs on v2, whatever deps carries: verify and accept are not called; a joiner-shaped blob meets the gate like any other; v1 still runs it (control)', async () => {
  const c = { verify: 0, accept: 0 };
  const joiner = {
    verify: async () => {
      c.verify++;
      return { fingerprint: FPX } as never;
    },
    accept: async () => {
      c.accept++;
      return { ignited: true };
    },
  };
  const w = world([E('j1', 'joiner-blob')]);
  const f = fakeV2(() => policy('unknown-pass'));
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, joiner }));
  assert.deepEqual(c, { verify: 0, accept: 0 }, 'neither ran');
  assert.deepEqual(acked(w.events), ['j1']);
  assert.equal(recorded(w.events).length, 0);
  assert.deepEqual(s.gateRefused, { 'unknown-pass': 1 });
  const w1 = world([E('j1', 'joiner-blob')]);
  await consumeInboundContactUpdates(deps({ owner: OWNER, fetchImpl: w1.fetchImpl, deadLetter: w1.sink, joiner }));
  assert.equal(c.verify, 1, 'control: on v1 the joiner seam still runs');
});

test('V2-9f CONTROL: the wrapped and ACCEPTED path still proceeds past the gate (the contact lookup is reached)', async () => {
  const st = spyStore();
  const w = world([E('c1', 'open-blob')]);
  const f = fakeV2(() => accepted);
  await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, decrypt: opensSigned('open-blob'), store: st.store }));
  assert.equal(st.c.lookup, 1, 'accepted: the update goes on to the book as on v1');
});

for (const [name, mk, seamKey, applied] of [
  ['V2-9g note', spyNote, 'note', (s: Awaited<ReturnType<typeof consumeInboundContactUpdates>>) => s.notes],
  ['V2-9h receipt', spyReceipt, 'receipt', (s: Awaited<ReturnType<typeof consumeInboundContactUpdates>>) => s.delivered],
  ['V2-9i lens', spyLens, 'lens', (s: Awaited<ReturnType<typeof consumeInboundContactUpdates>>) => s.applied],
] as const) {
  test(`${name}: a seam that VERIFIES a blob the gate never cleared is not applied (accept never called, acked as 'ungated', no row, counted); with {kind:'accepted'} it IS applied (control)`, async () => {
    const ung = mk('seam-blob');
    const w = world([E('s1', 'seam-blob')]);
    const f = fakeV2(() => null);
    const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, [seamKey]: ung.seam }));
    assert.equal(ung.c.accept, 0, 'nothing was applied');
    assert.equal(applied(s), 0);
    assert.deepEqual(acked(w.events), ['s1']);
    assert.equal(recorded(w.events).length, 0);
    assert.deepEqual(s.gateFaults, { ungated: 1 });
    const ok = mk('seam-blob');
    const w2 = world([E('s1', 'seam-blob')]);
    const f2 = fakeV2(() => accepted);
    const s2 = await consumeInboundContactUpdates(deps({ v2: f2.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink, [seamKey]: ok.seam }));
    assert.equal(ok.c.accept, 1, 'control: an accepted blob is applied');
    assert.equal(applied(s2), 1);
    assert.equal(s2.gateFaults?.['ungated'] ?? 0, 0);
  });
}

test('V2-9j verdictOf is read EXACTLY ONCE per blob on the SUCCESS paths too (an accepted note, an ungated note, an ungated decrypt-open) and on the refusal paths in the same poll', async () => {
  const st = spyStore();
  const envs = [E('a', 'note-ok'), E('b', 'note-ungated'), E('c', 'open-blob'), E('d', 'refused'), E('e', 'unseen-junk')];
  const w = world(envs);
  const f = fakeV2((b) => (b === 'note-ok' ? accepted : b === 'refused' ? policy('no-match') : null));
  const notes = acceptsNotes(['note-ok', 'note-ungated']);
  await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: notes, decrypt: opensSigned('open-blob'), store: st.store }));
  assert.deepEqual([...f.calls].sort(), envs.map((e) => e.blob).sort(), 'five blobs, five reads, none twice');
});

test('V2-11 dark: consume-mailbox.ts and attribution-book.ts do NOT import the v2 transport (the pins V4, F13 and S5 flip in the builder slice, not here)', () => {
  for (const f of ['src/lib/sync/consume-mailbox.ts', 'src/lib/sync/attribution-book.ts']) {
    const code = readFileSync(join(REPO, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
    assert.doesNotMatch(code, /mailbox-v2-transport/, f);
  }
});

// ---- the persisted replay claim, consume side: bind(blob, env) BEFORE the verdict, settle AFTER the durable apply and BEFORE the ack ----------------------------------------------------------------
// The browser has no C1 chunk, so the env is NOT keyOf(): consume derives the applied-envelope id itself (envelopeDedupeKey is pure). A settle that FAILS leaves the id unacked.

function fakeV2P(verdict: (blob: string) => ConsumeV2Verdict | null, log: Ev[], opts: { settleFails?: (blob: string) => boolean } = {}) {
  const order: string[] = [];
  const bound = new Map<string, string>();
  const base = fakeV2((b) => {
    order.push(`verdict:${b}`);
    return verdict(b);
  });
  const v2 = {
    ...base.v2,
    bind: (blob: string, env: string): void => {
      order.push(`bind:${blob}`);
      bound.set(blob, env);
    },
    settle: async (blob: string): Promise<void> => {
      if (opts.settleFails?.(blob)) throw new Error('idb is down');
      log.push({ t: 'settle', blob });
    },
  } as ConsumeV2;
  return { v2, order, bound };
}
const RELAY = 'http://relay.test/api/relay';

test('V2-W1 bind: every listed envelope is bound to its applied-envelope id BEFORE the verdict is asked; an envelope whose id or blob is not a string is never bound (the session then fails closed)', async () => {
  const envs = [E('id-a', 'blob-a'), E('id-b', 'blob-b'), { envelope_id: 123 as unknown as string, blob: 'blob-c' }];
  const w = world(envs);
  const f = fakeV2P(() => accepted, w.events);
  await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['blob-a', 'blob-b', 'blob-c']) }));
  for (const e of [envs[0], envs[1]]) {
    assert.equal(f.bound.get(e.blob), envelopeDedupeKey(RELAY, V2ID, e.envelope_id, e.blob), `${e.blob} carries the applied-envelope id of (relay, v2 mailbox, relay id, blob)`);
    assert.ok(f.order.indexOf(`bind:${e.blob}`) !== -1 && f.order.indexOf(`bind:${e.blob}`) < f.order.indexOf(`verdict:${e.blob}`), `${e.blob}: bound before its verdict`);
  }
  assert.equal(f.bound.has('blob-c'), false, 'a non-string relay id is never bound');
});

test('V2-W2 settle: a gate-accepted envelope is settled AFTER its apply and BEFORE its ack (the final partial chunk), and a blob is settled at most once', async () => {
  const envs = [E('id-a', 'blob-a')];
  const w = world(envs);
  const f = fakeV2P(() => accepted, w.events);
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['blob-a']) }));
  const iSettle = w.events.findIndex((e) => e.t === 'settle');
  const iAck = w.events.findIndex((e) => e.t === 'ack');
  assert.ok(iSettle !== -1 && iAck !== -1 && iSettle < iAck, `the settle comes before the ack: ${JSON.stringify(w.events.map((e) => e.t))}`);
  assert.equal(w.events.filter((e) => e.t === 'settle').length, 1);
  assert.equal(s.acked, 1);
});

test('V2-W3 settle on the CHUNKED path too: 25 accepted envelopes, every chunk is acked only after the settles of ITS ids', async () => {
  const envs = Array.from({ length: 25 }, (_, i) => E(`id-${i}`, `blob-${i}`));
  const w = world(envs);
  const f = fakeV2P(() => accepted, w.events);
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(envs.map((e) => e.blob)) }));
  assert.equal(s.acked, 25);
  const settledBefore = new Set<string>();
  for (const e of w.events) {
    if (e.t === 'settle') settledBefore.add(e.blob);
    if (e.t === 'ack') for (const id of e.ids) assert.ok(settledBefore.has(`blob-${id.slice('id-'.length)}`), `${id} was settled before the ack that names it`);
  }
});

test('V2-W4 a settle that FAILS leaves THAT id unacked (held, retried), the others are acked; it is never swallowed into an ack', async () => {
  const envs = [E('id-a', 'blob-a'), E('id-b', 'blob-b'), E('id-c', 'blob-c')];
  const w = world(envs);
  const f = fakeV2P(() => accepted, w.events, { settleFails: (b) => b === 'blob-b' });
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(envs.map((e) => e.blob)) }));
  assert.deepEqual([...acked(w.events)].sort(), ['id-a', 'id-c'], 'only the settled ids are acked');
  assert.equal(s.acked, 2);
  assert.ok(s.unrecorded >= 1, 'the one that could not be settled is counted as left on the relay');
  assert.equal(recorded(w.events).length, 0, 'and it is not turned into a loss row');
});

test('V2-W5 when EVERY settle fails nothing is acked; a fault envelope (never decided) is never settled; with no settle member on the seam the cycle is exactly what it was', async () => {
  const envs = [E('id-a', 'blob-a'), E('id-f', 'blob-f')];
  const w = world(envs);
  const f = fakeV2P((b) => (b === 'blob-f' ? fault('dedupe') : accepted), w.events, { settleFails: () => true });
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['blob-a']) }));
  assert.deepEqual(acked(w.events), [], 'nothing acked: the accepted one failed its settle, the fault one is held');
  assert.equal(s.acked, 0);
  const w2 = world([E('id-a', 'blob-a')]);
  const plain = fakeV2(() => accepted);
  const s2 = await consumeInboundContactUpdates(deps({ v2: plain.v2, fetchImpl: w2.fetchImpl, deadLetter: w2.sink, note: acceptsNotes(['blob-a']) }));
  assert.equal(s2.acked, 1, 'a seam without bind/settle behaves as before');
});

test('V2-R1 after a restore a letter under an unknown pass stays at the relay, poll after poll, is counted, and leaves no record; every other refusal is acked as before', async () => {
  const w = world([E('u1'), E('d1'), E('u2')]);
  const f = fakeV2((b) => policy(b.startsWith('u') ? 'unknown-pass' : 'no-match'));
  for (let i = 0; i < 3; i += 1) {
    const s = await consumeInboundContactUpdates(deps({ v2: { ...f.v2, holdUnknownPass: true }, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
    assert.equal(s.heldUnknownPass, 2);
    assert.deepEqual(s.lost, {});
  }
  const acked = w.events.flatMap((e) => (e.t === 'ack' ? e.ids : []));
  assert.equal(acked.some((id) => id.startsWith('u')), false);
  assert.ok(acked.includes('d1'));
  // the time is over, or there was no restore: acked as before
  const s = await consumeInboundContactUpdates(deps({ v2: f.v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
  assert.equal(s.heldUnknownPass, undefined);
  assert.ok(w.events.flatMap((e) => (e.t === 'ack' ? e.ids : [])).includes('u1'));
});

test('V2-R2 the held letters never take more than half the box: over the bound the OLDEST are acked, and a letter under a known pass still lands', async () => {
  const w = world([...Array.from({ length: HELD_UNKNOWN_MAX + 2 }, (_, i) => E(`u${i}`)), E('good')]);
  const f = fakeV2((b) => (b === 'good' ? accepted : policy('unknown-pass')));
  const s = await consumeInboundContactUpdates(deps({ v2: { ...f.v2, holdUnknownPass: true }, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['good']) }));
  assert.equal(s.notes, 1);
  assert.equal(s.heldUnknownPass, HELD_UNKNOWN_MAX);
  assert.deepEqual(w.events.flatMap((e) => (e.t === 'ack' ? e.ids : [])).sort(), ['good', 'u0', 'u1']);
  assert.deepEqual(heldUnknownOverflow([{ bytes: 5 }, { bytes: 3 }, { bytes: 3 }], 10, 6), [{ bytes: 5 }], 'the bound in bytes: the oldest goes, the rest fits');
  assert.deepEqual(heldUnknownOverflow([{ bytes: 5 }], 10, 6), []);
});

test('V2-L1 a letter that was left for another tab is never acked, although a seam opens it past the gate, and it is counted as neither a refusal nor a fault', async () => {
  const run = async (v: ConsumeV2Verdict) => {
    const w = world([E('c1')]);
    const s = await consumeInboundContactUpdates(deps({ v2: fakeV2(() => v).v2, fetchImpl: w.fetchImpl, deadLetter: w.sink, note: acceptsNotes(['c1']) }));
    return { acked: acked(w.events), records: recorded(w.events), notes: s.notes, refused: s.gateRefused, faults: s.gateFaults };
  };
  assert.deepEqual(await run({ kind: 'left' }), { acked: [], records: [], notes: 0, refused: {}, faults: {} });
  assert.deepEqual((await run(accepted)).acked, ['c1'], 'control: accepted, the same seam delivers it');
  assert.deepEqual((await run(fault('opener'))).faults, { ungated: 1 }, 'control: this seam does open past the gate');
});

test('V2-L2 a left letter says nothing about the opener: a letter that can\'t be opened beside it is not given up for it', async () => {
  const run = async (beside: ConsumeV2Verdict) => {
    const book = createAttributionBook();
    const out: string[] = [];
    for (let i = 0; i < 5; i++) {
      const w = world([E('bad'), E('c1')]);
      await consumeInboundContactUpdates(deps({ v2: fakeV2((b) => (b === 'bad' ? fault('opener') : beside), book).v2, fetchImpl: w.fetchImpl, deadLetter: w.sink }));
      out.push(...acked(w.events));
    }
    return out;
  };
  assert.deepEqual(await run({ kind: 'left' }), []);
  assert.ok((await run(policy('unknown-pass'))).includes('bad'), 'control: beside a letter the gate refused it is given up');
});
