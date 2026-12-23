// src/lib/sync/consume-future-type.test.ts
// Forward compatibility: a body that OPENS and names a wire type this build does not have (a newer client's frame, e.g. a new
// svrnty-<name>-v<n> type) is consumed quietly as 'future-type': acked after a metadata-only record, never counted as a message, never a
// "couldn't be opened" line. Anything else that opens but is not a contact update keeps its old reason.
// NEG-first: on dev every F1 case records 'unknown-format' or 'decrypt-failed' (a U line), and dead-letter has no 'future-type'.
// Run: npx tsx --test src/lib/sync/consume-future-type.test.ts

import { test, before } from 'node:test';
import { generateKey, readKey } from 'openpgp';
import assert from 'node:assert/strict';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { parseNoteWire } from '@/lib/messaging/seal';
import { parseReceiptWireV1, RECEIPT_V1_WIRE_TYPE } from '@/lib/messaging/receipt-wire-v1';
import { cantOpenNotices } from '@/components/notes/cant-open-notice';
import { parseContactUpdateWire } from './contact-update-envelope';
import { consumeInboundContactUpdates, type ConsumeDeps, type DeadLetterSink, type NoteResponseSeam } from './consume-mailbox';
import { isMessageReason, parseDeadLetterRow, planPrune, type DeadLetterReason, type DeadLetterRow } from './dead-letter';
import { isFutureWireType, isMessageFamily } from './future-type';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { openpgpEnvelopeDecryptor } from './contact-update-envelope';
import { buildContactUpdateDecrypt } from './live-book-poll';
import { mintHybridRecipient } from './hybrid-test-fixture';

let OWNER: { fingerprint: string; publicKeyArmored: string; privateKeyArmored: string; passphrase: string };
before(async () => {
  const passphrase = 'pw-future';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'future', email: 'future@x.test' }],
    passphrase,
    format: 'armored',
  });
  OWNER = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});
const NOW = '2026-12-23T12:00:00.000Z';
const FP_BLOCKED = 'cd'.repeat(32);
type Ev = { t: 'record'; row: DeadLetterRow } | { t: 'ack'; ids: string[] } | { t: 'seam'; name: string } | { t: 'lookup'; fp: string };

/** The relay, the sink and the seams share ONE ordered log. The blob in this harness IS the opened inner text: every seam reads it with
 *  its REAL wire parser, and decrypt is the real contact-update catch-all parser, so the demux runs on the same bytes as in the app. */
function run(blobs: string[], over: Partial<ConsumeDeps> = {}) {
  const events: Ev[] = [];
  const envs = blobs.map((blob, i) => ({ envelope_id: `e${i}`, blob }));
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/queue')) return new Response(JSON.stringify(envs), { status: 200, headers: { 'content-type': 'application/json' } });
    if (String(url).includes('/ack')) {
      const ids = JSON.parse(String(init?.body ?? '{}')).envelope_ids as string[];
      events.push({ t: 'ack', ids });
      return new Response(JSON.stringify({ deleted: ids.length }), { status: 200 });
    }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const sink: DeadLetterSink = {
    record: async (row) => {
      events.push({ t: 'record', row });
      return row;
    },
    clear: async () => {},
  };
  let noteAccepts = 0;
  const note: NoteResponseSeam = {
    verify: async (b) => {
      events.push({ t: 'seam', name: 'note' });
      return parseNoteWire(b);
    },
    accept: async () => {
      noteAccepts++;
      return null;
    },
  };
  const deps: ConsumeDeps = {
    owner: OWNER as ConsumeDeps['owner'],
    decrypt: async (b) => {
      events.push({ t: 'seam', name: 'decrypt' });
      return parseContactUpdateWire(b);
    },
    store: {
      lookup: async (fp: string) => {
        events.push({ t: 'lookup', fp });
        return null;
      },
      persist: async () => {},
    },
    note,
    receipt: {
      verify: async (b: string) => {
        events.push({ t: 'seam', name: 'receipt' });
        return parseReceiptWireV1(b);
      },
      accept: async () => null,
    } as ConsumeDeps['receipt'],
    relayBase: 'http://relay.test/api/relay',
    now: () => NOW,
    deadLetter: sink,
    fetchImpl,
    ...over,
  };
  return { events, deps, noteAccepts: () => noteAccepts };
}
const rows = (ev: Ev[]) => ev.flatMap((e) => (e.t === 'record' ? [e.row] : []));
const acked = (ev: Ev[]) => ev.flatMap((e) => (e.t === 'ack' ? e.ids : []));
const lookups = (ev: Ev[]) => ev.filter((e) => e.t === 'lookup').length;
const nameFor = () => null;

// A frame of a type a later build adds. Shaped like the Know frame that motivates this, but any svrnty-<name>-v<n> the build lacks will do.
const KNOW = JSON.stringify({ type: 'svrnty-know-v1', v: 1, section: 'AAAA', seq: 7 });

test('F1 a body that opens with an unknown svrnty-<name>-v<n> type is recorded as future-type, then acked: not a message, no "couldn\'t be opened" line', async () => {
  const r = run([KNOW]);
  const s = await consumeInboundContactUpdates(r.deps);
  const [row] = rows(r.events);
  assert.equal(row.reason, 'future-type');
  assert.deepEqual(acked(r.events), ['e0'], 'acked: the relay copy does not wait out its TTL');
  assert.deepEqual(r.events.filter((e) => e.t === 'record' || e.t === 'ack').map((e) => e.t), ['record', 'ack'], 'record first, then ack');
  assert.equal(isMessageReason('future-type'), false, 'a NON-MESSAGE reason');
  assert.deepEqual(cantOpenNotices([row], nameFor, null), [], 'no U line, no count of any kind');
  assert.equal(s.deadLettered, 1);
  assert.notEqual(parseDeadLetterRow(row), null, 'the stored row passes the strict parser');
});

test('F2 the record holds no trace of the type or the body: only id, time, reason, blob kind; no fingerprint', async () => {
  const r = run([JSON.stringify({ type: 'svrnty-zebra-crossing-v9', from_fingerprint: FP_BLOCKED, secret: 'SENTINEL-71c' })]);
  await consumeInboundContactUpdates(r.deps);
  const [row] = rows(r.events);
  assert.equal(row.reason, 'future-type');
  assert.deepEqual(Object.keys(row).sort(), ['blob_kind', 'envelope_id', 'first_seen', 'reason']);
  const text = JSON.stringify(row);
  for (const leak of ['zebra', 'crossing', 'v9', 'SENTINEL', FP_BLOCKED]) assert.equal(text.includes(leak), false, leak);
});

test('F3 a blocked contact or a stranger gets the same quiet road: the claimed sender is never looked up, never stored', async () => {
  // A future frame can carry any sender claim; nothing here authenticated it, so it is read as nothing.
  const r = run([JSON.stringify({ type: 'svrnty-know-v1', from_fingerprint: FP_BLOCKED, sender: FP_BLOCKED })]);
  await consumeInboundContactUpdates(r.deps);
  assert.equal(lookups(r.events), 0, 'no book read for the claimed sender');
  assert.equal(rows(r.events)[0].reason, 'future-type');
  assert.equal(rows(r.events)[0].fp, undefined);
});

test('F4 garbage that opens keeps its OLD reason: no type, a non-string type, a non-svrnty name, a bad shape, an over-long name', async () => {
  const cases: Array<[string, unknown]> = [
    ['no type', { hello: 1 }],
    ['number type', { type: 7 }],
    ['other prefix', { type: 'acme-know-v1' }],
    ['no version', { type: 'svrnty-know' }],
    ['upper case', { type: 'SVRNTY-KNOW-V1' }],
    ['no name', { type: 'svrnty-v1' }],
    ['trailing text', { type: 'svrnty-know-v1x' }],
    ['space', { type: 'svrnty-know v-v1' }],
    ['over-long', { type: `svrnty-${'a'.repeat(80)}-v1` }],
    ['array', [{ type: 'svrnty-know-v1' }]],
  ];
  for (const [name, body] of cases) {
    const r = run([JSON.stringify(body)]);
    await consumeInboundContactUpdates(r.deps);
    const reason = rows(r.events)[0]?.reason;
    assert.equal(reason, 'decrypt-failed', name); // a JSON blob classifies as 'json', so dev's reason here is decrypt-failed (a U line)
    assert.equal(isMessageReason(reason as DeadLetterReason), true, `${name}: still counted`);
  }
});

test('F5 a type THIS build handles that its own seam refused keeps its old reason (never hidden as future-type)', async () => {
  // A note with no body, and a receipt with an extra key: each fails its real parser and falls through to the catch-all.
  const brokenNote = JSON.stringify({ type: NOTE_WIRE_TYPE, from_fingerprint: FP_BLOCKED });
  const brokenReceipt = JSON.stringify({ type: RECEIPT_V1_WIRE_TYPE, note_id: 'n1', code: 'delivered', tag: 'zz', extra: 1 });
  const r = run([brokenNote, brokenReceipt]);
  await consumeInboundContactUpdates(r.deps);
  assert.deepEqual(rows(r.events).map((x) => x.reason), ['decrypt-failed', 'decrypt-failed']);
});

test('F6 a later version of the NOTE family stays counted: it is a message this device could not read, so the user is still told', async () => {
  const r = run([JSON.stringify({ type: 'svrnty-note-v1', body: 'x', from_fingerprint: FP_BLOCKED })]);
  await consumeInboundContactUpdates(r.deps);
  assert.equal(rows(r.events)[0].reason, 'decrypt-failed');
  assert.equal(r.noteAccepts(), 0);
});

test('F7 the retired receipt v0 (refused by the receipt seam since C8a) is not a message: quiet as future-type', async () => {
  const r = run([JSON.stringify({ type: 'svrnty-receipt-v0', note_id: 'n1', nonce: 'x', from_fingerprint: FP_BLOCKED, sig: 'aa' })]);
  await consumeInboundContactUpdates(r.deps);
  assert.equal(rows(r.events)[0].reason, 'future-type');
});

test('F8 a future frame with a NOTE-LOOKING body never reaches the note path: the real note gate refuses it, accept is never asked', async () => {
  const noteLike = JSON.stringify({ type: 'svrnty-know-v1', note_id: 'n9', thread_id: 't1', from_fingerprint: FP_BLOCKED, sent_at: NOW, body: 'hi', participant_kind: 'human' });
  const r = run([noteLike]);
  await consumeInboundContactUpdates(r.deps);
  assert.equal(r.noteAccepts(), 0);
  assert.equal(rows(r.events)[0].reason, 'future-type');
});

test('F9 dispatch order is unchanged: every seam is asked first, the catch-all decrypt last; a seam that takes the blob still wins', async () => {
  const r = run([KNOW]);
  await consumeInboundContactUpdates(r.deps);
  assert.deepEqual(r.events.filter((e) => e.t === 'seam').map((e) => (e as { name: string }).name), ['note', 'receipt', 'decrypt']);
  // A real note is still a note, untouched by the new rule.
  const good = JSON.stringify({ type: NOTE_WIRE_TYPE, note_id: 'n1', thread_id: 't1', from_fingerprint: FP_BLOCKED, sent_at: NOW, body: 'hi', participant_kind: 'human' });
  const r2 = run([good]);
  await consumeInboundContactUpdates(r2.deps);
  assert.equal(r2.noteAccepts(), 1);
  assert.equal(r2.events.some((e) => e.t === 'seam' && e.name === 'decrypt'), false);
});

test('F10 a contact update still takes the contact-update road (its shape has envelope.fingerprint; a type field does not change that)', async () => {
  const cu = JSON.stringify({ type: 'svrnty-know-v1', envelope: { fingerprint: FP_BLOCKED }, signature: 'x' });
  const r = run([cu]);
  await consumeInboundContactUpdates(r.deps);
  assert.equal(lookups(r.events), 1, 'the old road reads the book as before');
  assert.equal(rows(r.events)[0].reason, 'unverified-frame', 'a stranger frame, as before');
});

test('F11 a real hybrid package that opens to a future type: the same quiet road (on dev it read as decrypt-failed, a U line)', async () => {
  const HYBRID = JSON.stringify({ v: 1, alg: 'X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM', mailbox_fp: 'ab'.repeat(32), epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' });
  const r = run([HYBRID], { note: undefined, receipt: undefined, decrypt: async () => JSON.parse(KNOW) });
  await consumeInboundContactUpdates(r.deps);
  const [row] = rows(r.events);
  assert.equal(row.reason, 'future-type');
  assert.equal(row.blob_kind, 'hybrid-package');
  // CONTROL: an opened hybrid body with no type keeps decrypt-failed.
  const r2 = run([HYBRID], { note: undefined, receipt: undefined, decrypt: async () => ({ hello: 1 }) as never });
  await consumeInboundContactUpdates(r2.deps);
  assert.equal(rows(r2.events)[0].reason, 'decrypt-failed');
});

test('F12 future-type rows sit in the JUNK budget: a flood of them cannot grow storage or evict a contact\'s record', () => {
  const t = (i: number) => new Date(Date.parse(NOW) - (1000 - i) * 1000).toISOString();
  const flood = Array.from({ length: 250 }, (_, i) => ({ envelope_id: `f${i}`, first_seen: t(i), reason: 'future-type' }));
  const contact = { envelope_id: 'r1', first_seen: t(0), reason: 'ratchet-unopenable', fp: FP_BLOCKED };
  const drop = planPrune([...flood, contact], Date.parse(NOW));
  assert.equal(drop.length, 50, 'capped with the other junk at 200');
  assert.equal(drop.includes('r1'), false, "the contact's record is not touched");
});

test('F13 isFutureWireType: shape, handled set and the note family', () => {
  assert.equal(isFutureWireType({ type: 'svrnty-know-v1' }), true);
  assert.equal(isFutureWireType({ type: 'svrnty-trust-line-v2' }), true);
  assert.equal(isFutureWireType({ type: NOTE_WIRE_TYPE }), false, 'handled');
  assert.equal(isFutureWireType({ type: RECEIPT_V1_WIRE_TYPE }), false, 'handled');
  assert.equal(isFutureWireType({ type: 'svrnty-note-v9' }), false, 'note family stays counted');
  for (const v of [null, undefined, 'svrnty-know-v1', 7, [], { type: null }]) assert.equal(isFutureWireType(v), false, JSON.stringify(v));
});

test('F15 the note family is an ANCHORED PREFIX: any svrnty-note-* stays counted on old builds, nothing else does', () => {
  for (const t of ['svrnty-note-group-v1', 'svrnty-note-file-v2', 'svrnty-note-v2'])
    assert.equal(isFutureWireType({ type: t }), false, `${t}: a person's message, stays counted`);
  for (const t of ['svrnty-notebook-v1', 'svrnty-notes-v1', 'svrnty-group-note-v1', 'svrnty-file-v1', 'svrnty-know-v1', 'svrnty-giver-set-v1'])
    assert.equal(isFutureWireType({ type: t }), true, `${t}: not the note family, goes quiet`);
  assert.equal(isMessageFamily('note'), true);
  assert.equal(isFutureWireType({ type: 'svrnty-note--v1' }), false, 'malformed: not a wire type at all');
});

test('F14 REACHABILITY through the REAL opener: a future-type body sealed to a real recipient, opened by the live buildContactUpdateDecrypt, takes the quiet road', async () => {
  // Every other F test stubs decrypt. This one pins that the live catch-all opener still hands an unknown opened body to consume as an object,
  // so a later parser that refuses non-contact-update bodies would turn this red instead of silently making the future-type branch dead.
  const R = await mintHybridRecipient();
  const seal = (body: unknown) => sealLivingBookHybrid(new TextEncoder().encode(JSON.stringify(body)), R.publicKeyArmored, R.pqKemPublicKey);
  const realDecrypt = buildContactUpdateDecrypt({}, R.hybrid, openpgpEnvelopeDecryptor(R.privateKeyArmored, R.passphrase));
  const owner = { fingerprint: R.fingerprint, publicKeyArmored: R.publicKeyArmored, privateKeyArmored: R.privateKeyArmored, passphrase: R.passphrase } as ConsumeDeps['owner'];
  const blob = await seal(JSON.parse(KNOW));
  const opened = (await realDecrypt(blob)) as unknown as Record<string, unknown> | null;
  assert.equal(opened?.type, 'svrnty-know-v1', 'the real opener returns the opened body as an object');
  const r = run([blob], { owner, note: undefined, receipt: undefined, decrypt: realDecrypt });
  await consumeInboundContactUpdates(r.deps);
  const [row] = rows(r.events);
  assert.equal(row.reason, 'future-type');
  assert.equal(row.blob_kind, 'hybrid-package');
  // CONTROL: a sealed body with no type, through the same real opener, keeps its counted reason.
  const r2 = run([await seal({ hello: 1 })], { owner, note: undefined, receipt: undefined, decrypt: realDecrypt });
  await consumeInboundContactUpdates(r2.deps);
  assert.equal(rows(r2.events)[0].reason, 'decrypt-failed');
});
