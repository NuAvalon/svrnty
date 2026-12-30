// src/lib/sync/live-gate.test.ts
// The gate's one source, and the alarm for a caller that forgets it. Such a caller breaks nothing: it takes the old road, to the mailbox computed from the person's fingerprint.
// The two calls in app/page.tsx, the card change in SoverentityFrontend.tsx and the receipt in the poll are held by their source text only: no unit test can build those screens.
// Run: npx tsx --test src/lib/sync/live-gate.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { sendNoteFromInbox } from '@/components/notes/notes-send';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import type { SendNoteToPeerArgs } from '@/lib/messaging/transport';
import type { NoteRecord } from '@/lib/messaging/types';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { GATE_EPOCH_MS, TEST_BUILD_EPOCH_MS, liveGate, pollGate, receiptGate, sendGate } from './live-gate';
import { sendOneAgain, type SendOneReads } from './send-again-live';

const DAY = 86_400_000;
const GATE = { epochMs: 7 * DAY, envelopeTtlMs: RELAY_ENVELOPE_HOLD_MS };
const REPO = join(__dirname, '..', '..', '..');
const OWNER_FP = 'ab'.repeat(32);

test('G1 no gate while the live flag is off, and none while the epoch is not decided, whatever the flag says', () => {
  assert.equal(liveGate(), undefined, 'as shipped');
  assert.equal(liveGate(false, 7 * DAY), undefined);
  assert.equal(liveGate(true, null), undefined);
  assert.equal(GATE_EPOCH_MS, null, 'the epoch is not decided: whoever sets it changes this line too');
  assert.equal(TEST_BUILD_EPOCH_MS, 7 * DAY, 'the number of a test build only');
  const holders = [...walk(join(REPO, 'src'), []), ...walk(join(REPO, 'app'), [])].filter((f) => /\b(?!M(?:IN|AX)_)\w*EPOCH_MS\b\s*(?::[^=\n]+)?=[^=]/.test(code(f)));
  assert.deepEqual(holders, ['src/lib/sync/live-gate.ts'], 'one file holds an epoch length: a second one could differ (MIN_ and MAX_ are bounds, not a length)');
});

test('G2 with both: the given epoch, and a letter lives as long as the relay holds it', () => {
  assert.deepEqual(liveGate(true, 7 * DAY), GATE);
  assert.throws(() => liveGate(true, 0), /epochMs/);
  assert.throws(() => liveGate(true, 32 * DAY), /epochMs/);
});

test('G3 no gate = no `v2` key at all; a gate = the one the source gave, and the poll asks for the sealed memory', () => {
  for (const o of [sendGate(), receiptGate(OWNER_FP), pollGate(), sendGate(() => undefined)]) assert.deepEqual(Object.keys(o), []);
  assert.deepEqual(sendGate(() => GATE), { v2: { gate: GATE } });
  assert.deepEqual(receiptGate(OWNER_FP, () => GATE), { v2: { owner: OWNER_FP, gate: GATE } });
  assert.deepEqual(pollGate(() => GATE), { v2: { gate: GATE, persisted: true } });
});

type Card = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
let peer: Card;
before(async () => { peer = (await mintHeadlessAgent({ throwaway: true })).introduction.card.identity as unknown as Card; });

/** What the send was called with, by each of the two senders of a note. */
async function noteCalls(gate?: () => typeof GATE): Promise<SendNoteToPeerArgs[]> {
  const got: SendNoteToPeerArgs[] = [];
  const send = (async (a: SendNoteToPeerArgs) => { got.push(a); return { note_id: 'n1', thread_id: 't1', deposited: true }; }) as never;
  const r = await sendNoteFromInbox({
    sender: { fingerprint: OWNER_FP, publicKeyArmored: 'x', privateKeyArmored: 'x', passphrase: 'x', canonical: true } as never,
    peerFingerprint: peer.fingerprint, peerPublicKeyArmored: peer.public_key, peerPqKemPublicKey: peer.pq_kem_public_key, body: 'b', loadRecipientGate: async () => () => true, send, gate,
  });
  assert.equal(r.ok, true);
  const io: SendOneReads = {
    book: async () => [{ ...peer }], contact: async () => ({ ...peer }), key: (async () => ({ privateKey: 'p', passphrase: 'w' })) as never, ownRatchet: (async () => ({})) as never, send, gate,
  };
  const note = { note_id: 'n1', thread_id: 't1', direction: 'outbound', body: 'text', participant_kind: 'human' } as NoteRecord;
  assert.equal(await sendOneAgain({ fingerprint: OWNER_FP, publicKeyArmored: 'x' }, note, peer.fingerprint, undefined, io), 'taken');
  return got;
}
test('G4 a new note and a note sent again: with the shipped source neither call has a `v2` key; with a gate both carry it', async () => {
  const dark = await noteCalls();
  assert.equal(dark.length, 2);
  for (const a of dark) assert.equal('v2' in a, false, 'the same call as before');
  const lit = await noteCalls(() => GATE);
  assert.deepEqual(lit.map((a) => a.v2), [{ gate: GATE }, { gate: GATE }]);
});

// ---- the alarm ----

function walk(dir: string, out: string[]): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(name) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(name)) out.push(full.slice(REPO.length + 1));
  }
  return out;
}
const code = (f: string): string => readFileSync(join(REPO, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');

/** Every shipped file that NAMES the function, and how each call in it takes the gate. The file that defines it is left out. `null` = named, but not a caller that needs one. */
const CALLERS: Record<string, { defined: string; users: Record<string, RegExp[] | null> }> = {
  startLiveBookPolling: { defined: 'src/lib/sync/live-book-poll.ts', users: { 'app/page.tsx': [/startLiveBookPolling\(identity, appPollGate\(\)\)/] } },
  pollLiveBookOnce: { defined: 'src/lib/sync/live-book-poll.ts', users: { 'app/page.tsx': [/pollLiveBookOnce\(identity, appPollGate\(\)\)/] } },
  sendUnansweredSets: { defined: 'src/lib/sync/send-giver-set.ts', users: { 'src/lib/trust/giver-set-again.ts': [/^ {2}get gate\(\) \{ return liveGate\(\); \},/m] } },
  sendContactUpdate: {
    defined: 'src/lib/sync/send-contact-update.ts',
    users: {
      'src/components/SoverentityFrontend.tsx': [/await sendContactUpdate\([^;]*?\n\s+admit,\n\s+sendGate\(\),\n\s+\);/],
      'src/lib/sync/owed-live.ts': [/sendContactUpdate\(change, owner, \[recipient\], admit, sendGate\(\)\)/],
    },
  },
  sendNoteToPeer: {
    defined: 'src/lib/messaging/transport.ts',
    users: {
      'src/components/notes/notes-send.ts': [/\(args\.send \?\? sendNoteToPeer\)\(\{[^;]*?\.\.\.sendGate\(args\.gate\),\n\s+\}\);/],
      'src/lib/sync/send-again-live.ts': [/await io\.send\(\{[^;]*?\.\.\.sendGate\(io\.gate\),\n\s+\}\);/],
      'src/lib/messaging/index.ts': null, // hands the name on; whoever takes it from there names it too, and is found here
    },
  },
  emitDeliveredReceipt: {
    defined: 'src/lib/messaging/receipt-emit.ts',
    users: {
      'src/lib/sync/live-book-poll.ts': [/emitDeliveredReceipt\(wire, \{ fetchImpl: opts\.fetchImpl, \.\.\.receiptGate\(fingerprint\) \}\)/],
      'src/lib/headless/headless-client.ts': null, // a headless agent has no v2 mailbox and no passes: the old road, a named limit
    },
  },
};
test('G5 every shipped caller of a poll or a sender takes the gate, and a caller this list does not know turns it red', () => {
  const files = ['src', 'app'].flatMap((d) => walk(join(REPO, d), []));
  assert.ok(files.length > 300, 'control: the walk found the app');
  for (const [fn, { defined, users }] of Object.entries(CALLERS)) {
    const named = files.filter((f) => f !== defined && new RegExp(`\\b${fn}\\b`).test(code(f)));
    assert.deepEqual(named.sort(), Object.keys(users).sort(), `${fn}: a new caller needs its gate, and a line here`);
    for (const [f, takes] of Object.entries(users)) {
      for (const re of takes ?? []) assert.match(code(f), re, `${f}: ${fn} without the gate goes by the old road, and nothing else would say so`);
      if (takes) assert.equal((code(f).match(new RegExp(`\\b${fn}\\(`, 'g')) ?? []).length <= takes.length + (fn === 'sendUnansweredSets' ? 1 : 0), true, `${f}: one more call of ${fn} than this list knows`);
    }
  }
});

test('G6 the two pollers keep what they took in the sealed store when the gate asks for it', () => {
  const src = code('src/lib/sync/live-book-poll.ts');
  assert.match(src, /opts\.v2 \? createV2PollerState\(\{ persisted: opts\.v2\.persisted \}\) : undefined/);
  assert.match(src, /pollOnceV2State \?\?= createV2PollerState\(\{ persisted: opts\.v2\.persisted \}\)/);
});
