// src/lib/trust/giver-set-again.test.ts: when the giver's set is sent. What is sent is send-giver-set.test.ts.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isPassExchangeLive } from '@/lib/claim-gates';
import type { SendUnansweredDeps } from '@/lib/sync/send-giver-set';
import { ADMIT_WAIT_MAX_MS, ADMIT_WAIT_MIN_MS, linkIsUnfinished, sendSetAfterAdmit, sendSetAgain, sendSetsOnEvent, type SetEventDeps } from './giver-set-again';

const O = 'a'.repeat(64), P = 'b'.repeat(64);
function world(live: boolean, random = 0) {
  const log: string[] = [];
  const touch = (name: string) => async () => { log.push(name); return null as never; };
  const send = {
    recipient: touch('recipient'), isLatched: touch('isLatched'), readSet: touch('readSet'), mailboxId: touch('mailboxId'), relayOrigin: () => { log.push('origin'); return null; }, gate: undefined,
    unanswered: async (o: string) => { log.push(`marks ${o === O}`); return [{ peer: P, passId: 'c'.repeat(32), sentAt: Date.now(), copies: 1 }]; }, delivered: touch('delivered'),
  } as unknown as SendUnansweredDeps;
  const deps: SetEventDeps = { live: () => live, send, sleep: async (ms) => { log.push(`wait ${ms}`); }, random: () => random };
  return { log, deps };
}

test('A1 dark: the shipped switch is off, and then no event reads the store, waits or sends', async () => {
  assert.equal(isPassExchangeLive(), false);
  const w = world(false);
  assert.deepEqual([await sendSetsOnEvent(O, w.deps), await sendSetAgain(O, P, w.deps), await linkIsUnfinished(O, P, w.deps), await sendSetAfterAdmit(O, 'new', w.deps)], [0, 'not-now', false, 0]);
  assert.deepEqual(w.log, []);
  assert.equal(await sendSetsOnEvent(O), 0, 'the real ports: nothing happens either');
});

test('A2 after an Admit: 2 to 8 s first, then the marks; a road that made no set does nothing', async () => {
  for (const [r, ms] of [[0, ADMIT_WAIT_MIN_MS], [0.999999, ADMIT_WAIT_MAX_MS]] as const) for (const road of ['new', 'new-leaving'] as const) {
    const w = world(true, r);
    await sendSetAfterAdmit(O, road, w.deps);
    assert.deepEqual(w.log, [`wait ${ms}`, 'marks true']);
  }
  for (const road of ['same', 'no-set', null] as const) {
    const w = world(true);
    assert.equal(await sendSetAfterAdmit(O, road, w.deps), 0);
    assert.deepEqual(w.log, []);
  }
});

test('A3 an event keeps the gap; a tap goes past it, for this person only, and says what happened without guessing', async () => {
  const e = world(true);
  await sendSetsOnEvent(O, e.deps);
  assert.deepEqual(e.log, ['marks true'], 'sent a moment ago: not again');
  assert.equal(await linkIsUnfinished(O, P, e.deps), true);
  assert.equal(await linkIsUnfinished(O, 'd'.repeat(64), e.deps), false);
  const other = world(true);
  assert.equal(await sendSetAgain(O, 'd'.repeat(64), other.deps), 'not-now');
  assert.equal(other.log.includes('recipient'), false);
  const tap = world(true);
  assert.equal(await sendSetAgain(O, P, tap.deps), 'not-now', 'not in the book any more: no word about the network');
  assert.equal(tap.log.includes('recipient'), true, 'a tap goes past the gap');
  const broken = world(true);
  broken.deps.send.unanswered = async () => { throw new Error('locked'); };
  assert.deepEqual([await linkIsUnfinished(O, P, broken.deps), await sendSetAgain(O, P, broken.deps)], [false, 'not-now']);
});

test('A3b a tap for one person asks for nobody else, also when another person\'s set is due right now; an event asks for both', async () => {
  const Q = 'd'.repeat(64);
  const asked = async (run: (deps: SetEventDeps) => Promise<unknown>): Promise<string[]> => {
    const w = world(true);
    const peers: string[] = [];
    w.deps.send.unanswered = async () => [{ peer: Q, passId: 'e'.repeat(32), sentAt: null, copies: 0 }, { peer: P, passId: 'c'.repeat(32), sentAt: null, copies: 0 }];
    w.deps.send.recipient = async (_o, peer) => { peers.push(peer); return null; };
    await run(w.deps);
    return peers;
  };
  assert.deepEqual(await asked((d) => sendSetAgain(O, P, d)), [P]);
  assert.deepEqual(await asked((d) => sendSetsOnEvent(O, d)), [Q, P], 'control: both are due');
});

test('A4 the app sends on open, on coming back and on the network; the Gate sends after the commit without waiting for it', () => {
  const page = readFileSync('app/page.tsx', 'utf8'), gate = readFileSync('src/components/GrowGatePanel.tsx', 'utf8');
  const effect = page.slice(page.indexOf('const handle = startLiveBookPolling(identity, appPollGate());'), page.indexOf('handle.stop();'));
  assert.equal(effect.match(/void sendSetsOnEvent\(owner\);/g)?.length, 2);
  assert.match(effect, /=== 'visible'\) onWake\(\);/);
  assert.match(effect, /addEventListener\('focus', onWake\);\s*window\.addEventListener\('online', onWake\);/);
  assert.match(gate, /more, \{\}\);\s*\}\)\.then\(\(road\) => \{\s*void sendSetAfterAdmit\(ownerFp, road\);/);
  assert.doesNotMatch(readFileSync('src/lib/trust/giver-set-again.ts', 'utf8'), /setInterval/);
});

test('A5 the words claim only what the app knows', async () => {
  const c = await import('@/components/contacts/link-unfinished-copy');
  assert.equal(c.linkUnfinishedLine('Ana'), "The link with Ana isn't finished yet. svrnty hasn't heard back from their phone.");
  assert.deepEqual([c.LINK_SEND_AGAIN, c.LINK_SENT, c.LINK_SEND_FAILED], ['Send again', 'Sent.', "Couldn't send. Check your connection, or try again in a little while."]);
  assert.equal(c.linkStaysLine('Ana'), 'If this stays, send Ana a new invite.');
  const notice = readFileSync(new URL('../../components/contacts/LinkUnfinishedNotice.tsx', import.meta.url), 'utf8');
  assert.ok(notice.includes('{said === LINK_SENT ? `${LINK_SENT} ${linkStaysLine(name)}` : said}'), 'said only after a Send again that went out');
  assert.match(readFileSync('src/components/contacts/ContactDetailDialog.tsx', 'utf8'), /<LinkUnfinishedNotice key=\{contact\.fingerprint\} owner=\{ownerFingerprint\} peer=\{contact\.fingerprint\}/);
});
