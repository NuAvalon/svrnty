// src/lib/sync/send-introduction-switches.test.ts
// An introduction names two people to each other. The introducer's own "show as someone I know" switch must allow BOTH
// the person introduced and the person introduced to (mayLeave on each), checked INSIDE buildIntroductionDeposit with
// both entries as required input, so a first caller cannot forget it. A refusal looks like every other refusal: no deposit,
// the same status, nothing sent, no sentence and no count.
//
// Run: node --import tsx --test src/lib/sync/send-introduction-switches.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { buildIntroductionConsent, signIntroductionConsent } from '@/lib/trust/introduction';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { buildIntroductionDeposit, sendIntroduction, type NewcomerCard } from './send-introduction';

let ivan: HybridRecipient, newt: HybridRecipient, rachel: HybridRecipient;
before(async () => { [ivan, newt, rachel] = [await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient()]; });

async function card(): Promise<NewcomerCard> {
  const consent = buildIntroductionConsent({ introducedFp: newt.fingerprint, introducerFp: ivan.fingerprint, recipientFp: rachel.fingerprint, displayName: 'Newt', nonce: 'SW-1', ts: '2026-10-31T00:00:00Z' });
  const consentSignature = await signIntroductionConsent(consent, newt.privateKeyArmored, newt.passphrase, newt.pqSigSecretKey);
  return { fingerprint: newt.fingerprint, publicKeyArmored: newt.publicKeyArmored, displayName: 'Newt', pqKemPublicKeyB64: newt.pqKemPublicKey, pqSigPublicKeyB64: newt.pqSigPublicKey, consent, consentSignature };
}
const introducer = () => ({ fingerprint: ivan.fingerprint, privateKeyArmored: ivan.privateKeyArmored, passphrase: ivan.passphrase });
const target = () => ({ fingerprint: rachel.fingerprint, publicKeyArmored: rachel.publicKeyArmored, pqKemPublicKey: rachel.pqKemPublicKey });

const shown = { metadata: { share_settings: { know_choice: 'shown' } } };
const STATES: Record<string, unknown> = {
  'never asked': { metadata: { share_settings: {} } },
  'no metadata': {},
  private: { metadata: { share_settings: { know_choice: 'private', per_contact_private: true } } },
  pending: { metadata: { share_settings: { know_choice: 'pending' } } },
  blocked: { blocked: true, metadata: { share_settings: { know_choice: 'shown' } } },
  'unreadable switch': { metadata: { share_settings: 'garbage' } },
  'not a record': null,
};

test('W1 control: both people shown -> a deposit', async () => {
  assert.ok(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', { newcomer: shown, recipient: shown }));
});

for (const [name, entry] of Object.entries(STATES)) {
  test(`W2 the person introduced is ${name}, the recipient is shown -> no deposit`, async () => {
    assert.equal(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', { newcomer: entry, recipient: shown }), null);
  });
  test(`W3 the recipient is ${name}, the person introduced is shown -> no deposit`, async () => {
    assert.equal(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', { newcomer: shown, recipient: entry }), null);
  });
}

test('W4 the switches are required: none given -> no deposit, nothing thrown', async () => {
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', undefined as never), null);
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', {} as never), null);
});

test('W5 a refusal by a switch has the SAME shape as any other refusal, and nothing is posted', async () => {
  let posts = 0;
  const fetchImpl = (async () => { posts += 1; return new Response('', { status: 200 }); }) as unknown as typeof fetch;
  const hiddenN = await sendIntroduction(introducer(), await card(), target(), 'x', { newcomer: STATES.private, recipient: shown }, { fetchImpl });
  const hiddenR = await sendIntroduction(introducer(), await card(), target(), 'x', { newcomer: shown, recipient: STATES.private }, { fetchImpl });
  const noKey = await sendIntroduction(introducer(), await card(), { ...target(), pqKemPublicKey: undefined }, 'x', { newcomer: shown, recipient: shown }, { fetchImpl });
  assert.deepEqual(hiddenN, hiddenR);
  assert.deepEqual(hiddenN, noKey, 'one refusal shape for everything');
  assert.equal(posts, 0);
  const ok = await sendIntroduction(introducer(), await card(), target(), 'x', { newcomer: shown, recipient: shown }, { fetchImpl });
  assert.equal(ok.ok, true);
  assert.equal(posts, 1);
});

test('W6 the other road is unused: nothing imports SignalSender or introduceSignal beyond their own files', () => {
  const hits: string[] = [];
  for (const f of ['src', 'app'].flatMap((top) => (readdirSync(top, { recursive: true }) as string[]).map((n) => `${top}/${n}`))) {
    if (!/\.tsx?$/.test(f) || /\.test\.tsx?$/.test(f)) continue;
    const t = readFileSync(f, 'utf8');
    if (/\bSignalSender\b/.test(t) && f !== 'src/components/SignalSender.tsx') hits.push(`${f}: SignalSender`);
    if (/\bintroduceSignal\b/.test(t) && f !== 'src/lib/trust/signals.ts' && f !== 'src/lib/trust/index.ts') hits.push(`${f}: introduceSignal`);
  }
  assert.deepEqual(hits, []);
});
