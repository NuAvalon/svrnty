// src/lib/sync/send-introduction.test.ts
// Introduce P2-A (#600): the INTRODUCER's deposit. Real signatures, real hybrid seal, and the recipient's real verifyIntroduction round trip.
// Fail-closed on every input the sender controls. Run: npx tsx --test src/lib/sync/send-introduction.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { buildIntroductionConsent, signIntroductionConsent, verifyIntroduction } from '@/lib/trust/introduction';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { asMailboxEnvelopePackage } from '@/lib/sync/hybrid-dual-read';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { buildIntroductionDeposit, sendIntroduction, type NewcomerCard } from './send-introduction';

let ivan: HybridRecipient, newt: HybridRecipient, rachel: HybridRecipient;
before(async () => {
  [ivan, newt, rachel] = [await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient()];
});

const NONCE = 'INTRO-P2A-1';
async function card(over: { recipientFp?: string; introducerFp?: string; displayName?: string; consentName?: string } = {}): Promise<NewcomerCard> {
  const consent = buildIntroductionConsent({
    introducedFp: newt.fingerprint, introducerFp: over.introducerFp ?? ivan.fingerprint, recipientFp: over.recipientFp ?? rachel.fingerprint,
    displayName: over.consentName ?? 'Newt', nonce: NONCE, ts: '2026-10-31T00:00:00Z',
  });
  const consentSignature = await signIntroductionConsent(consent, newt.privateKeyArmored, newt.passphrase, newt.pqSigSecretKey); // a canonical newcomer signs hybrid
  return {
    fingerprint: newt.fingerprint, publicKeyArmored: newt.publicKeyArmored, displayName: over.displayName ?? 'Newt',
    pqKemPublicKeyB64: newt.pqKemPublicKey, pqSigPublicKeyB64: newt.pqSigPublicKey, consent, consentSignature,
  };
}
const introducer = () => ({ fingerprint: ivan.fingerprint, privateKeyArmored: ivan.privateKeyArmored, passphrase: ivan.passphrase });
const target = (over: Partial<{ pqKemPublicKey: string | undefined }> = {}) => ({ fingerprint: rachel.fingerprint, publicKeyArmored: rachel.publicKeyArmored, pqKemPublicKey: rachel.pqKemPublicKey, ...over });
// the introducer's own entries: both people are shown, so the switch check lets these through (the switch itself is pinned in send-introduction-switches.test.ts)
const SHOWN = { newcomer: { metadata: { share_settings: { know_choice: 'shown' } } }, recipient: { metadata: { share_settings: { know_choice: 'shown' } } } };
const knowsIvan = (fp: string) => (fp === ivan.fingerprint ? { publicKeyArmored: ivan.publicKeyArmored } : null);

// A name the sealed blob cannot hold by chance: the blob's ciphertext is base64 text, which can spell a short word such as a four-letter name
// about once in a few thousand runs (it did, in CI) but never a space. A leak of the real name would still be found.
const D1_NAME = 'Newt Scamander-Example';
test('D1 the deposit is a HYBRID package addressed to the recipient mailbox, and the relay-visible blob contains no name or fingerprint', async () => {
  const dep = await buildIntroductionDeposit(introducer(), await card({ displayName: D1_NAME, consentName: D1_NAME }), target(), 'met at the conference', SHOWN);
  assert.ok(dep);
  assert.equal(dep.mailbox_id, deriveMailboxId(rachel.fingerprint));
  assert.ok(asMailboxEnvelopePackage(dep.blob), 'a MailboxEnvelopePackage, not armored OpenPGP');
  for (const leak of [D1_NAME, 'Scamander-Example', 'met at the conference', newt.fingerprint, ivan.fingerprint]) assert.equal(dep.blob.includes(leak), false, `blob must not contain ${leak.slice(0, 12)}`);
});

test('D2 ROUND TRIP: Rachel opens it with her mailbox secrets and verifyIntroduction surfaces Newt as KNOWN, introduced by Ivan', async () => {
  const dep = await buildIntroductionDeposit(introducer(), await card(), target(), 'met at the conference', SHOWN);
  const p = await verifyIntroduction(dep!.blob, { fingerprint: rachel.fingerprint, hybrid: rachel.hybrid }, knowsIvan, { nowMs: Date.parse('2026-11-01T00:00:00Z') }); // the fixture consent is dated 2026-10-31
  assert.ok(p);
  assert.equal(p.fingerprint, newt.fingerprint);
  assert.equal(p.introducedByFingerprint, ivan.fingerprint);
  assert.equal(p.displayName, 'Newt');
  assert.equal(p.nonce, NONCE);
});

test('D3 NEG (HNDL): a recipient with NO ML-KEM key gets no deposit, no request is made, and the result says encrypt-failed', async () => {
  const calls: string[] = [];
  const fetchImpl = (async (u: unknown) => { calls.push(String(u)); return new Response('{}', { status: 200 }); }) as typeof fetch;
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), target({ pqKemPublicKey: undefined }), 'x', SHOWN), null);
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), target({ pqKemPublicKey: '' }), 'x', SHOWN), null);
  const r = await sendIntroduction(introducer(), await card(), target({ pqKemPublicKey: undefined }), 'x', SHOWN, { fetchImpl });
  assert.deepEqual(r, { ok: false, status: 'encrypt-failed' });
  assert.deepEqual(calls, []);
});

test('D4 NEG (survivor-safety S1): a consent harvested for ANOTHER recipient, or ANOTHER introducer, or signed under a DIFFERENT name, produces no deposit', async () => {
  assert.equal(await buildIntroductionDeposit(introducer(), await card({ recipientFp: ivan.fingerprint }), target(), 'x', SHOWN), null, 'consent names a different recipient');
  assert.equal(await buildIntroductionDeposit(introducer(), await card({ introducerFp: rachel.fingerprint }), target(), 'x', SHOWN), null, 'consent names a different introducer');
  assert.equal(await buildIntroductionDeposit(introducer(), await card({ displayName: 'Deadname', consentName: 'Newt' }), target(), 'x', SHOWN), null, 'introducer renames Newt to a name they did not consent to');
});

test('D5 NEG: a recipient with no fingerprint or no key yields no deposit (never throws to the UI)', async () => {
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), { fingerprint: '', publicKeyArmored: rachel.publicKeyArmored, pqKemPublicKey: rachel.pqKemPublicKey }, 'x', SHOWN), null);
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), { fingerprint: rachel.fingerprint, publicKeyArmored: '', pqKemPublicKey: rachel.pqKemPublicKey }, 'x', SHOWN), null);
  assert.equal(await buildIntroductionDeposit(introducer(), await card(), { fingerprint: rachel.fingerprint, publicKeyArmored: 'not a key', pqKemPublicKey: rachel.pqKemPublicKey }, 'x', SHOWN), null);
});

test('S1 sendIntroduction POSTs {mailbox_id, blob} to <relay>/envelope once and reports the status; a refusal and a network failure are results, not throws', async () => {
  const seen: Array<{ url: string; body: string }> = [];
  const mk = (status: number | 'throw') => (async (u: unknown, i?: RequestInit) => {
    seen.push({ url: String(u), body: String(i?.body) });
    if (status === 'throw') throw new TypeError('fetch failed');
    return new Response('{}', { status });
  }) as typeof fetch;
  const ok = await sendIntroduction(introducer(), await card(), target(), 'x', SHOWN, { fetchImpl: mk(200), relayBase: 'http://relay.test/api/relay' });
  assert.deepEqual(ok, { ok: true, status: 200 });
  assert.equal(seen[0].url, 'http://relay.test/api/relay/envelope');
  const sent = JSON.parse(seen[0].body) as { mailbox_id: string; blob: string };
  assert.equal(sent.mailbox_id, deriveMailboxId(rachel.fingerprint));
  assert.deepEqual((await sendIntroduction(introducer(), await card(), target(), 'x', SHOWN, { fetchImpl: mk(429) })), { ok: false, status: 429 });
  assert.deepEqual((await sendIntroduction(introducer(), await card(), target(), 'x', SHOWN, { fetchImpl: mk('throw') })), { ok: false, status: 'network-error' });
  assert.equal(seen.length, 3);
});

test('D6 NEG: a newcomer card without BOTH PQ keys yields no deposit and no request (the recipient recomputes the 64-hex id from them and would drop it silently)', async () => {
  const calls: string[] = [];
  const fetchImpl = (async (u: unknown) => { calls.push(String(u)); return new Response('{}', { status: 200 }); }) as typeof fetch;
  for (const drop of [{ pqKemPublicKeyB64: undefined }, { pqSigPublicKeyB64: undefined }, { pqKemPublicKeyB64: undefined, pqSigPublicKeyB64: undefined }]) {
    const c = { ...(await card()), ...drop };
    assert.equal(await buildIntroductionDeposit(introducer(), c, target(), 'x', SHOWN), null, JSON.stringify(Object.keys(drop)));
    assert.deepEqual(await sendIntroduction(introducer(), c, target(), 'x', SHOWN, { fetchImpl }), { ok: false, status: 'encrypt-failed' });
  }
  assert.deepEqual(calls, [], 'nothing was sent');
});

test('D7 NEG: a recipient or introducer fingerprint that is not exactly canonical yields no deposit, even when the consent names the same spelling (control: the canonical form deposits)', async () => {
  const upperR = rachel.fingerprint.toUpperCase();
  assert.notEqual(upperR, rachel.fingerprint);
  assert.equal(
    await buildIntroductionDeposit(introducer(), await card({ recipientFp: upperR }), { ...target(), fingerprint: upperR }, 'x', SHOWN),
    null,
    'recipient in upper case: envelope, consent and target all agree, so only the canonical-form check can refuse it',
  );
  const upperI = ivan.fingerprint.toUpperCase();
  assert.equal(
    await buildIntroductionDeposit({ ...introducer(), fingerprint: upperI }, await card({ introducerFp: upperI }), target(), 'x', SHOWN),
    null,
    'introducer in upper case, same reasoning',
  );
  assert.ok(await buildIntroductionDeposit(introducer(), await card(), target(), 'x', SHOWN), 'control: the canonical form still deposits');
});
