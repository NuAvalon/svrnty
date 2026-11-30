// Run: npx tsx --test src/components/contact-update-send-copy.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { contactUpdateSendMessage } from './contact-update-send-copy';

const skip = (reason: 'no-pq-kem' | 'no-public-key') => ({ fingerprint: 'fp', reason }) as never;

test('S14: a no-pq-kem skip names the updated-card remedy (security upgrade), NOT "no key"', () => {
  const r = contactUpdateSendMessage({ deposited: ['m1'], skipped: [skip('no-pq-kem'), skip('no-pq-kem')], failed: [] });
  assert.equal(r.ok, true);
  assert.match(r.message, /2 contacts need to share an updated contact card \(security upgrade\) \(not sent\)/);
  assert.doesNotMatch(r.message, /no key/i);
});

test('a real missing key is still "no key", and the two causes are counted separately', () => {
  const r = contactUpdateSendMessage({ deposited: ['m1'], skipped: [skip('no-pq-kem'), skip('no-public-key')], failed: [{ mailbox_id: 'x', status: 503 }] });
  assert.match(r.message, /1 contact needs to share an updated contact card \(security upgrade\) \(not sent\)/);
  assert.match(r.message, /1 skipped \(no key yet\)/);
  assert.match(r.message, /1 failed \(retry\)/);
});

test('nothing delivered: not ok, reasons listed, saved-locally line kept', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [skip('no-pq-kem')], failed: [] });
  assert.equal(r.ok, false);
  assert.match(r.message, /^Couldn't deliver: 1 contact needs to share an updated contact card \(security upgrade\)\. Saved locally/);
});

test('claim-safe wording: never quantum-safe / PQ-secure before the Nov-5 gate', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [skip('no-pq-kem')], failed: [] });
  assert.doesNotMatch(r.message, /quantum|PQ-secure|post-quantum/i);
});


test('a blocked skip is never described as a missing key', () => {
  const r = contactUpdateSendMessage({ deposited: ['m'], skipped: [{ fingerprint: 'F', reason: 'blocked' }], failed: [] });
  assert.equal(r.ok, true);
  assert.equal(r.message, 'Sent to 1 contact, 1 blocked or removed (not sent).');
});

test('blocked and missing keys are counted separately', () => {
  const r = contactUpdateSendMessage({ deposited: ['m'], skipped: [{ fingerprint: 'F', reason: 'blocked' }, { fingerprint: 'G', reason: 'no-public-key' }], failed: [] });
  assert.equal(r.message, 'Sent to 1 contact, 1 blocked or removed (not sent), 1 skipped (no key yet).');
});

test('nothing sent because everyone was blocked: no advice to try again', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [{ fingerprint: 'F', reason: 'blocked' }], failed: [] });
  assert.equal(r.ok, false);
  assert.equal(r.message, 'Not sent: 1 contact is blocked or removed.');
});

test('nothing sent with mixed causes keeps the retry line and names the blocked count', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [{ fingerprint: 'F', reason: 'blocked' }], failed: [{ mailbox_id: 'm', status: 500 }] });
  assert.equal(r.ok, false);
  assert.equal(r.message, "Couldn't deliver: 1 blocked or removed, 1 failed. Saved locally — try Send again later for the 1 that failed.");
});

test('the retry line counts only the ones that failed, because a blocked contact is refused every time', () => {
  const r = contactUpdateSendMessage({
    deposited: [],
    skipped: [{ fingerprint: 'F', reason: 'blocked' }, { fingerprint: 'G', reason: 'blocked' }],
    failed: [{ mailbox_id: 'm', status: 500 }],
  });
  assert.equal(r.message, "Couldn't deliver: 2 blocked or removed, 1 failed. Saved locally — try Send again later for the 1 that failed.");
});

test('when nothing is blocked the retry line stays as it was', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [], failed: [{ mailbox_id: 'm', status: 500 }] });
  assert.equal(r.message, "Couldn't deliver: 1 failed. Saved locally — try Send again later.");
});

// ---- 4d-3a: a recipient the v2 route HELD (a local fault, e.g. an unreadable store for one cycle) is "not sent (retry)": never "no key", never "blocked" ----
// Wording: the copy owner ("not sent" is what the sender needs: it did not go and they can send again; no "yet", no cause, not "held back").
const heldSkip = () => ({ fingerprint: 'fp', reason: 'held' }) as never;
const blockedSkip = () => ({ fingerprint: 'fp', reason: 'blocked' }) as never;

test('H1 a held recipient is counted on its own and rendered "not sent (retry)": success branch', () => {
  const one = contactUpdateSendMessage({ deposited: ['m'], skipped: [heldSkip()], failed: [] });
  assert.equal(one.ok, true);
  assert.equal(one.message, 'Sent to 1 contact, 1 not sent (retry).');
  const two = contactUpdateSendMessage({ deposited: ['m'], skipped: [heldSkip(), heldSkip()], failed: [{ mailbox_id: 'x', status: 503 }] });
  assert.equal(two.message, 'Sent to 1 contact, 2 not sent (retry), 1 failed (retry).', 'held and failed are separate counts; held comes first');
});

test('H2 nothing delivered, only held: "Couldn\'t deliver: N not sent. Saved locally — try Send again later."; with a failure; with a blocked contact the retry suffix names what a retry CAN help', () => {
  assert.equal(contactUpdateSendMessage({ deposited: [], skipped: [heldSkip(), heldSkip()], failed: [] }).message, "Couldn't deliver: 2 not sent. Saved locally — try Send again later.");
  assert.equal(contactUpdateSendMessage({ deposited: [], skipped: [heldSkip(), heldSkip()], failed: [{ mailbox_id: 'x', status: 'network-error' }] }).message, "Couldn't deliver: 2 not sent, 1 failed. Saved locally — try Send again later.");
  const withBlocked = contactUpdateSendMessage({ deposited: [], skipped: [blockedSkip(), heldSkip(), heldSkip()], failed: [] });
  assert.equal(withBlocked.ok, false);
  assert.equal(withBlocked.message, "Couldn't deliver: 1 blocked or removed, 2 not sent. Saved locally — try Send again later for the 2 that did not go.");
  assert.equal(contactUpdateSendMessage({ deposited: [], skipped: [blockedSkip()], failed: [] }).message, 'Not sent: 1 contact is blocked or removed.', 'the blocked-only line is unchanged');
  assert.equal(contactUpdateSendMessage({ deposited: [], skipped: [blockedSkip(), heldSkip()], failed: [] }).ok, false, 'a held recipient next to a blocked one is NOT the blocked-only line');
});

test('H3 a held recipient is NEVER described as a missing key or as blocked, and never promised: no "no key", no "blocked" for them, no "yet", no cause', () => {
  for (const r of [
    contactUpdateSendMessage({ deposited: ['m'], skipped: [heldSkip()], failed: [] }),
    contactUpdateSendMessage({ deposited: [], skipped: [heldSkip()], failed: [] }),
    contactUpdateSendMessage({ deposited: ['m'], skipped: [heldSkip(), skip('no-public-key')], failed: [] }),
  ]) {
    assert.doesNotMatch(r.message.replace(/\d+ skipped \(no key yet\)/, ''), /no key|blocked|yet|held|store|latch|route/i, r.message);
  }
  const mixed = contactUpdateSendMessage({ deposited: ['m'], skipped: [heldSkip(), skip('no-public-key'), skip('no-pq-kem'), blockedSkip()], failed: [] });
  assert.match(mixed.message, /1 skipped \(no key yet\)/, 'the real missing key is still counted as such, and ONLY that one');
  assert.match(mixed.message, /1 not sent \(retry\)/);
  assert.match(mixed.message, /1 blocked or removed \(not sent\)/);
  assert.match(mixed.message, /1 contact needs to share an updated contact card/);
});

// the copy owner: the lines with ALL FOUR kinds present, pasted in full, and "for the N that did not go" pinned to N = held + failed (everything a retry can help), never held alone, never counting blocked.
const failedOne = [{ mailbox_id: 'x', status: 503 as number | string }];

test('H4 nothing delivered, blocked 1 + held 2 + failed 1: the FULL line, and the retry suffix counts held + failed (3), never held alone (2) and never blocked (4)', () => {
  const r = contactUpdateSendMessage({ deposited: [], skipped: [blockedSkip(), heldSkip(), heldSkip()], failed: failedOne });
  assert.equal(r.ok, false);
  assert.equal(r.message, "Couldn't deliver: 1 blocked or removed, 2 not sent, 1 failed. Saved locally — try Send again later for the 3 that did not go.");
  // N = held + failed, for several combinations (a retry can help the held and the failed, never the blocked)
  for (const [h, f] of [[1, 0], [1, 1], [2, 1], [3, 2], [0, 2]] as const) {
    const m = contactUpdateSendMessage({ deposited: [], skipped: [blockedSkip(), ...Array.from({ length: h }, heldSkip)], failed: Array.from({ length: f }, () => failedOne[0]) }).message;
    if (h === 0) assert.match(m, new RegExp(`for the ${f} that failed\\.$`), `held 0, failed ${f}: the existing wording is unchanged`);
    else assert.match(m, new RegExp(`for the ${h + f} that did not go\\.$`), `held ${h}, failed ${f}: N is held + failed`);
  }
});

test('H5 something delivered, with a blocked contact, held 2 and failed 1: the FULL success line', () => {
  const r = contactUpdateSendMessage({ deposited: ['m'], skipped: [blockedSkip(), heldSkip(), heldSkip()], failed: failedOne });
  assert.equal(r.ok, true);
  assert.equal(r.message, 'Sent to 1 contact, 1 blocked or removed (not sent), 2 not sent (retry), 1 failed (retry).');
});
