// Run: npx tsx --test src/components/joiner-meeting-wiring.test.ts
// Source pins for the meeting-invite road: verification before display, no ordinary-mailbox fallback, and the live gate.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const src = strip(readFileSync(new URL('./JoinerCeremony.tsx', import.meta.url), 'utf8'));

test('the invite package is verified before the peer card is drawn; failure returns before any write path', () => {
  const parse = src.indexOf('parseInvitePackage(decrypted)');
  const verify = src.indexOf('verifyInvitePackage(invitePkg');
  const peer = src.indexOf('setPeer({', verify);
  assert.ok(parse > 0 && verify > parse && peer > verify, 'parse -> verify -> draw order');
  const verdict = src.slice(verify, peer);
  assert.ok(verdict.includes("verdict.refused === 'other-server' ? OTHER_SERVER"));
  assert.ok(verdict.includes("verdict.refused === 'expired' ? INVITE_EXPIRED"));
  assert.ok(verdict.includes('INVITE_FRESH_LINK'));
  assert.equal((verdict.match(/return;/g) ?? []).length >= 2, true, 'refusals stop the mount');
});

test('behind the live switch a bare card is not an invite; off the switch the old road is unchanged', () => {
  const bare = src.indexOf('if (isMeetingInviteLive()) {', src.indexOf('} else {', src.indexOf('if (invitePkg) {')));
  assert.ok(bare > 0, 'the bare-card branch checks the switch');
  const slice = src.slice(bare, bare + 400);
  assert.ok(slice.includes('setError(INVITE_FRESH_LINK);'));
  assert.ok(slice.includes('return;'));
  assert.ok(src.indexOf('classifyImportedCard(parsed)', bare) > bare, 'the old classification stays after the gate');
});

test('the meeting answer never falls back to the ordinary giver mailbox, on either accept road', () => {
  const dep = src.slice(src.indexOf('async function depositMeetAnswer('), src.indexOf('export function JoinerCeremony'));
  assert.ok(dep.includes('sendMeetAnswer('));
  assert.doesNotMatch(dep, /depositJoinerResponse|deviceMailbox|device_mailbox/);
  const meetStart = src.indexOf("if (row === 'new' && peer.meet)");
  const meetRoad = src.slice(meetStart, src.indexOf("if (row === 'new') {", meetStart));
  assert.ok(meetRoad.includes('depositMeetAnswer('));
  assert.doesNotMatch(meetRoad, /depositJoinerResponse/);
  const blocked = src.slice(src.indexOf('const finishBlocked = useCallback('), src.indexOf('const notNow = '));
  assert.ok(blocked.includes('if (!peer.meet) void depositJoinerResponse'), 'a blocked-giver continue never sends a meeting answer');
});

test('waiting retries are wired to foreground and network return, behind the same switch', () => {
  const start = src.indexOf('if (!ownerFp || !isMeetingInviteLive()) return;');
  const effect = src.slice(start, src.indexOf('useEffect(() => {', start + 1));
  assert.ok(effect.includes('isMeetingInviteLive()'));
  assert.ok(effect.includes('sendMeetAnswersOnEvent(ownerFp)'));
  assert.ok(effect.includes("window.addEventListener('online', again)"));
  assert.ok(effect.includes("document.addEventListener('visibilitychange', again)"));
});

test('a known meeting giver is reclassified through the detached-card path, not as an ordinary signed card', () => {
  assert.ok(src.includes('card: invitePkg ?? parsed'), 'the whole verified package is kept, including true document fields');
  assert.ok(src.includes('peer.meet'));
  assert.ok(src.includes('classifyDetachedCard((peer.card as InvitePackage).card, peer.card as InvitePackage'));
  assert.ok(src.includes(': await classifyImportedCard(peer.card,'), 'ordinary cards keep the old path');
});

test('both meeting done roads wait for the local record step and bound only the post', () => {
  assert.ok(src.includes('meetAnswerOutcomeWithin'), 'the staged outcome helper is used');
  assert.equal((src.match(/meetAnswerOutcomeWithin\(\(afterRecord\) => depositMeetAnswer/g) ?? []).length, 2, 'new and known meeting roads');
  assert.doesNotMatch(src, /answerWithin\(depositMeetAnswer|answerWithin\(meetingSending\.outcome\)/, 'the time limit is never around the local record step');
});
