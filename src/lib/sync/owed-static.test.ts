// src/lib/sync/owed-static.test.ts
// W2 copy/seam pins that do not need a DOM: exact user-facing sentences, no secret-bearing logs, the named constants,
// and the poll/unlock roads that keep the durable queue moving.
// Run: node --import tsx --test src/lib/sync/owed-static.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as ts from 'typescript';

const dialog = readFileSync('src/components/identity/ContactMethodReviseDialog.tsx', 'utf8');
const frontend = readFileSync('src/components/SoverentityFrontend.tsx', 'utf8');
const live = readFileSync('src/lib/sync/owed-live.ts', 'utf8');
const model = readFileSync('src/lib/contacts/owed-updates.ts', 'utf8');
const history = readFileSync('src/lib/sync/owed-history.ts', 'utf8');
const historyPanel = readFileSync('src/components/identity/MethodHistoryPanel.tsx', 'utf8');
const poll = readFileSync('src/lib/sync/live-book-poll.ts', 'utf8');
const store = readFileSync('src/lib/identity/client-store.ts', 'utf8');

test('W2-COPY the seven screen lines and three history lines are present exactly, with the relay hold read by name', () => {
  for (const needle of [
    'Sent to {liveStatusCounts?.accepted ?? status.deposited} of {liveStatusCounts?.total ?? (status.owedTotal ?? selectedPeopleCount)}. The other {liveStatusCounts?.waiting ?? Math.max(0, (status.owedTotal ?? selectedPeopleCount) - status.deposited)} are sent while svrnty is open.',
    "Sent means it&apos;s waiting in their mailbox. A phone that stays off for more than {holdDays} days misses it.",
    "Paused: the relay isn&apos;t taking more right now. svrnty tries again in {formatNextTryIn(retryAt, nowMs)}.",
    'Not sent yet to {owedCount}. Keep svrnty open to finish.',
    "Don&apos;t send to the rest",
    "{owedCount} people won&apos;t get this change. {someMayHaveIt ? mayAlreadyHaveLine('details') : 'They keep your old details.'}",
    ' people are still waiting for your {fieldName} ',
    'Keep sending it to them?',
    " people won't get it. ${someMayHaveIt ? mayAlreadyHaveLine('details') : 'They keep the details they had.'}",
    'Waiting for your answer: keep sending your {fieldName} ',
    '{unselectedWaitingLine(notSelectedEarlier, notSelectedMayHaveIt)}',
  ]) assert.ok(dialog.includes(needle), needle);
  assert.ok(dialog.includes('RELAY_ENVELOPE_HOLD_MS'), 'the day count is read from the named constant');
  assert.ok(historyPanel.includes("`Sent your new ${field} to ${bookName || 'Unnamed'}.`"));
  assert.ok(historyPanel.includes("`Not sent your new ${field} to ${bookName || 'Unnamed'}.`"));
  assert.ok(historyPanel.includes("`svrnty stopped trying after 14 days. ${people} people didn't get your new ${field}.`"));
  assert.ok(history.includes('owedOutcome: { result:'), 'history stores structured outcomes, not rendered names');
  assert.doesNotMatch(history, /nameOf|getAllContacts|Sent your new|Not sent your new/, 'neither owed row nor history row stores a rendered contact name');
});

test('R8-L-ESCAPED-SHOWN-WORDS every escaped shown line decodes to the agreed plain words', () => {
  const source = ts.createSourceFile('ContactMethodReviseDialog.tsx', dialog, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const decode = (text: string) => text.replace(/&apos;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&').trim().replace(/\s+/g, ' ');
  const shown: string[] = [];
  const walk = (node: ts.Node): void => {
    if (ts.isJsxText(node) && /&(?:apos|quot|amp);/.test(node.text)) shown.push(decode(node.text));
    ts.forEachChild(node, walk);
  };
  walk(source);
  assert.deepEqual(shown, [
    "Paused: the relay isn't taking more right now. svrnty tries again in",
    "Don't send to the rest",
    "people won't get this change.",
    "Don't send to the rest",
    "Sent means it's waiting in their mailbox. A phone that stays off for more than",
  ]);
});

test('W2-LOGS the queue implementation has no console/log call that could carry a name, value, person id or relay body', () => {
  for (const [name, text] of Object.entries({ live, model, history })) {
    assert.doesNotMatch(text, /\bconsole\s*\.|logger\s*\.|log\s*\(/, name);
  }
  assert.doesNotMatch(live, /429[\s\S]{0,160}(console|logger|log\s*\()/, 'the planted fault: logging the recipient id on a 429');
});

test('W2-SEAMS the named constants, row-first send, lock-shared version bump, poll pump and identity-data deletion are wired', () => {
  assert.match(model, /export const QUEUE_PER_MINUTE = 4;/);
  assert.doesNotMatch(model + live, /GIVE_UP|giveUp|givenUp/, 'nobody is given up by themselves');
  assert.ok(/<OwedStillPending key=\{identity\.identity\.fingerprint\} ownerFingerprint=/.test(frontend), 'the still-pending question is on the identity panel, one per identity');
  assert.match(readFileSync('src/lib/sync/send-contact-update.ts', 'utf8'), /export const CONTACT_UPDATE_DEPOSIT_TIMEOUT_MS = 30_000;/);
  const prepare = frontend.indexOf('await prepareOwedSend(');
  const deposit = frontend.indexOf('await sendContactUpdate(', prepare);
  assert.ok(prepare >= 0 && deposit > prepare, 'the durable row is written before first deposits');
  assert.ok(frontend.includes('partitionOwedAudience'), 'Send excludes keyless people before queueing or counting n');
  assert.ok(dialog.includes('owedLiveCounts'), 'the L1 count is computed from the live exact row, not frozen first-batch numbers');
  assert.ok(frontend.includes('nextCardVersionLocked'), 'Send takes its version through the shared locked helper');
  assert.ok(/export async function nextCardVersionLocked[\s\S]*?withCardVersionLock/.test(live), 'the locked helper really enters the round runner\'s version lock');
  assert.ok(frontend.includes('openSessionStamp() !== attemptStamp'), 'a first-send answer that lands after lock or identity change writes nothing');
  assert.ok(poll.includes('pumpOwedUpdates'), 'the queue runs beside the living-book poll');
  assert.ok(store.includes('owedPersonLeaveRows'), 'Block/Remove join the owed-row deletion into their own compare-and-commit');
  assert.ok(store.includes('[...expects, ...x.expects, ...owed.expects]') && store.includes('[...ops, ...x.ops, ...owed.ops]'), 'the Block compare set and write set are one commit');
  assert.ok(store.includes('expected.push(...owed.expects)') && store.includes('ops.push(...owed.ops)'), 'the Remove compare set and write set are one commit');
});

test('W2-QUESTION-GATE Save asks before it writes when another value would strand an older owed value', () => {
  const save = dialog.slice(dialog.indexOf('const handleSaveLocal'), dialog.indexOf('const handleSend'));
  const ask = save.indexOf('setOwedAnswer({ ...waiting, action: \'save\'');
  const write = save.indexOf('await onLocalSave(kind, cleaned);');
  assert.ok(ask >= 0 && write > ask, 'the exact-method/value question comes before the write');
  assert.ok(save.includes('if (!answered)'), 'an explicit answer is the only way past the question');
  assert.doesNotMatch(save, /prepareOwedSend|sendFn\s*\(/, 'Save on this device never puts the value in the send queue');
});


test('W2-J-NO-SEND-QUESTION Send does not ask the keep-sending question that its newer value would make meaningless', () => {
  const start = dialog.indexOf('const handleSend');
  const end = dialog.indexOf('const nothingToSave', start);
  const send = dialog.slice(start, end);
  assert.ok(start >= 0 && end > start, 'handleSend found');
  assert.doesNotMatch(send, /setOwedAnswer\s*\(|[^A-Za-z]owedQuestion\s*\?|Keep sending/, 'the question belongs only to Save and to a card changed elsewhere');
});


test('X/W2-M-NO-REPLACE-OPT-IN makeUpdate has no unreadable-replacement opt-in; the owed row guards writes itself', () => {
  assert.equal(store.includes('replaceUnreadable'), false, 'the client-store no longer carries the opt-in parameter');
  assert.equal(readFileSync('src/lib/trust/suppression-restore.ts', 'utf8').includes('replaceUnreadable'), false, 'the pure update loop no longer carries it either');
  const owedUpdate = store.slice(store.indexOf('export const updateOwedUpdates'), store.indexOf('export const OWED_UPDATE_SET_ASIDE_RULES'));
  assert.ok(owedUpdate.includes('outside a new Send'), 'ordinary mutations still refuse unreadable rows themselves');
  assert.ok(store.includes('owed-updates: only a new Send may set aside exact unreadable sealed bytes after the owner key is proven'));
});

test('W2-R3-SEAMS round-three invariants stay wired: first-batch lock, filtered outcomes, due-time display and writer validation', () => {
  assert.ok(frontend.includes('withInitialOwedSendLock'), 'the first batch enters the round exclusion while it deposits and settles');
  const lockAt = frontend.indexOf('withInitialOwedSendLock(fp');
  const prepareAt = frontend.indexOf('await prepareOwedSend(', lockAt);
  const depositAt = frontend.indexOf('await sendContactUpdate(', prepareAt);
  const settleAt = frontend.indexOf('await settleInitialOwedSend(', depositAt);
  assert.match(frontend.slice(depositAt, settleAt), /const notSent = new Set\(people\.filter\(\(person\) => result\.skipped\.some\(\(skip\) => skip\.fingerprint === person\)\)\);/, 'only a skip the send reports is a letter that never left');
  assert.match(frontend.slice(settleAt, settleAt + 160), /unanswered, notSent, dropped \}\)/);
  assert.ok(lockAt >= 0 && prepareAt > lockAt && depositAt > prepareAt && settleAt > depositAt, 'the row write, deposits and settlement are inside that lock');
  assert.ok(frontend.includes('settled.accepted') && frontend.includes('settled.refused'), 'first-batch history writes only outcomes whose exact row entry still existed');
  assert.ok(dialog.includes('return row.queue_next_at && !storedRetryTimeDue(row.queue_next_at, nowMs, \'queue\')'), 'a corrected-clock stored retry time follows the queue rule and is not shown as a future wait');
  const ordinary = store.slice(store.indexOf('export const updateOwedUpdates'), store.indexOf('export const OWED_UPDATE_SET_ASIDE_RULES'));
  const forSend = store.slice(store.indexOf('export async function updateOwedUpdatesForSend'), store.indexOf('function owedUpdatesSettingKey', store.indexOf('export async function updateOwedUpdatesForSend')));
  assert.ok(ordinary.includes('parseOwedUpdatesRow(decision.write)'), 'the ordinary writer runs the reader over every row before sealing');
  assert.ok(forSend.includes('parseOwedUpdatesRow(decision.write)'), 'the Send writer runs the same validation before sealing');
});


test('W2-B-VERSION-TXN the card-version bump is one IndexedDB readwrite transaction, not a whole-record load/store', () => {
  const start = store.indexOf('export async function bumpIdentityCardVersion');
  const end = store.indexOf('export async function loadIdentity', start);
  const body = store.slice(start, end);
  assert.ok(body.includes("rwTx(db, 'identities')"), 'the read and write are one readwrite transaction');
  assert.equal((body.match(/store\.put\(/g) ?? []).length, 1, 'exactly one put in that transaction');
  assert.doesNotMatch(body, /loadIdentity|storeIdentity/, 'the bump never round-trips the whole identity through the unsafe writers');
});

test('W2-D-NO-LOCK-WAIT the round runner never sleeps or waits inside its round lock', () => {
  const start = live.indexOf('export async function runOwedRound');
  const end = live.indexOf('/** The production owner signer', start);
  const body = live.slice(start, end);
  assert.doesNotMatch(body, /ports\.sleep\(|\bawait\s+sleep\s*\(/, 'a due wait ends the round; the poll starts the next one');
});


test('R4-LIVE-COUNT-NO-DEPOSITED-FALLBACK the live count has no deposited-minus-waiting input or formula to resurrect', () => {
  const start = model.indexOf('export function owedLiveCounts');
  const end = model.indexOf('export function copyRow', start);
  const body = model.slice(start, end);
  assert.equal(body.includes('deposited'), false, 'the count input no longer carries a deposited number');
  assert.equal(body.includes('Math.min'), false, 'the old fallback formula is gone');
});

test('R5-H-DIALOG-WIRING the live count takes accepted retry people through the overtaken-value rule', () => {
  assert.ok(dialog.includes('acceptedAnswerPeopleForLiveCount(readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).value, method, status.owedValue)'), 'the dialog uses the same sent-line rule as the outcome writer');
});

test('R4-ANSWER-REFUSALS both answer taps keep their question/control open and show the refusal beside it', () => {
  const answer = dialog.slice(dialog.indexOf('const answerOwedQuestion = async'), dialog.indexOf('const stopRest = async'));
  assert.ok(answer.includes('if (!write.ok)'), 'the answer write is checked');
  assert.ok(answer.indexOf('if (!write.ok)') < answer.indexOf('setOwedAnswer(null);'), 'a refused answer returns before the question is cleared');
  assert.ok(answer.indexOf('if (!write.ok)') < answer.indexOf('owedQuestionAnswered.current = true;'), 'a refused answer is not counted as answered');
  assert.ok(answer.indexOf('if (!write.ok)') < answer.indexOf("if (action === 'save') void handleSaveLocal();"), 'a refused Keep answer never continues the save');
  const answerFailure = answer.slice(answer.indexOf('if (!write.ok)'), answer.indexOf('if (!keep)'));
  assert.ok(answerFailure.includes('return;'), 'a refused answer returns before the answered/save path');
  assert.ok(answer.includes("showOwedAnswerFailure(write, shownOwedAnswer.method, 'answer again');"));
  assert.ok(dialog.includes('data-testid="owed-answer-refused"'), 'the Keep/Stop question renders the refusal line');

  const stop = dialog.slice(dialog.indexOf('const stopRest = async'), dialog.indexOf('const handleSaveLocal = async'));
  assert.ok(stop.includes('stopSendingOwedValues(ownerFingerprint'), 'the rest is stopped in one row write');
  assert.ok(!stop.includes('for (const owedValue of values)'), 'no partial value-by-value stop loop remains');
  assert.ok(stop.includes('if (!write.ok)'), 'the rest write is checked');
  assert.ok(stop.indexOf('if (!write.ok)') < stop.indexOf('setStopRestAsked(false);'), 'a refused rest answer keeps its control open');
  const restFailure = stop.slice(stop.indexOf('if (!write.ok)'), stop.indexOf('setStopRestAsked(false);'));
  assert.ok(restFailure.includes('return;'), 'a refused rest answer returns before the control closes');
  assert.ok(stop.includes("showOwedAnswerFailure(write, kind, 'try again');"));
  assert.ok(dialog.includes('data-testid="owed-rest-refused"'), 'the rest control renders the refusal line');
  assert.ok(dialog.includes('methodValueLimit(method)'), 'the too-long line uses the writer check limit rather than a copied number');
});
