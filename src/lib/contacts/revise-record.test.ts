// src/lib/contacts/revise-record.test.ts
// The method history says "sent" only for people a send reached, because it decides who is ticked for the next change. The order (save, send, record) lives in the dialog,
// and the repo has no component renderer, so these tests run the dialog's own handleSend and recordHistory text with only the names it reads in scope.
// Run: npx tsx --test src/lib/contacts/revise-record.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { reachedRecipients, revisionEntry, toldBy } from './revise-record';
import { preselectedRecipients, SENT_UPDATE_NOTE } from './revise-preselection';
import { cleanMethodValue, methodValueProblem } from './method-send-delta';
import { sendContactMethodUpdate, type ContactMethodSendFn, type ContactMethodSendResult } from '@/components/identity/contact-method-send';
import { sendContactUpdate, type ContactUpdateOwner } from '../sync/send-contact-update';
import { recipientGateFromBook } from '../sync/contact-update-gate';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import { deriveMailboxId } from '../relay/mailbox-auth';

const ANN = 'aa'.repeat(32);
const BEN = 'bb'.repeat(32);
const OLD = 'old@example.test';
const NEW = 'new@example.test';

const read = (...p: string[]): string => readFileSync(join(__dirname, '..', '..', ...p), 'utf8');
const DIALOG = read('components', 'identity', 'ContactMethodReviseDialog.tsx');
const part = (start: string): string => {
  const a = DIALOG.indexOf(start);
  const b = DIALOG.indexOf('\n  };\n', a);
  assert.ok(a >= 0 && b > a, `found: ${start}`);
  return DIALOG.slice(a, b + 5);
};

type Row = { kind: string; value: string; previousValue?: string; recipientFingerprints: string[]; note?: string };
interface Ran { rows: Row[]; steps: string[]; status: ContactMethodSendResult | null }

/** One press of "Send update": the dialog's own text, with a fake disk. `initialValue` is what was saved when the dialog drew. */
async function pressSend(sendFn: ContactMethodSendFn, picked: string[], opts: { initialValue?: string; saveFails?: boolean } = {}): Promise<Ran> {
  const ran: Ran = { rows: [], steps: [], status: null };
  const scope: Record<string, unknown> = {
    kind: 'email', value: NEW, initialValue: opts.initialValue ?? OLD, ownerFingerprint: 'owner', selected: new Set(picked), sendCount: { current: 0 },
    onLocalSave: async () => { ran.steps.push('save'); if (opts.saveFails) throw new Error('disk'); },
    sendFn: (req: Parameters<ContactMethodSendFn>[0]) => { ran.steps.push('send'); return sendFn(req); },
    recordMethodRevision: (_owner: string, row: Row) => { ran.steps.push('record'); ran.rows.push(row); return Promise.resolve(true); },
    setStatus: (s: ContactMethodSendResult | null) => { ran.status = s; },
    setBusy: () => {}, setLocalNote: () => {}, setNoRecord: () => {}, onHistoryChange: () => {}, ownerDataBlock: () => null,
    historyForSend: () => 'record', readOwnerRow: () => ({ state: 'ok' }), METHOD_HISTORY_ROW: {}, OWNER_DATA_COPY: {}, refusedSaveLine: () => '',
    METHOD_VALUE_TOO_LONG: 'too long', methodSendFailureMessage: () => 'not sent',
    cleanMethodValue, methodValueProblem, revisionEntry, toldBy, SENT_UPDATE_NOTE,
  };
  const text = `${part('const recordHistory = (')}\n${part('const handleSend = async () => {')}\nreturn handleSend();`;
  const js = ts.transpileModule(`async function run() { ${text} }`, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
  await (new Function(...Object.keys(scope), `${js}\nreturn run();`)(...Object.values(scope)) as Promise<void>);
  return ran;
}

/** Who is ticked when NEW is changed next. */
const tickedNext = (rows: Row[], people: string[]): string[] =>
  [...preselectedRecipients({ kind: 'email', oldValue: NEW, contacts: people.map((fingerprint) => ({ fingerprint, public_key: 'pub', pq_kem_public_key: 'kem' })), history: rows })];

const localRow = { kind: 'email', value: NEW, previousValue: OLD, recipientFingerprints: [], note: 'Saved locally' };

// Fault this catches: the record written before the send, from who was picked (the old order): a failed send then ticks everyone it never reached.
test('a send that fails ticks nobody next time, and the owner\'s value is still saved and recorded', async () => {
  const refused: ContactMethodSendFn = async () => ({ ok: false, reason: 'not-delivered', message: '' });
  const threw: ContactMethodSendFn = async () => { throw new Error('locked'); };
  for (const [how, sendFn] of [['answers with a failure', refused], ['throws', threw]] as const) {
    const ran = await pressSend(sendFn, [ANN, BEN]);
    assert.deepEqual(ran.steps, ['save', 'send', 'record'], `${how}: saved first, recorded once, last`);
    assert.deepEqual(ran.rows, [localRow], how);
    assert.deepEqual(tickedNext(ran.rows, [ANN, BEN]), [], how);
    assert.equal(ran.status?.ok, false, `${how}: and the owner is told`);
  }
});

let owner: ContactUpdateOwner;
let ann: HybridRecipient, ben: HybridRecipient, cat: HybridRecipient, dan: HybridRecipient;
before(async () => {
  const o = await mintHybridRecipient();
  owner = { fingerprint: o.fingerprint, epoch: 0, privateKeyArmored: o.privateKeyArmored, passphrase: o.passphrase };
  [ann, ben, cat, dan] = [await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient()];
});

// Fault this catches: the old order again, or `reached` built from the picked list: someone skipped, blocked or whose deposit failed is then ticked next time.
test('a send that leaves people out ticks only those it reached: one skipped for a missing key, one blocked, one whose deposit failed (the real send)', async () => {
  const people = [ann, ben, cat, dan];
  const sendFn: ContactMethodSendFn = async (req) => {
    const r = await sendContactUpdate(
      { version: 1, delta: { emails: [req.value] } },
      owner,
      req.recipientFingerprints.map((fp) => {
        const p = people.find((x) => x.fingerprint === fp)!;
        return { fingerprint: fp, publicKeyArmored: p.publicKeyArmored, pqKemPublicKey: p === ben ? undefined : p.pqKemPublicKey };
      }),
      recipientGateFromBook(people.map((p) => ({ fingerprint: p.fingerprint, blocked: p === cat }))),
      { fetchImpl: (async (_url: unknown, init: { body: string }) => ({ ok: JSON.parse(init.body).mailbox_id !== deriveMailboxId(dan.fingerprint), status: 500 })) as never },
    );
    assert.deepEqual([r.deposited.length, r.skipped.map((s) => s.reason), r.failed.length], [1, ['no-pq-kem', 'blocked'], 1], 'control: each way of being left out happened');
    return { ok: true, status: 'sent', deposited: 1, skipped: 2, failed: 1, reached: reachedRecipients(req.recipientFingerprints, r.deposited), message: '' };
  };
  const all = people.map((p) => p.fingerprint);
  const ran = await pressSend(sendFn, all);
  assert.deepEqual(ran.steps, ['save', 'send', 'record']);
  assert.deepEqual(ran.rows, [{ ...localRow, recipientFingerprints: [ann.fingerprint], note: SENT_UPDATE_NOTE }]);
  assert.deepEqual(tickedNext(ran.rows, all), [ann.fingerprint]);
});

// Fault this catches: the old order again, or the stub's "ok" taken for a send. The dialog in app/page.tsx passes no sender, so it gets this stub.
test('a dialog with no sender records nobody as told', async () => {
  assert.match(DIALOG, /sendFn = sendContactMethodUpdate,/, 'control: the stub is what a dialog without a sender uses');
  const ran = await pressSend(sendContactMethodUpdate, [ANN, BEN]);
  assert.equal(ran.status?.ok, true, 'control: the stub answers ok');
  assert.deepEqual(ran.steps, ['save', 'send', 'record']);
  assert.deepEqual(ran.rows, [localRow]);
  assert.deepEqual(tickedNext(ran.rows, [ANN, BEN]), []);
});

// Fault this catches: "unchanged value, nothing to record" also dropping a retry: the failed first try saved the value, so the retry that reaches someone finds it unchanged.
test('a retry that reaches someone is recorded although the value was already saved', async () => {
  const sendFn: ContactMethodSendFn = async (req) => ({ ok: true, status: 'sent', deposited: 1, skipped: 0, failed: 0, reached: req.recipientFingerprints, message: '' });
  const ran = await pressSend(sendFn, [ANN], { initialValue: NEW });
  assert.deepEqual(tickedNext(ran.rows, [ANN, BEN]), [ANN]);
  const again = await pressSend(async () => ({ ok: false, reason: 'error', message: '' }), [ANN], { initialValue: NEW });
  assert.deepEqual(again.rows, [], 'an unchanged value that reached nobody adds no row');
});

// Fault this catches: a "Saved locally" row for a value that was not saved.
test('a save that fails sends nothing and records nothing', async () => {
  const ran = await pressSend(sendContactMethodUpdate, [ANN], { saveFails: true });
  assert.deepEqual([ran.steps, ran.rows, ran.status?.ok], [['save'], [], false]);
});

// Fault this catches: the record moved back in front of the send or given the picked list, or the production sender reporting the picked list as reached.
test('source: the history is recorded after the send, from its result, and the production sender reports only who it reached', () => {
  const send = part('const handleSend = async () => {');
  const calls = [...send.matchAll(/recordHistory\(([^;]*), cleaned\)/g)].map((m) => [m[1], (m.index as number) > send.indexOf('await sendFn(')]);
  assert.deepEqual(calls, [['toldBy(result)', true], ['[]', true]]);
  assert.match(read('components', 'SoverentityFrontend.tsx'), /const reached = reachedRecipients\(req\.recipientFingerprints, result\.deposited\);\s*return \{ ok: true, status: 'sent', deposited, skipped, failed, reached, message \};/);
});
