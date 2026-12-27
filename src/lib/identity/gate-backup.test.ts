// src/lib/identity/gate-backup.test.ts
// The people waiting at the Gate, the owner's saved choice for them and the open invites come back with a restore. The real client-store, vault, Gate, Admit and restore against
// fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/gate-backup.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { casRetry } from './contact-cas';
import { mergeCode } from './gate-backup';
import { createVaultContents, packVault, unpackVault, type VaultContents } from '../sync/vault';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import { formatVaultRestoreReport, GATE_NOT_BACK_LINE } from '../contacts/restore-report';
import { admitWithVisibility } from '../contacts/pending-visibility';
import { visibilityStart } from '../contacts/visibility-start';
import { acceptJoinerAtGate, dismissGateArrival } from '../trust/grow-gate';
import { admitWithGiverSet } from '../trust/giver-admit';
import { clearAllHolds } from '../trust/carried-pass-hold';
import { decideGenesisInit } from '../trust/piece2-genesis';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from '../trust/block-latch-wiring';
import type { JoinerCarriedPass, PendingJoiner } from '../trust/joiner-response';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';

const PASS = 'test device with no network';
const DAY = 24 * 60 * 60 * 1000;
const REPO = join(__dirname, '..', '..', '..');
const web = () => { const m = new Map<string, string>(); return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => { m.set(k, v); }, removeItem: (k: string) => { m.delete(k); }, clear: () => m.clear(), key: () => null, length: 0 }; };
Object.assign(globalThis, { localStorage: web(), sessionStorage: web() });

let ann: HybridRecipient; let bo: HybridRecipient; let cy: HybridRecipient;
before(async () => { [ann, bo, cy] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });

const newPhone = (): void => { store.lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)(); clearAllHolds(); };
/** An owner with a link for five people ('link'), one for one person ('one') and an in-person code ('here'). `list` = the empty block list a new identity is meant to start with. */
async function owner(list = true): Promise<string> {
  newPhone();
  const { fingerprint: me } = await new BrowserIdentity().generateIdentity({ name: 'Ada', email: 'ada@example.test' }, { unlockPassphrase: PASS });
  if (list) await store.updateSuppressionRecord(me)(decideGenesisInit);
  await store.recordIssuedGrowCode(me, 'link', 5, 'remote');
  await store.recordIssuedGrowCode(me, 'one', 1, 'remote');
  await store.recordIssuedGrowCode(me, 'here', 1, 'in_person');
  return me;
}
const hx = (n: number, bytes: number) => n.toString(16).padStart(2, '0').repeat(bytes);
const set = (n: number, seq = n): JoinerCarriedPass => ({ pass: hx(n, 32), passId: hx(n, 16), seq, mailboxId: 'mbx2_' + hx(n + 64, 32), pairKey: hx(n + 128, 32) });
const bytes = (b64: string) => new Uint8Array(Buffer.from(b64, 'base64'));
const come = async (me: string, who: HybridRecipient, code: string, s?: JoinerCarriedPass, repeat = false) => acceptJoinerAtGate(me, {
  fingerprint: who.fingerprint, epoch: 0, publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: bytes(who.pqKemPublicKey), pqSigningPublicKey: bytes(who.pqSigPublicKey), displayName: 'Ann', inviteNonce: code,
  ts: '2026-12-27T00:00:00.000Z', ...(s ? { carriedPass: s } : {}),
} as PendingJoiner, await store.loadIssuedCodeMap(me), undefined, undefined, repeat);
type File = { -readonly [K in keyof VaultContents]: any }; // eslint-disable-line @typescript-eslint/no-explicit-any
/** What a restore reads, built as the export screen builds it. The slow sealing of a real file is done in P1 and P12 only. */
async function backup(me: string, sealed = false): Promise<File> {
  const b = await store.exportAll(me, true);
  const suppression = await store.exportSuppressionCarry(me);
  const contents = createVaultContents(b.identity, { classical: b.keys!, pq: await store.loadPQKeys(me), ...(await store.readLinksForVault(me)) } as never,
    { contacts: b.contacts, edges: [], ...(suppression ? { suppression } : {}) } as never, { safeWord: '' }, null);
  return (sealed ? (await unpackVault(await packVault(contents, PASS), PASS)).contents : JSON.parse(JSON.stringify(contents))) as File;
}
const restore = (file: File) => restoreIdentityFromVaultReport(file as VaultContents, PASS);
const said = (r: Awaited<ReturnType<typeof restore>>, mailboxGone = false) => formatVaultRestoreReport(r.contacts, r.linksInFile, r.links, r.gate, mailboxGone);
const waits = async (me: string, who: HybridRecipient) => (await store.getGateArrival(me, who.fingerprint)) !== null;
const offered = async (me: string, who: HybridRecipient) => { const h = await store.readHeldAnswers(me); assert.notEqual(h.state, 'unreadable'); return h.state === 'ok' ? h.value.find((a) => a.peer === who.fingerprint)?.passId ?? null : null; };
const codesOf = async (me: string) => (await store.loadIssuedCodeMap(me))[me] ?? {};
const choicesOf = async (me: string) => { const c = await store.readPendingVisibilityRecord(me); return c.state === 'ok' ? { ...c.map } : {}; };
async function admit(me: string, who: HybridRecipient): Promise<store.GiverSetDecision | null> {
  const a = (await store.getGateArrival(me, who.fingerprint))!;
  const s = await visibilityStart(me, a);
  return admitWithGiverSet(me, { fingerprint: a.fingerprint, publicKeyArmored: a.publicKeyArmored },
    (more) => admitWithVisibility(a, s.visible, { name: 'Ann', tags: [], notes: '' }, s.expected, { answered: s.stored, defaultState: s.defaultState }, more));
}
const contactOf = (me: string, who: HybridRecipient) => store.addContact(me, { name: 'x', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'unverified' } as never);
async function blockedAndGone(me: string, who: HybridRecipient): Promise<void> {
  const c = await contactOf(me, who);
  assert.equal((await setContactBlocked(me, who.fingerprint, true, () => blockContactWithSets(me, c.id, who.fingerprint))).finished, true);
  await removeContactWithLatch(me, c.id, who.fingerprint);
}
const choose = (me: string, entries: Array<[HybridRecipient, 'on' | 'off', number]>, lostAt: number | null = null) => store.commitExtra(async (snap) => ({
  expects: [], ops: [await store.pendingVisibilityPutOp(me, Object.fromEntries(entries.map(([w, v, at]) => [w.fingerprint, { v, at }])), lostAt, snap)],
}));
async function settings<T>(f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise<T>((res, rej) => { const t = d.transaction('settings', 'readwrite'); const q = f(t.objectStore('settings')); t.oncomplete = () => res(q.result); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const GATE_ROWS = ['atrest:gate:', 'atrest:codes:', 'pending_visibility:', 'held_answers:', 'consumed_answers:'];
const gateRows = async () => JSON.stringify((await settings((s) => s.getAll()) as Array<{ key: string }>).filter((r) => GATE_ROWS.some((k) => r.key.startsWith(k))));
const damage = async (prefix: string) => { const row = (await settings((s) => s.getAll()) as Array<{ key: string }>).find((r) => r.key.startsWith(prefix)); assert.ok(row, `control: there is a ${prefix} row`); await settings((s) => s.put({ ...row, value: { broken: true } })); };

test('P1 somebody waits, the phone breaks, the backup goes on an empty phone: they wait, and the Admit links them', async () => {
  const me = await owner();
  assert.deepEqual(await come(me, ann, 'link', set(1)), { ignited: true });
  const file = await backup(me, true);
  newPhone();
  const r = await restore(file);
  assert.deepEqual([r.gate.state, r.gate.back, r.gate.openLinks], ['restored', 1, 2]);
  assert.equal(said(r), null, 'everybody is back: nothing to say');
  assert.deepEqual([await waits(me, ann), await offered(me, ann)], [true, set(1).passId]);
  assert.equal(await admit(me, ann), 'new');
  assert.equal(await store.isLinked(me, ann.fingerprint), true);
  assert.equal(await store.getPairKey(me, ann.fingerprint), set(1).pairKey);
});

test('P2 the owner chose "private" for them: after the restore an Admit nobody touched keeps them private, also when new people start shown', async () => {
  const me = await owner();
  await come(me, ann, 'link');
  await come(me, bo, 'link');
  const at = Date.now() - 3 * DAY;
  await choose(me, [[ann, 'off', at]]);
  const file = await backup(me);
  newPhone();
  await restore(file);
  await store.writeVisibilityDefault(me, { v: 1, value: 'on' } as never);
  assert.deepEqual(await choicesOf(me), { [ann.fingerprint]: { v: 'off', at } });
  const shown = async (w: HybridRecipient) => (await visibilityStart(me, { fingerprint: w.fingerprint, ...(await store.getGateArrival(me, w.fingerprint)) })).visible;
  assert.deepEqual([await shown(ann), await shown(bo)], [false, true], 'control: Bo has no choice and takes the default');
});

test('P3 blocked in the file, or only on this phone: they do not wait. Nobody can tell who is blocked: nobody waits, and it is said; the invites are back', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await come(me, bo, 'link', set(2));
  const file = await backup(me);
  await dismissGateArrival(me, ann.fingerprint);
  await dismissGateArrival(me, bo.fingerprint);
  await blockedAndGone(me, ann);
  const suppression = await store.exportSuppressionCarry(me);
  const here = await restore(file);
  assert.deepEqual([here.gate.blocked, here.gate.back, await waits(me, ann), await offered(me, ann), await waits(me, bo)], [1, 1, false, null, true], 'blocked on this phone only');
  await dismissGateArrival(me, bo.fingerprint);
  await damage('suppression:'); // a whole restore refuses before this step on such a phone (restore-domain.ts), so the step is asked by itself
  const damaged = await store.restoreCarriedGate(me, file.keys.gate, undefined, file.trustGraph.suppression);
  assert.deepEqual([damaged.cannotTell, damaged.back, await waits(me, bo)], [2, 0, false]);
  newPhone();
  const inFile = await restore({ ...file, trustGraph: { ...file.trustGraph, suppression } });
  assert.deepEqual([inFile.gate.blocked, inFile.gate.back, await waits(me, ann), await waits(me, bo)], [1, 1, false, true], 'blocked in the file');
  newPhone();
  const unsure = await restore({ ...file, keys: { ...file.keys, gate: { ...file.keys.gate, blocks_left_out: true } } });
  assert.deepEqual([unsure.gate.cannotTell, unsure.gate.back, unsure.gate.openLinks], [2, 0, 2]);
  assert.ok(said(unsure)!.includes("This restore couldn't tell who you've blocked, so 2 people who were waiting at your Gate weren't brought back. If you know who they were, send them a new invite."));
  assert.ok(said({ ...unsure, gate: { ...unsure.gate, cannotTell: 1 } })!.includes("so 1 person who was waiting at your Gate wasn't brought back. If you know who it was, send them a new invite."));
  assert.ok('link' in await codesOf(me));
});

test('P3d the block list of the file did not reach this phone: whoever the file says is blocked still does not wait', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await come(me, bo, 'link', set(2));
  const file = await backup(me);
  await dismissGateArrival(me, ann.fingerprint);
  await blockedAndGone(me, ann);
  const suppression = await store.exportSuppressionCarry(me);
  newPhone();
  await restore({ ...file, keys: { ...file.keys, gate: undefined } });
  assert.equal((await store.blockStanding(me, ann.fingerprint)).kind, 'clear', 'control: this phone knows of no block');
  const r = await store.restoreCarriedGate(me, file.keys.gate, undefined, suppression);
  assert.deepEqual([r.blocked, r.back, await waits(me, ann), await offered(me, ann), await waits(me, bo)], [1, 1, false, null, true]);
});

test('P3b a phone that never had a block list, and a file without one, are not in doubt', async () => {
  const me = await owner(false);
  await come(me, ann, 'link', set(1));
  const file = await backup(me);
  assert.equal(file.trustGraph.suppression, undefined, 'control: no list in the file');
  assert.equal(file.keys.gate.blocks_left_out, undefined);
  newPhone();
  assert.deepEqual([(await restore(file)).gate.back, await offered(me, ann)], [1, set(1).passId]);
});

test('P3c a block list that cannot be read at export is said in the file', async () => {
  const me = await owner();
  await come(me, ann, 'link');
  await damage('suppression:');
  assert.equal((await store.readLinksForVault(me)).gate?.blocks_left_out, true);
});

test('P4 somebody who is in the restored book does not wait, and nothing of the offer or the choice is left', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await choose(me, [[ann, 'off', Date.now()]]);
  const early = await backup(me);
  await admit(me, ann);
  const late = await backup(me);
  newPhone();
  const r = await restore({ ...late, keys: { ...late.keys, gate: early.keys.gate } });
  assert.deepEqual([r.gate.inBook, r.gate.back, await waits(me, ann), await offered(me, ann), await choicesOf(me)], [1, 0, false, null, {}]);
});

test('P5 an entry whose id is not the one its keys give is dropped and counted; the others come back', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await come(me, bo, 'link', set(2));
  const file = await backup(me);
  file.keys.gate.waiting[ann.fingerprint].publicKeyArmored = cy.publicKeyArmored;
  newPhone();
  const r = await restore(file);
  assert.deepEqual([r.gate.otherKeys, r.gate.back, await waits(me, ann), await offered(me, ann), await waits(me, bo)], [1, 1, false, null, true]);
});

test('P6 a new answer to a restored link waits at the Gate and nothing more', async () => {
  const me = await owner();
  const file = await backup(me);
  newPhone();
  await restore(file);
  assert.deepEqual(await come(me, ann, 'one', set(1)), { ignited: true });
  assert.equal(await waits(me, ann), true);
  assert.equal(await store.getContactByFingerprint(me, ann.fingerprint), null);
  assert.equal(await store.isLinked(me, ann.fingerprint), false);
  assert.notEqual((await store.readIssuedGatePasses(me)).state, 'ok', 'no pass was made for them');
  const files = (dir: string): string[] => readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? files(p) : /\.tsx?$/.test(f) && !/\.test\./.test(f) ? [p] : []; });
  const callers = files(join(REPO, 'src')).filter((p) => /joinerPersistPlan\(/.test(readFileSync(p, 'utf8').replace(/export function joinerPersistPlan\(/, '')));
  assert.deepEqual(callers, [], 'the plan that admits an in-person joiner at once is called by no screen');
});

test('P6b an in-person code comes back closed: a new answer does not arrive, who already waited is still known by it, and an end that is over is not moved', async () => {
  const me = await owner();
  await come(me, ann, 'here', set(1));
  const file = await backup(me);
  const was = file.keys.gate.codes.here.acceptUntil as number;
  const over = Date.now() - 2 * DAY;
  file.keys.gate.codes.old = { acceptUntil: over, accepted: [], cap: 1, channel: 'in_person' };
  file.keys.gate.codes.free = { acceptUntil: was, accepted: [], cap: 1, channel: 'in_person' };
  newPhone();
  const before = Date.now();
  await restore(file);
  const codes = await codesOf(me);
  assert.ok(codes.free.acceptUntil >= before && codes.free.acceptUntil <= Date.now() && was > Date.now(), 'closed at the restore');
  assert.equal(codes.old.acceptUntil, over);
  const map = await store.loadIssuedCodeMap(me);
  assert.deepEqual([store.isCodeOutstanding(map, me, 'free', Date.now()), store.isCodeOutstanding(map, me, 'one', Date.now())], [false, true], 'control: a link stays open');
  assert.equal(store.alreadyAccepted(map, me, 'here', ann.fingerprint), true);
  assert.equal((await store.getGateArrival(me, ann.fingerprint))?.mintChannel, 'in_person');
});

test('P7 let in after the backup, the old backup comes back, let in again: both phones use the same passes', async () => {
  const me = await owner();
  const mine = await contactCard(me);
  const adaDb = indexedDB;
  // Ann's phone: she answers the link, and keeps her set waiting.
  newPhone();
  const annDb = indexedDB;
  await store.initSessionKey(PASS);
  await store.storeKey(ann.fingerprint, ann.privateKeyArmored, ann.passphrase);
  await store.setActiveFingerprint(ann.fingerprint);
  await store.addContact(ann.fingerprint, mine);
  let d: store.JoinerSetDecision | null = null;
  await casRetry('test', () => store.commitExtra(() => store.joinerSetRows(ann.fingerprint, me, store.makeFreshJoinerSet(), (x) => { d = x; })));
  const annSet = d as unknown as store.JoinerSetDecision;
  const on = async (db: IDBFactory, who: string) => { store.lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = db; await store.initSessionKey(PASS); await store.setActiveFingerprint(who); };
  const annTakes = async (m: store.GiverSetToSend): Promise<string> => {
    let taken = '';
    await casRetry('test', () => store.commitExtra(() => store.giverSetAcceptRows(ann.fingerprint, { peer: me, setPassId: m.setPassId, passId: m.passId, pass: m.pass, seq: m.seq, mailboxId: 'mbx2_' + hx(7, 32) }, (k) => k === m.pairKey, (t) => { taken = t; })));
    return taken;
  };
  await on(adaDb, me);
  await come(me, ann, 'link', { pass: annSet.pass, passId: annSet.passId, seq: annSet.seq, mailboxId: 'mbx2_' + hx(9, 32), pairKey: annSet.key });
  const file = await backup(me);
  await admit(me, ann);
  const first = (await store.giverSetToSend(me, ann.fingerprint))!;
  await on(annDb, ann.fingerprint);
  assert.equal(await annTakes(first), 'completed');
  newPhone();
  const adaNew = indexedDB;
  await restore(file);
  assert.equal((await store.listLiveGatePasses(me)).some((p) => p.passId === first.passId), false, 'before the second Admit a letter under the first pass is under an unknown one');
  assert.equal(await admit(me, ann), 'new');
  assert.equal((await store.listLiveGatePasses(me)).some((p) => p.passId === first.passId && Buffer.from(p.pass).toString('hex') === first.pass), true, 'and after it the pass is known again');
  const second = (await store.giverSetToSend(me, ann.fingerprint))!;
  await on(annDb, ann.fingerprint);
  await annTakes(second);
  const annWritesUnder = (await store.getOutboundGatePass(ann.fingerprint, me))?.passId;
  await on(adaNew, me);
  const adaKnows = await store.readIssuedGatePasses(me);
  assert.ok(adaKnows.state === 'ok' && adaKnows.value.some((p) => p.passId === annWritesUnder), "Ada's phone knows the pass Ann writes under");
});

test('P7b the pass made ahead is given out only by the Admit, and not when it would not be the newest set', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  const h = await store.readHeldAnswers(me);
  const made = h.state === 'ok' ? h.value[0].mine! : null;
  assert.ok(made, 'a pass was made');
  assert.deepEqual(await store.listLiveGatePasses(me), [], 'and it opens nothing yet');
  await admit(me, ann);
  const issued = await store.readIssuedGatePasses(me);
  assert.deepEqual(issued.state === 'ok' && issued.value.map((p) => [p.passId, p.pass, p.seq]), [[made.passId, made.pass, made.seq]]);
  assert.equal(await store.readGateHighWater(me), made.seq);
  // A second offer from them, and a pass made for it with a number below the set they have: a fresh one is made, above it.
  const low = { passId: hx(9, 16), pass: hx(9, 32), seq: 1 };
  await casRetry('test', () => store.commitExtra((snap) => store.giverSetRows(me, { fingerprint: ann.fingerprint, inviteNonce: 'one', publicKeyArmored: ann.publicKeyArmored }, set(2), () => undefined, undefined, snap, undefined, low)));
  const now = await store.readIssuedGatePasses(me);
  assert.ok(now.state === 'ok' && now.value.length === 2 && now.value.every((p) => p.passId !== low.passId) && now.value[1].seq > made.seq);
});

test('P7e they wait, I accept their invite, then I let them in: the pass I give is above the waiting set, not the one made ahead', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  const h = await store.readHeldAnswers(me);
  const made = (h.state === 'ok' ? h.value[0].mine : undefined)!;
  await contactOf(me, ann);
  let d: store.JoinerSetDecision | null = null;
  await casRetry('test', () => store.commitExtra(() => store.joinerSetRows(me, ann.fingerprint, store.makeFreshJoinerSet(), (x) => { d = x; }, made.seq + 1000)));
  const waiting = d as unknown as store.JoinerSetDecision;
  assert.ok(waiting.seq > made.seq, 'control: the waiting set has the higher number');
  await casRetry('test', () => store.commitExtra((snap) => store.giverSetRows(me, { fingerprint: ann.fingerprint, inviteNonce: 'link', publicKeyArmored: ann.publicKeyArmored }, set(1), () => undefined, undefined, snap, undefined, made)));
  const issued = await store.readIssuedGatePasses(me);
  const given = issued.state === 'ok' ? issued.value.filter((p) => p.passId !== waiting.passId) : [];
  assert.equal(given.length, 1);
  assert.ok(given[0].seq > waiting.seq && given[0].passId !== made.passId);
});

test('P7c a No takes the pass made ahead with it: it is in no record, no pass book and no later backup', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await come(me, bo, 'link', set(2));
  const h = await store.readHeldAnswers(me);
  const made = (h.state === 'ok' ? h.value : []).map((a) => [a.peer, a.mine!.passId]);
  const [annMade, boMade] = [ann, bo].map((w) => made.find(([peer]) => peer === w.fingerprint)![1]);
  await dismissGateArrival(me, ann.fingerprint);
  const left = await store.readHeldAnswers(me);
  assert.deepEqual(left.state === 'ok' && left.value.map((a) => a.mine?.passId), [boMade], 'control: the other one stays');
  assert.notEqual((await store.readIssuedGatePasses(me)).state, 'ok', 'no pass was given out');
  const file = JSON.stringify(await store.readLinksForVault(me));
  assert.deepEqual([file.includes(annMade), file.includes(boMade)], [false, true]);
});

test('P7d an answer that gets no place makes no pass', async () => {
  const me = await owner();
  await come(me, ann, 'one', set(1));
  await assert.rejects(store.takeAnswerAtGate(me, { fingerprint: bo.fingerprint, displayName: 'Bo', publicKeyArmored: bo.publicKeyArmored, pqKemPublicKey: bo.pqKemPublicKey, pqSigPublicKey: bo.pqSigPublicKey,
    epoch: 0, inviteNonce: 'one', mintChannel: 'remote', arrivedAt: 'x', direction: 'inbound_joiner' }, 'one', bo.fingerprint, set(2)), store.IssuedCodeAcceptRefusedError);
  const h = await store.readHeldAnswers(me);
  assert.deepEqual(h.state === 'ok' && h.value.map((a) => a.peer), [ann.fingerprint]);
  assert.equal(await waits(me, bo), false);
});
async function contactCard(me: string): Promise<never> {
  const d = await store.loadIdentity(me);
  return { name: 'Ada', email: '', fingerprint: me, public_key: d.identity.public_key, pq_kem_public_key: d.post_quantum.kem_public_key, pq_sig_public_key: d.post_quantum.sig_public_key, trust_level: 'known', metadata: {} } as never;
}

test('P8 used places and the names of turned-away people survive, and no count goes down', async () => {
  const slots = store.issuedCodeUsedSlots;
  const e = (x: Partial<store.IssuedCodeEntry>): store.IssuedCodeEntry => ({ acceptUntil: 100, accepted: [], cap: 5, channel: 'remote', ...x });
  const a = mergeCode(e({ consumed: 1, turnedAway: ['A'] }), e({ accepted: ['A', 'B'], acceptUntil: 50 }), slots, 1000);
  assert.deepEqual([a.accepted, a.turnedAway, slots(a), a.acceptUntil], [['B'], ['A'], 2, 50], 'accepted in the backup, blocked here since: stays turned away');
  const b = mergeCode(e({ accepted: ['B'] }), e({ accepted: ['A'], consumed: 3 }), slots, 1000);
  assert.ok(slots(b) >= 4 && b.accepted.length === 2);
  assert.deepEqual(mergeCode(b, e({ accepted: ['A'], consumed: 3 }), slots, 1000), b, 'the same file again changes nothing');
  assert.equal(slots(mergeCode(e({ accepted: ['A', 'B', 'C'] }), e({}), slots, 1000)), 3);
  // The backup has four places used, two of them by people. One of the two was turned away here since: her place stays used.
  const c = mergeCode(e({ consumed: 1, turnedAway: ['A'] }), e({ accepted: ['A', 'B'], consumed: 2 }), slots, 1000);
  assert.deepEqual([c.accepted, c.turnedAway, slots(c)], [['B'], ['A'], 4]);

  const me = await owner();
  await come(me, ann, 'link');
  await come(me, bo, 'link');
  const file = await backup(me);
  await dismissGateArrival(me, ann.fingerprint);
  await blockedAndGone(me, ann);
  assert.equal(await come(me, ann, 'link'), null);
  await restore(file);
  const link = (await codesOf(me)).link;
  assert.deepEqual([link.accepted, link.turnedAway], [[bo.fingerprint], [ann.fingerprint]]);
  assert.ok(store.issuedCodeUsedSlots(link) >= 2);
  newPhone();
  await restore(file);
  assert.deepEqual([...(await codesOf(me)).link.accepted].sort(), [ann.fingerprint, bo.fingerprint].sort());
});

test('P9 an answer that was used before the backup gives no link when it comes again after it', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await admit(me, ann);
  const c = (await store.getContactByFingerprint(me, ann.fingerprint))!;
  await removeContactWithLatch(me, c.id, ann.fingerprint);
  const file = await backup(me);
  newPhone();
  await restore(file);
  await come(me, ann, 'one', set(1));
  assert.deepEqual([await waits(me, ann), await offered(me, ann)], [true, null], 'they wait, without the used offer');
});

test('P10 somebody who already waits here keeps what this phone holds', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  const file = await backup(me);
  await come(me, ann, 'link', set(2), true);
  await choose(me, [[ann, 'on', Date.now()]]);
  file.keys.gate.choices.entries[ann.fingerprint] = { v: 'off', at: Date.now() };
  assert.equal(await offered(me, ann), set(2).passId, 'control: a newer answer is held');
  const r = await restore(file);
  assert.deepEqual([r.gate.here, r.gate.back, await offered(me, ann), (await choicesOf(me))[ann.fingerprint].v], [1, 0, set(2).passId, 'on']);
});

test('P10b they wait here and this phone has no choice for them: the "private" from the backup counts; a choice of its own stays', async () => {
  for (const own of [true, false]) {
    const me = await owner();
    await come(me, ann, 'link', set(1));
    const file = await backup(me);
    file.keys.gate.choices.entries[ann.fingerprint] = { v: 'off', at: Date.now() };
    if (own) await choose(me, [[ann, 'on', Date.now()]]);
    assert.equal((await restore(file)).gate.here, 1);
    await store.writeVisibilityDefault(me, { v: 1, value: 'on' } as never);
    const start = await visibilityStart(me, { fingerprint: ann.fingerprint, ...(await store.getGateArrival(me, ann.fingerprint)) });
    assert.equal(start.visible, own, own ? 'control: the choice made here' : 'the choice from the backup');
  }
});

test('P11 the export reads the Gate and the links in one transaction, so an Admit is in whole or out whole', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  const get = IDBObjectStore.prototype.get;
  const seen = new Map<string, IDBTransaction>();
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...a: Parameters<typeof get>) {
    const key = String(a[0]);
    if ([...GATE_ROWS, 'gate_passes:', 'gate_outbound:', 'pair_keys:', 'second_sets:'].some((k) => key.startsWith(k))) { assert.equal(seen.has(key), false, `${key} is read once`); seen.set(key, this.transaction); }
    return get.apply(this, a);
  } as typeof get;
  try { await store.readLinksForVault(me); } finally { IDBObjectStore.prototype.get = get; }
  assert.equal(seen.size, 9, [...seen.keys()].join());
  assert.equal(new Set(seen.values()).size, 1);
});

test('P12 the plain export and the bytes outside the sealed body hold none of it', async () => {
  const me = await owner();
  await store.recordIssuedGrowCode(me, 'a-code-to-look-for', 5, 'remote');
  await come(me, ann, 'a-code-to-look-for', set(1));
  await choose(me, [[bo, 'off', Date.now()]]);
  const marks = [ann.fingerprint, bo.fingerprint, 'a-code-to-look-for', set(1).pass, set(1).passId, set(1).pairKey];
  const inVault = JSON.stringify((await store.readLinksForVault(me)).gate);
  for (const m of marks) assert.ok(inVault.includes(m), 'control: the member holds it');
  for (const withKeys of [false, true]) { const plain = JSON.stringify(await store.exportAll(me, withKeys)); for (const m of marks) assert.equal(plain.includes(m), false); }
  const b = await store.exportAll(me, true);
  const packed = Buffer.from(new Uint8Array(await packVault(createVaultContents(b.identity, { classical: b.keys!, pq: null, ...(await store.readLinksForVault(me)) } as never, { contacts: [], edges: [] } as never, { safeWord: '' }, null), PASS)));
  for (const m of marks) assert.equal(packed.includes(m) || packed.includes(Buffer.from(m, 'hex').length > 8 ? Buffer.from(m, 'hex') : m), false);
});

test('P13 a file from before this change restores as it did; the same file twice changes nothing the second time', async () => {
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await come(me, bo, 'here', set(2));
  await choose(me, [[ann, 'off', Date.now() - DAY], [cy, 'off', Date.now() - DAY]], Date.now() - 2 * DAY);
  const file = await backup(me);
  newPhone();
  const old = { ...file, keys: { ...file.keys } };
  delete old.keys.gate;
  const r = await restore(old);
  assert.deepEqual([r.gate.state, said(r), await waits(me, ann), await codesOf(me)], ['missing', null, false, {}]);
  assert.equal((await restore(file)).gate.back, 2);
  const once = await gateRows();
  const again = await restore(file);
  assert.deepEqual([again.gate.here, again.gate.back], [2, 0]);
  assert.equal(await gateRows(), once);
});

test('P14 the commit fails: none of it is there, the rest of the restore is, and it is said; a member with one bad entry does the same', async () => {
  const me = await owner();
  await contactOf(me, cy);
  await come(me, ann, 'link', set(1));
  await choose(me, [[ann, 'off', Date.now()]]);
  const file = await backup(me);
  newPhone();
  const put = IDBObjectStore.prototype.put;
  let hit = 0;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: Parameters<typeof put>) {
    if (String((a[0] as { key?: unknown })?.key ?? '').startsWith('held_answers:')) { hit += 1; throw new Error('disk'); }
    return put.apply(this, a);
  } as typeof put;
  let r;
  try { r = await restore(file); } finally { IDBObjectStore.prototype.put = put; }
  assert.ok(hit > 0, 'control: the write was reached');
  assert.equal(r.gate.state, 'refused');
  assert.equal(await gateRows(), '[]', 'none of the five records');
  assert.ok(await store.getContactByFingerprint(me, cy.fingerprint), 'the book is back');
  assert.ok(said(r)!.includes(GATE_NOT_BACK_LINE));
  const broken = JSON.parse(JSON.stringify(file)) as File;
  broken.keys.gate.answers[0].pairKey = 'xyz';
  assert.equal((await restore(broken)).gate.state, 'refused');
  assert.equal(await gateRows(), '[]');
});

test('P14b who waits, the choices or the codes cannot be read at export: none of the three is in the file, and it is said there and after the restore; the links are not touched by it', async () => {
  for (const prefix of ['atrest:gate:', 'atrest:codes:', 'pending_visibility:']) {
    const me = await owner();
    await come(me, ann, 'link', set(1));
    await choose(me, [[ann, 'off', Date.now()]]);
    await damage(prefix);
    const m = await store.readLinksForVault(me);
    assert.deepEqual([m.gate, m.gate_left_out, m.links_left_out, m.links !== undefined], [undefined, true, undefined, true], prefix);
  }
  const me = await owner();
  await come(me, ann, 'link', set(1));
  await damage('held_answers:');
  const m = await store.readLinksForVault(me);
  assert.deepEqual([m.gate_left_out, m.gate?.answers, Object.keys(m.gate!.waiting)], [undefined, undefined, [ann.fingerprint]], 'a damaged offer leaves the person in, without the link');
  const file = await backup(me);
  file.keys.gate_left_out = true;
  delete file.keys.gate;
  newPhone();
  const r = await restore(file);
  assert.equal(r.gate.state, 'left-out');
  assert.ok(said(r)!.includes(GATE_NOT_BACK_LINE));
});

test('P16 a "private" for somebody who does not wait comes back with its old date, a "show" does not; the later "choices were lost" counts', async () => {
  const me = await owner();
  const at = Date.now() - 5 * DAY;
  await choose(me, [[ann, 'off', at], [bo, 'on', at], [cy, 'off', Date.now() - 31 * DAY]], at);
  const file = await backup(me);
  newPhone();
  await restore(file);
  assert.deepEqual(await choicesOf(me), { [ann.fingerprint]: { v: 'off', at } }, 'one over 30 days is gone');
  const rec = await store.readPendingVisibilityRecord(me);
  assert.ok(rec.state === 'ok' && rec.lostAt === at);
  await choose(me, [], at + DAY);
  await restore(file);
  const later = await store.readPendingVisibilityRecord(me);
  assert.ok(later.state === 'ok' && later.lostAt === at + DAY);
});

test('P17 the mailbox of the backup is not back while answers go there: the owner is told that open links cannot be answered', async () => {
  const me = await owner();
  const file = await backup(me);
  newPhone();
  const r = await restore(file);
  assert.equal(r.gate.openLinks, 2, 'a link that is full, over or in person is not counted');
  assert.equal(said(r), null);
  assert.match(said(r, true)!, /2 invite links from before this restore can't be answered/);
  assert.match(readFileSync(join(REPO, 'src/components/SoverentityFrontend.tsx'), 'utf8'), /restored\.gate, isMailboxV2Live\(\) && restored\.mailboxRoot !== 'restored' && restored\.mailboxRoot !== 'kept'\)/);
});
