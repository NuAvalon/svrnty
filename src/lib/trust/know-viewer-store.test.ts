import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import type { KnowKV, KnowSealer } from './know-session-store';
import { KNOW_LETTER_FIELD_BYTES, packKnowLetter, readKnowLetter } from './know-letter';
import { clearKnowPending, planKnowViewer, type KnowRandom, type KnowViewerRow } from './know-viewer-plan';
import {
  createSealedKnowViewerStore, knowViewerCleanRow, knowViewerClearPass, knowViewerCount, knowViewerLeave, knowViewerPassStart, knowViewerRowKeys, knowViewerSendRows,
  KNOW_VIEWER_COUNT_FAMILY, KNOW_VIEWER_KEY_FAMILY,
} from './know-viewer-store';

const fp = (n: number) => n.toString(16).padStart(64, '0');
const OWNER = fp(0xa1a1a1), OTHER = fp(0xb2b2b2), Y = fp(0xeeeeee), Y2 = fp(0xdddddd);
const key = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + n) & 0xff);
const rowIdOf = async (viewer: string) => createHmac('sha256', 'fixture').update(viewer).digest('hex');
const rnd: KnowRandom = { bytes: (n) => new Uint8Array(randomBytes(n)), index: (k) => Math.floor(Math.random() * k) };
const contact = (c: number) => ({ peer: fp(c), kind: 'sets' as const, sets: { current: { key: key(c), passId: `p${c}` }, others: [] } });
const names = (row: KnowViewerRow | null, c: number) => !!row && [...row.state.places.keys()].some((k) => k.endsWith(':' + fp(c)));

async function world() {
  const rows = new Map<string, string>();
  const kv: KnowKV = {
    async get(k) { return rows.get(k); },
    async swap(k, expected, next) {
      if (rows.get(k) !== expected) return false;
      if (next === undefined) rows.delete(k); else rows.set(k, next);
      return true;
    },
    async keys() { return [...rows.keys()]; }, // even a wider listing cannot widen a wipe
  };
  const secret = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const enc = (s: string) => new TextEncoder().encode(s);
  const sealer: KnowSealer = {
    async seal(aad, value) {
      const iv = randomBytes(12);
      const c = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc(aad) }, secret, enc(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(c)]).toString('base64');
    },
    async open(aad, blob) {
      const b = Buffer.from(blob, 'base64');
      const p = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc(aad) }, secret, b.subarray(12));
      return JSON.parse(new TextDecoder().decode(p));
    },
  };
  const store = createSealedKnowViewerStore({ owner: OWNER, rowIdOf, kv, sealer });
  return { rows, store, kv, sealer };
}
type World = Awaited<ReturnType<typeof world>>;

const deps = (w: World, unlocked = true) =>
  ({ owner: OWNER, rowIdOf, keys: (p: string) => w.kv.keys(p), get: async (k: string) => { const v = await w.kv.get(k); return v === undefined ? undefined : { value: v as unknown }; }, sealer: w.sealer, unlocked: () => unlocked });

// The caller's commit, as the composed one does it: every pin must still hold, else NOTHING is written (false).
type Rows = { pins: { key: string; row: { value: unknown } | null }[]; writes: { key: string; blob: string | undefined }[]; count?: { key: string; row: { value: unknown } | null; blob: string } | null };
function commit(w: World, r: Rows): boolean {
  const pins = [...r.pins, ...(r.count ? [{ key: r.count.key, row: r.count.row }] : [])];
  if (pins.some((p) => (w.rows.get(p.key) ?? null) !== (p.row === null ? null : p.row.value))) return false;
  for (const x of [...r.writes, ...(r.count ? [{ key: r.count.key, blob: r.count.blob }] : [])]) { if (x.blob === undefined) w.rows.delete(x.key); else w.rows.set(x.key, x.blob); }
  return true;
}

// A send to `viewer` planned from `ids`, the letters taken by the carrier at once.
const plan = (viewer: string, ids: number[]) => (row: KnowViewerRow | null) => {
  const p = planKnowViewer({ row, myFp: OWNER, viewerFp: viewer, contacts: ids.map(contact), trustField: new Uint8Array(KNOW_LETTER_FIELD_BYTES), trustBreak: false, ask: false, now: 1, random: rnd }).row;
  return p.pending.reduce((r, x) => clearKnowPending(r, x.batchId), p);
};
async function send(w: World, viewer: string, ids: number[]) {
  const s = await knowViewerSendRows(deps(w), viewer, plan(viewer, ids));
  assert.ok(commit(w, s), 'the send lands');
  return s;
}
const remove = async (w: World, c: number) => assert.ok(commit(w, await knowViewerLeave(deps(w), fp(c))), 'the Remove lands');
const counter = (w: World) => knowViewerCount(deps(w));
const read = async (w: World, viewer: string) => { const r = await w.store.read(viewer); assert.equal(r.state, 'read'); return r.state === 'read' ? r : null as never; };

test('VS-1 a send stores the row with clean = n; it reads back equal; its key and AAD carry the keyed row id, never the viewer\'s fingerprint', async () => {
  const w = await world();
  await remove(w, 9);
  const s = await send(w, Y, [1, 2]);
  const r = await read(w, Y);
  assert.deepEqual(r.row, s.row);
  assert.equal(r.clean, 1, 'clean is the n the send read');
  const k = KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(Y);
  assert.ok(w.rows.has(k));
  assert.ok(![...w.rows.keys()].some((x) => x.includes(Y)), 'no key holds the viewer\'s fingerprint');
  const raw = w.rows.get(k) as string;
  await assert.rejects(w.sealer.open('know-viewer:' + OWNER + ':' + Y, raw), 'the AAD is the row id too');
});

test('VS-2 clear takes only its own batch id and keeps the row\'s clean; it never makes a row', async () => {
  const w = await world();
  await remove(w, 9);
  const s = await knowViewerSendRows(deps(w), Y, (r) => planKnowViewer({ row: r, myFp: OWNER, viewerFp: Y, contacts: [contact(1)], trustField: new Uint8Array(KNOW_LETTER_FIELD_BYTES), trustBreak: false, ask: false, now: 1, random: rnd }).row);
  assert.ok(commit(w, s));
  const batch = (s.row as KnowViewerRow).pending[0].batchId;
  await w.store.clear(Y, 'ff'.repeat(16));
  assert.equal((await read(w, Y)).row.pending.length, 1, 'another batch id clears nothing');
  await w.store.clear(Y, batch);
  const r = await read(w, Y);
  assert.equal(r.row.pending.length, 0);
  assert.equal(r.clean, 1, 'clean kept');
  await w.store.clear(Y2, batch);
  assert.equal((await w.store.read(Y2)).state, 'absent', 'clear never makes a row');
});

test('VS-3 an unreadable row reads as unreadable (never absent); a send plans it as none; forget deletes it', async () => {
  const w = await world();
  await send(w, Y2, [1]); // a counter beside the rows (without one, rows mean a lost counter: LC-1)
  const k = KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(Y);
  w.rows.set(k, 'not a sealed row');
  assert.equal((await w.store.read(Y)).state, 'unreadable');
  let seen: KnowViewerRow | null | undefined;
  const s = await knowViewerSendRows(deps(w), Y, (r) => { seen = r; return plan(Y, [1])(r); });
  assert.equal(seen, null, 'planned as none: the viewer gets a FULL');
  assert.ok(commit(w, s));
  assert.equal((await w.store.read(Y)).state, 'read');
  w.rows.set(k, 'not a sealed row');
  await w.store.forget(Y);
  assert.equal((await w.store.read(Y)).state, 'absent');
});

test('VS-4 forget deletes one viewer\'s row; wipeAll deletes every row of this owner and nothing else', async () => {
  const w = await world();
  await send(w, Y, [1]);
  await send(w, Y2, [2]);
  const other = createSealedKnowViewerStore({ owner: OTHER, rowIdOf, kv: w.kv, sealer: w.sealer });
  const otherRow = KNOW_VIEWER_KEY_FAMILY + OTHER + ':' + await rowIdOf(Y);
  w.rows.set(otherRow, 'x');
  w.rows.set('know_table:' + OWNER + ':' + 'aa'.repeat(32), 'x');
  await w.store.forget(Y);
  assert.equal((await w.store.read(Y)).state, 'absent');
  assert.equal((await w.store.read(Y2)).state, 'read');
  await w.store.wipeAll();
  assert.equal((await w.store.read(Y2)).state, 'absent');
  assert.equal(w.rows.get(otherRow), 'x', 'another owner\'s row stays');
  assert.equal((await other.read(Y)).state, 'unreadable');
  assert.ok(w.rows.has('know_table:' + OWNER + ':' + 'aa'.repeat(32)), 'another family stays');
});

test('VL-1 a Remove raises n, adds the person to gone at the NEW n, deletes their own row, and opens or pins no other viewer row', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await send(w, Y2, [1, 3]);
  await send(w, fp(1), [2]); // the person's own row: they are a viewer too
  const before = w.rows.get(KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(Y));
  const l = await knowViewerLeave(deps(w), fp(1));
  const own = KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(fp(1));
  assert.deepEqual(l.pins.map((p) => p.key), [own], 'only the person\'s own row is pinned');
  assert.deepEqual(l.writes, [{ key: own, blob: undefined }], 'and only it is written: deleted');
  assert.ok(commit(w, l));
  assert.equal(w.rows.get(KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(Y)), before, 'another row is untouched');
  const c = await counter(w);
  assert.equal(c.state, 'read');
  assert.equal(c.n, 1);
  assert.deepEqual(c.gone, [{ person: fp(1), at: 1 }]);
});

test('VL-2 with no row of their own, the person\'s row is pinned ABSENT (one written meanwhile makes the commit lose)', async () => {
  const w = await world();
  const l = await knowViewerLeave(deps(w), fp(1));
  const own = KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(fp(1));
  assert.deepEqual(l.pins, [{ key: own, row: null }]);
  assert.deepEqual(l.writes, []);
  await send(w, fp(1), [2]);
  assert.equal(commit(w, l), false, 'a row written meanwhile: the Remove reads again');
});

test('VL-3 a second Remove of the same person keeps one entry, at the newer n; another person adds another entry', async () => {
  const w = await world();
  await remove(w, 1);
  await remove(w, 2);
  await remove(w, 1);
  const c = await counter(w);
  assert.equal(c.n, 3);
  assert.deepEqual(c.gone, [{ person: fp(2), at: 2 }, { person: fp(1), at: 3 }]);
});

test('VL-4 an unreadable counter: every viewer row of this owner goes by key, unopened, and the counter starts again; another owner and family stay; locked throws', async () => {
  const w = await world();
  await send(w, Y, [1]);
  await send(w, Y2, [2]);
  const otherRow = KNOW_VIEWER_KEY_FAMILY + OTHER + ':' + await rowIdOf(Y);
  w.rows.set(otherRow, 'x');
  w.rows.set('know_table:' + OWNER + ':' + 'aa'.repeat(32), 'x');
  w.rows.set(KNOW_VIEWER_COUNT_FAMILY + OWNER, 'damaged');
  await assert.rejects(knowViewerLeave(deps(w, false), fp(1)), 'a locked session decides nothing');
  const l = await knowViewerLeave(deps(w), fp(1));
  assert.equal(l.reset, 1);
  assert.ok(commit(w, l));
  assert.equal((await w.store.read(Y)).state, 'absent');
  assert.equal((await w.store.read(Y2)).state, 'absent');
  assert.equal(w.rows.get(otherRow), 'x');
  assert.ok(w.rows.has('know_table:' + OWNER + ':' + 'aa'.repeat(32)));
  const c = await counter(w);
  assert.equal(c.state, 'read');
  assert.deepEqual(c.gone, [], 'no row is left that could name anyone');
});

test('SD-1 a row clean at n, Remove C, then a plan: C is out of the stored row, and C\'s entry stays in gone until the pass', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  assert.ok(names((await read(w, Y)).row, 3));
  await remove(w, 3);
  assert.ok(names((await read(w, Y)).row, 3), 'the Remove opened no viewer row');
  await send(w, Y, [1, 2]);
  const r = await read(w, Y);
  assert.ok(!names(r.row, 3), 'C is out');
  assert.equal(r.clean, 1);
  assert.deepEqual((await counter(w)).gone, [{ person: fp(3), at: 1 }], 'the entry stays until the pass');
});

test('SD-2 a send that read the counter before a Remove loses its commit, and the next read leaves the person out, even from a NEW viewer row', async () => {
  const w = await world();
  // The send read the counter and the contacts (still with 3) before the Remove landed.
  const stale = await knowViewerSendRows(deps(w), Y, plan(Y, [1, 2, 3]));
  await remove(w, 3);
  assert.equal(commit(w, stale), false, 'the counter moved: the send loses');
  await send(w, Y, [1, 2]);
  assert.ok(!names((await read(w, Y)).row, 3));
});

test('SD-3 removed, linked again, planned: the person gets a new place and the next sends keep it', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  const oldPlace = (await read(w, Y)).row.state.places.get('know:' + fp(2));
  await remove(w, 2);
  await send(w, Y, [1, 2]); // linked again before this send
  const r1 = await read(w, Y);
  assert.ok(names(r1.row, 2), 'back in the table');
  assert.notEqual(r1.row.state.places.get('know:' + fp(2)), oldPlace, 'at a new place');
  await remove(w, 1);
  await send(w, Y, [2]);
  const r2 = await read(w, Y);
  assert.ok(names(r2.row, 2), 'a later clean does not take the person out again');
  assert.ok(!names(r2.row, 1));
});

test('SD-4 an unreadable counter at a send: every viewer row goes by key, the counter starts again, then the viewer gets a FULL', async () => {
  const w = await world();
  await send(w, Y, [1]);
  await send(w, Y2, [2]);
  w.rows.set(KNOW_VIEWER_COUNT_FAMILY + OWNER, 'damaged');
  const s = await knowViewerSendRows(deps(w), Y, plan(Y, [1]));
  assert.equal(s.wiped, true);
  assert.ok(commit(w, s));
  assert.equal((await w.store.read(Y)).state, 'absent');
  assert.equal((await w.store.read(Y2)).state, 'absent');
  let seen: KnowViewerRow | null | undefined;
  assert.ok(commit(w, await knowViewerSendRows(deps(w), Y, (r) => { seen = r; return plan(Y, [1])(r); })));
  assert.equal(seen, null, 'planned as none: a FULL');
});

test('SD-5 a Block while 200 viewer rows exist pins and writes only its own row and the counter, and lands at once', async () => {
  const w = await world();
  for (let v = 0; v < 200; v++) await send(w, fp(0x100000 + v), [1, 2]);
  const t = Date.now();
  const l = await knowViewerLeave(deps(w), fp(1));
  const ms = Date.now() - t;
  assert.equal(l.pins.length, 1);
  assert.equal(l.writes.length, 0, 'they have no viewer row of their own');
  assert.ok(commit(w, l), 'lands on the first try: sends never write the counter');
  assert.ok(ms < 200, `no row is opened (${ms} ms)`);
});

test('CP-1 the pass drops an entry only when every viewer row is clean of it; a row not yet cleaned holds it back; nothing to drop = null', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await send(w, Y2, [1, 2]);
  await remove(w, 2);
  assert.equal(await knowViewerClearPass(deps(w)).then((p) => p === null), true, 'both rows still clean at 0: nothing to drop');
  await send(w, Y, [1]);
  assert.equal(await knowViewerClearPass(deps(w)), null, 'Y2 is not cleaned yet');
  await send(w, Y2, [1]);
  const p = await knowViewerClearPass(deps(w));
  assert.ok(p && commit(w, p));
  assert.deepEqual((await counter(w)).gone, []);
  assert.equal((await counter(w)).n, 1, 'n is kept');
  assert.equal(await knowViewerClearPass(deps(w)), null);
});

test('CP-2 a Remove of D during the pass for C: the pass loses (its counter pin moved), and the next pass keeps D\'s entry', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  await remove(w, 2);
  await send(w, Y, [1, 3]);
  const pass = await knowViewerClearPass(deps(w));
  assert.ok(pass);
  await remove(w, 3);
  assert.equal(commit(w, pass), false, 'the counter moved: the pass loses');
  const again = await knowViewerClearPass(deps(w));
  assert.ok(again && commit(w, again));
  assert.deepEqual((await counter(w)).gone, [{ person: fp(3), at: 2 }], 'C dropped, D kept');
});

test('CP-3 a row that can\'t be read never holds an entry back; a locked session throws', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await remove(w, 2);
  w.rows.set(KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(Y), 'damaged');
  await assert.rejects(knowViewerClearPass(deps(w, false)));
  const p = await knowViewerClearPass(deps(w));
  assert.ok(p && commit(w, p));
  assert.deepEqual((await counter(w)).gone, []);
});

test('SD-6 a Remove that lands while the plan reads the contacts (after the counter was read) makes the send lose; the next send leaves the person out', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  const s = await knowViewerSendRows(deps(w), Y, async (r) => { await remove(w, 3); return plan(Y, [1, 2, 3])(r); });
  assert.equal(commit(w, s), false, 'the counter was read before the Remove: the send loses');
  assert.ok(names((await read(w, Y)).row, 3), 'nothing of the lost send was written');
  await send(w, Y, [1, 2]);
  assert.ok(!names((await read(w, Y)).row, 3));
});

// Deps that count reads, and a sealer that fails while "locked" (what a real session does after a lock).
function counting(w: World, gate: { locked: boolean } = { locked: false }) {
  const n = { get: 0, keys: 0 };
  const base = deps(w);
  const sealer: KnowSealer = { seal: (a, v) => w.sealer.seal(a, v), open: async (a, b) => { if (gate.locked) throw new Error('locked'); return w.sealer.open(a, b); } };
  return { n, d: { ...base, sealer, unlocked: () => !gate.locked, keys: (p: string) => { n.keys++; return base.keys(p); }, get: (k: string) => { n.get++; return base.get(k); } } };
}

test('CP-4 with gone empty the pass reads the counter row once and opens no viewer row', async () => {
  const w = await world();
  for (let v = 0; v < 20; v++) await send(w, fp(0x100000 + v), [1]);
  const c = counting(w);
  assert.equal(await knowViewerClearPass(c.d), null);
  assert.deepEqual(c.n, { get: 1, keys: 0 }, 'one read, no listing');
});

test('CP-5 the pass pauses before each viewer row', async () => {
  const w = await world();
  for (let v = 0; v < 5; v++) await send(w, fp(0x100000 + v), [1, 2]);
  await remove(w, 2);
  let pauses = 0;
  await knowViewerClearPass(deps(w), async () => { pauses++; });
  assert.equal(pauses, 5);
});

test('CP-6 a lock in the middle of the pass stops it: nothing is decided, gone stays (never read as an unreadable row)', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await send(w, Y2, [1, 2]);
  await remove(w, 2);
  await send(w, Y, [1]); // Y is clean, Y2 is not: the entry must stay
  const before = w.rows.get(KNOW_VIEWER_COUNT_FAMILY + OWNER);
  const gate = { locked: false };
  const c = counting(w, gate);
  await assert.rejects(knowViewerClearPass(c.d, async () => { gate.locked = true; }), 'the lock stops it');
  assert.equal(w.rows.get(KNOW_VIEWER_COUNT_FAMILY + OWNER), before, 'the counter is untouched');
  assert.deepEqual((await counter(w)).gone, [{ person: fp(2), at: 1 }]);
});

// The whole pass as the app runs it: each row cleaned in its own commit, then the drop.
async function fullPass(w: World) {
  for (const k of await knowViewerRowKeys(deps(w))) { const r = await knowViewerCleanRow(deps(w), k); if (r) commit(w, r); }
  const p = await knowViewerClearPass(deps(w));
  if (p) commit(w, p);
}
const rowKeyOf = async (viewer: string) => KNOW_VIEWER_KEY_FAMILY + OWNER + ':' + await rowIdOf(viewer);
const field = (b: number) => new Uint8Array(KNOW_LETTER_FIELD_BYTES).fill(b);
const packFieldOnly = (f: Uint8Array) => packKnowLetter({ kind: 3, field: f });
// A plan whose letters are NOT taken by the carrier: they wait in the row.
const planKeep = (viewer: string, ids: number[], f = field(0), trustBreak = false) => (row: KnowViewerRow | null) =>
  planKnowViewer({ row, myFp: OWNER, viewerFp: viewer, contacts: ids.map(contact), trustField: f, trustBreak, ask: false, now: 1, random: rnd }).row;
async function sendKeep(w: World, viewer: string, ids: number[], f = field(0), trustBreak = false) {
  assert.ok(commit(w, await knowViewerSendRows(deps(w), viewer, planKeep(viewer, ids, f, trustBreak))), 'the send lands');
}
// Step 1 of a send, the cleaned row handed to `decide` captured; nothing is committed.
async function stepOne(w: World, viewer: string) {
  let seen: KnowViewerRow | null = null;
  await knowViewerSendRows(deps(w), viewer, (r) => { seen = r; return r; });
  return seen as KnowViewerRow | null;
}
const kinds = (row: KnowViewerRow) => row.pending.map((p) => (p.carrierClass === 'bulk' ? 'full' : (() => { const r = readKnowLetter(p.bytes); return r.state === 'read' ? r.part.kind : 'refused'; })()));
const nextPlan = (row: KnowViewerRow, ids: number[]) =>
  planKnowViewer({ row: { ...row, pending: [] }, myFp: OWNER, viewerFp: Y, contacts: ids.map(contact), trustField: row.field, trustBreak: false, ask: false, now: 1, random: rnd });

test('WL-1 a FULL waiting, then a Remove: step 1 drops the FULL (it carries the slot), a FULL is owed, and the next plan is a FULL marked breakKind', async () => {
  const w = await world();
  await sendKeep(w, Y, [1, 2]);
  assert.deepEqual(kinds((await read(w, Y)).row), ['full'], 'the FULL waits');
  await remove(w, 2);
  const row = await stepOne(w, Y);
  assert.ok(row && !names(row, 2));
  assert.deepEqual(kinds(row), [], 'no waiting letter carries the slot');
  assert.equal(row.fullOwed, true);
  const next = nextPlan(row, [1]);
  assert.equal(next.letters.length, 1);
  assert.equal(next.letters[0].carrierClass, 'bulk', 'a FULL');
  assert.equal(next.letters[0].breakKind, true, 'marked breakKind');
});

test('WL-2 a SMALL waiting (with a Trust change and break), then a Remove: the SMALL goes, a field-only letter keeps ITS field and ITS breakKind under its batch id', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await sendKeep(w, Y, [1, 2, 3], field(7), true);
  const before = (await read(w, Y)).row;
  assert.deepEqual(kinds(before), ['small']);
  await remove(w, 3);
  const row = await stepOne(w, Y);
  assert.ok(row && !names(row, 3));
  assert.deepEqual(kinds(row), ['field-only'], 'only a field-only letter waits');
  const r = readKnowLetter(row.pending[0].bytes);
  assert.ok(r.state === 'read' && r.field.every((b) => b === 7), 'the SMALL\'s own Trust field');
  assert.equal(row.pending[0].breakKind, before.pending[0].breakKind, 'its breakKind');
  assert.equal(row.pending[0].batchId, before.pending[0].batchId);
  assert.equal(row.fullOwed, true);
});

test('WL-3 a field-only letter and a FULL waiting, then a Remove: the field-only stays as it was, the FULL goes', async () => {
  const w = await world();
  const f0 = field(0);
  await sendKeep(w, Y, [1, 2], f0);
  const r0 = (await read(w, Y)).row;
  const fieldOnly = { batchId: 'ab'.repeat(16), carrierClass: 'letter' as const, bytes: packFieldOnly(field(9)), breakKind: true };
  const s = await knowViewerSendRows(deps(w), Y, () => ({ ...r0, pending: [fieldOnly, ...r0.pending] }));
  assert.ok(commit(w, s));
  assert.deepEqual(kinds((await read(w, Y)).row), ['field-only', 'full']);
  await remove(w, 2);
  const row = await stepOne(w, Y);
  assert.ok(row);
  assert.deepEqual(row.pending, [fieldOnly], 'the field-only letter, unchanged');
  assert.equal(row.fullOwed, true);
});

test('WL-4 letters waiting but the removed person is in no place of the row: nothing is dropped, nothing is owed', async () => {
  const w = await world();
  await sendKeep(w, Y, [1, 2]);
  const before = (await read(w, Y)).row;
  await remove(w, 5);
  const row = await stepOne(w, Y);
  assert.ok(row);
  assert.deepEqual(kinds(row), ['full']);
  assert.equal(row.fullOwed, before.fullOwed);
});

test('CL-1 two viewers, a Remove, ONE pass: no row names C, gone is empty, and each viewer\'s next plan is a hide marked breakKind', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await send(w, Y2, [1, 2]);
  await remove(w, 2);
  await fullPass(w);
  assert.deepEqual((await counter(w)).gone, [], 'the pass dropped the entry');
  for (const v of [Y, Y2]) {
    const r = await read(w, v);
    assert.ok(!names(r.row, 2), 'the quiet viewer\'s own row no longer names C');
    assert.equal(r.clean, 1, 'stored clean at n');
    const next = planKnowViewer({ row: r.row, myFp: OWNER, viewerFp: v, contacts: [contact(1)], trustField: r.row.field, trustBreak: false, ask: false, now: 1, random: rnd });
    assert.equal(next.letters.length, 1);
    assert.equal(next.letters[0].carrierClass, 'letter', 'a SMALL');
    assert.equal(next.letters[0].breakKind, true, 'the slot is still in the last table: a hide, breakKind');
  }
});

test('CL-2 a send during the pass: whichever commits second loses, and nothing is lost', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await remove(w, 2);
  const clean = await knowViewerCleanRow(deps(w), await rowKeyOf(Y));
  assert.ok(clean);
  await send(w, Y, [1]);
  assert.equal(commit(w, clean), false, 'the send moved the row: the pass\'s row commit loses');
  assert.ok(!names((await read(w, Y)).row, 2));
  const w2 = await world();
  await send(w2, Y, [1, 2]);
  await remove(w2, 2);
  const s = await knowViewerSendRows(deps(w2), Y, plan(Y, [1]));
  const c2 = await knowViewerCleanRow(deps(w2), await rowKeyOf(Y));
  assert.ok(c2 && commit(w2, c2), 'the pass lands first');
  assert.equal(commit(w2, s), false, 'the send loses');
  assert.ok(!names((await read(w2, Y)).row, 2));
});

test('CL-3 a row cleaned at a higher n than the counter\'s (an older counter put back) means the counter is lost: at a send and in the pass EVERY row goes and the counter starts again', async () => {
  for (const road of ['send', 'pass'] as const) {
    const w = await world();
    await send(w, Y, [1, 2, 3]);
    await send(w, Y2, [1, 2, 3]);
    await remove(w, 2);
    const older = w.rows.get(KNOW_VIEWER_COUNT_FAMILY + OWNER)!;
    await remove(w, 3);
    await send(w, Y, [1]);
    assert.equal((await read(w, Y)).clean, 2);
    w.rows.set(KNOW_VIEWER_COUNT_FAMILY + OWNER, older);
    if (road === 'send') {
      const s1 = await knowViewerSendRows(deps(w), Y, plan(Y, [1]));
      assert.equal(s1.wiped, true, 'the send commits a wipe');
      assert.ok(commit(w, s1));
    } else {
      const r = await knowViewerCleanRow(deps(w), await rowKeyOf(Y));
      assert.ok(r && commit(w, r));
    }
    assert.equal((await w.store.read(Y)).state, 'absent', `${road}: the row cleaned past n went`);
    assert.equal((await w.store.read(Y2)).state, 'absent', `${road}: and so did the row that still named the person`);
    assert.deepEqual(await counter(w).then((c) => [c.state, c.n, c.gone]), ['read', 0, []], `${road}: the counter starts again`);
  }
});

test('LC-1 rows exist and the counter is deleted: the next Remove counts it lost, every row goes, and no row names the person afterwards', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  await send(w, Y2, [1, 2, 3]);
  w.rows.delete(KNOW_VIEWER_COUNT_FAMILY + OWNER);
  await remove(w, 3);
  for (const v of [Y, Y2]) assert.equal((await w.store.read(v)).state, 'absent', 'every viewer row went with the Remove');
  await send(w, Y, [1, 2]);
  assert.ok(!names((await read(w, Y)).row, 3));
});

test('LC-2 rows exist and the counter is deleted: the pass counts it lost and wipes every row under the counter\'s pin', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  await send(w, Y2, [1, 2]);
  w.rows.delete(KNOW_VIEWER_COUNT_FAMILY + OWNER);
  const p = await knowViewerClearPass(deps(w));
  assert.ok(p && commit(w, p));
  for (const v of [Y, Y2]) assert.equal((await w.store.read(v)).state, 'absent');
  assert.equal((await counter(w)).state, 'read', 'a fresh counter');
});

test('LC-3 the first send stores its row AND the counter (n 0) in one commit, so a counter absent beside rows can only mean lost', async () => {
  const w = await world();
  assert.equal((await counter(w)).state, 'absent');
  await send(w, Y, [1]);
  assert.deepEqual(await counter(w).then((c) => [c.state, c.n]), ['read', 0]);
  await send(w, Y2, [1]);
  assert.equal((await w.store.read(Y)).state, 'read', 'the second viewer\'s first send is not a wipe');
});

test('LC-4 the pass with no counter and no viewer row writes nothing', async () => {
  const w = await world();
  assert.equal(await knowViewerClearPass(deps(w)), null);
  assert.deepEqual(await knowViewerRowKeys(deps(w)), []);
  assert.equal(w.rows.size, 0);
});

test('LC-5 a pass\'s wipe pins the counter: a Remove landing after it decided makes the wipe lose, and nothing is deleted', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  await remove(w, 2);
  const older = w.rows.get(KNOW_VIEWER_COUNT_FAMILY + OWNER)!;
  await remove(w, 3);
  await send(w, Y, [1]);
  w.rows.set(KNOW_VIEWER_COUNT_FAMILY + OWNER, older);
  const wipe = await knowViewerCleanRow(deps(w), await rowKeyOf(Y));
  assert.ok(wipe);
  await remove(w, 5);
  assert.equal(commit(w, wipe), false, 'the counter moved: the wipe loses');
  assert.equal((await w.store.read(Y)).state, 'read', 'no row was deleted ahead of the commit');
});

test('RP-1 two sends to one viewer computed before either commits: the first lands, the second loses, and a retry plans again and lands', async () => {
  const w = await world();
  await send(w, Y, [1]);
  const a = await knowViewerSendRows(deps(w), Y, plan(Y, [1, 2]));
  const b = await knowViewerSendRows(deps(w), Y, plan(Y, [1, 3]));
  assert.ok(commit(w, a));
  assert.equal(commit(w, b), false, 'the row moved: the second loses');
  await send(w, Y, [1, 3]);
  assert.ok(names((await read(w, Y)).row, 3), 'the retry planned from the row as it is now and landed');
});

test('CL-4 a pass\'s row commit pins the counter: a Remove landing after the pass read the row makes that commit lose', async () => {
  const w = await world();
  await send(w, Y, [1, 2, 3]);
  await remove(w, 2);
  const clean = await knowViewerCleanRow(deps(w), await rowKeyOf(Y));
  assert.ok(clean);
  await remove(w, 3);
  assert.equal(commit(w, clean), false, 'the counter moved: the row commit loses');
  await fullPass(w);
  const r = await read(w, Y);
  assert.ok(!names(r.row, 2) && !names(r.row, 3), 'the next pass takes both out');
});

test('PS-1 the pass\'s first read: with 20 viewer rows and nobody in gone, ONE read and no listing says empty; somebody in gone, or no counter, says go', async () => {
  const w = await world();
  for (let v = 0; v < 20; v++) await send(w, fp(0x100000 + v), [1, 2]);
  const c = counting(w);
  assert.equal(await knowViewerPassStart(c.d), 'empty');
  assert.deepEqual(c.n, { get: 1, keys: 0 }, 'one read, no listing');
  await remove(w, 2);
  assert.equal(await knowViewerPassStart(deps(w)), 'go');
  const w2 = await world();
  assert.equal(await knowViewerPassStart(deps(w2)), 'go', 'no counter: step 2 decides whether it is lost');
});

test('WL-5 a damaged waiting letter and a Remove: it goes, and the row\'s field is reset so the next plan sends the Trust field again', async () => {
  const w = await world();
  await send(w, Y, [1, 2]);
  const r0 = (await read(w, Y)).row;
  const damaged = { batchId: 'cd'.repeat(16), carrierClass: 'letter' as const, bytes: new Uint8Array([1, 2, 3]), breakKind: false };
  assert.ok(commit(w, await knowViewerSendRows(deps(w), Y, () => ({ ...r0, field: field(7), pending: [damaged] }))));
  await remove(w, 2);
  const row = await stepOne(w, Y);
  assert.ok(row);
  assert.deepEqual(row.pending, [], 'the damaged letter went');
  assert.ok(row.field.every((b) => b === 0), 'the field counts as not sent');
  const next = planKnowViewer({ row: { ...row, fullOwed: false }, myFp: OWNER, viewerFp: Y, contacts: [contact(1)], trustField: field(7), trustBreak: false, ask: false, now: 1, random: rnd });
  assert.ok(next.letters.some((l) => { const x = readKnowLetter(l.bytes); return x.state === 'read' && x.field.every((b) => b === 7); }), 'the next plan carries the field');
});
