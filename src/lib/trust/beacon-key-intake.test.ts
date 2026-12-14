// beacon-key-intake: what a screen does with a 'replace' verdict, with every port faked (the real ports are wired in beacon-key-intake-real.ts).
// Run: npx tsx --test src/lib/trust/beacon-key-intake.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceContactBeaconKeyWith, type KeyIntakePorts, type ReplaceTarget } from './beacon-key-intake';
import type { BeaconSeeds } from '../identity/beacon-seeds';
import type { BeaconStorePort, PairRecord } from '../crypto/beacon-client';
import type { Point } from '../crypto/beacon-prover';

const WEEK_MS = 604_800_000, E = 3000, MID = E * WEEK_MS + 3_600_000;
const OLD_PT: Point = [BigInt(11), BigInt(22)];
const SIGNER = 'a'.repeat(64);
const CONTACT = { id: 'c1', fingerprint: 'fp-contact', beacon_public_key: 'KEY_OLD', beacon_key_generation: 5, beacon_key_signer: SIGNER };
const ROWKEYS = { public_key: 'PK', pq_kem_public_key: 'KEM', pq_sig_public_key: 'SIG' };
const TARGET: ReplaceTarget = { contact: CONTACT, next: { publicKey: 'KEY_NEW', keyGeneration: 6, signer: SIGNER, rowKeys: ROWKEYS } };

const memStore = (): BeaconStorePort & { data: Map<string, PairRecord>; writes: { n: number } } => {
  const data = new Map<string, PairRecord>(); const writes = { n: 0 };
  return {
    data, writes,
    get: async (id) => { const r = data.get(id); return r ? structuredClone(r) : undefined; },
    put: async (r) => { writes.n++; data.set(r.pairId, structuredClone(r)); },
    cas: async (id, v, next) => { if ((data.get(id)?.version ?? 0) !== v) return false; writes.n++; data.set(id, structuredClone(next)); return true; },
    pairs: async () => [...data.values()].map((r) => structuredClone(r)),
  };
};
const ports = (over: Partial<KeyIntakePorts> = {}) => {
  const store = memStore(); const log: string[] = []; const slotKeys: Point[] = [];
  let seeds: BeaconSeeds = {};
  const p: KeyIntakePorts = {
    pairIdFor: async (fp) => { log.push(`pairIdFor:${fp}`); return 'pair-1'; },
    decodeKey: async (k) => { log.push(`decode:${k}`); return k === 'KEY_OLD' ? OLD_PT : null; },
    ownSecret: async () => BigInt(123456789),
    seeds: { read: async () => ({ ...seeds }), update: async (m) => { seeds = m({ ...seeds }); return seeds; }, reset: async () => { seeds = {}; } },
    store, confirmed: { isConfirmed: async () => false },
    writeKeyIf: async (id, expected, next) => { log.push(`writeKeyIf:${id}:${expected.publicKey}/${expected.generation}/${expected.signer}->${next.publicKey}/${next.generation}/${next.signer}`); return true; },
    now: () => MID,
    slotOf: async (_x, y, e) => { slotKeys.push(y); return { H_e: String(10_000 + Number(y[0]) * 1000 + Number(e)), N: String(20_000 + Number(y[0]) * 1000 + Number(e)) }; },
    ...over,
  };
  return { p, store, log, slotKeys };
};
const withRow = (store: ReturnType<typeof memStore>) => store.data.set('pair-1', { pairId: 'pair-1', observedMatch: false, spentEpochs: [], refusedEpochs: [], rows: [{ rowId: 'r1', epoch: String(E), H_e: 'h', N: 'n', state: 'standing' }], pendingWithdraws: [], version: 1 });

test('IK1 a replace: the old key is decoded, the pair id is derived from the contact\'s fingerprint, the queue is committed, and the key is written as a compare-and-set on the OLD key and generation', async () => {
  const k = ports(); withRow(k.store);
  assert.deepEqual(await replaceContactBeaconKeyWith(k.p, TARGET), { kind: 'replaced', wasConfirmed: false });
  assert.deepEqual(k.log, ['decode:KEY_OLD', 'pairIdFor:fp-contact', `writeKeyIf:c1:KEY_OLD/5/${SIGNER}->KEY_NEW/6/${SIGNER}`]);
  assert.deepEqual(k.store.data.get('pair-1')!.pendingWithdraws.map((w) => w.rowId), ['r1'], 'queued and committed');
});

test('IK2 the plan is made from the OLD key: the derivation is only ever asked about the old point', async () => {
  const k = ports(); withRow(k.store);
  await replaceContactBeaconKeyWith(k.p, TARGET);
  assert.ok(k.slotKeys.length > 0, 'the plan did derive');
  assert.ok(k.slotKeys.every((y) => y[0] === OLD_PT[0] && y[1] === OLD_PT[1]), 'every derivation used the OLD key, never the new one');
});

test('IK3 REFUSED, nothing touched: an old key that cannot be decoded to a point (its rows cannot be named), a contact with no well-formed key, and a generation that is not newer', async () => {
  for (const [label, t] of [
    ['undecodable old key', { ...TARGET, contact: { ...CONTACT, beacon_public_key: 'KEY_UNDECODABLE' } }],
    ['no key held', { ...TARGET, contact: { id: 'c1', fingerprint: 'fp-contact' } }],
    ['malformed generation', { ...TARGET, contact: { ...CONTACT, beacon_key_generation: 'x' as unknown as number } }],
    ['not newer', { ...TARGET, next: { publicKey: 'KEY_NEW', keyGeneration: 5 } }],
    ['older', { ...TARGET, next: { publicKey: 'KEY_NEW', keyGeneration: 4 } }],
  ] as Array<[string, ReplaceTarget]>) {
    const k = ports(); withRow(k.store); const before = JSON.stringify(k.store.data.get('pair-1'));
    assert.deepEqual(await replaceContactBeaconKeyWith(k.p, t), { kind: 'refused' }, label);
    assert.ok(!k.log.some((l) => l.startsWith('writeKeyIf')), `${label}: the key was never written`);
    assert.equal(JSON.stringify(k.store.data.get('pair-1')), before, `${label}: the pair record is exactly as it was`);
  }
});

test('IK4 REFUSED, nothing touched: a locked session (the pair id cannot be derived) and an own beacon key that is held but cannot be read', async () => {
  const locked = ports({ pairIdFor: async () => { throw new Error('locked'); } }); withRow(locked.store);
  assert.deepEqual(await replaceContactBeaconKeyWith(locked.p, TARGET), { kind: 'refused' });
  assert.equal(locked.store.writes.n, 0, 'no write reached the pair store');
  const unreadable = ports({ ownSecret: async () => { throw new Error('held but unreadable'); } }); withRow(unreadable.store);
  const before = JSON.stringify(unreadable.store.data.get('pair-1'));
  assert.deepEqual(await replaceContactBeaconKeyWith(unreadable.p, TARGET), { kind: 'refused' }, 'an unreadable own key is NOT "no key": it proves nothing about the rows, so the plan fails and the replace is refused');
  assert.equal(JSON.stringify(unreadable.store.data.get('pair-1')), before);
  assert.ok(!unreadable.log.some((l) => l.startsWith('writeKeyIf')));
});

test('IK5 CONTROL for IK4: an own key that was never held (no secret) is not a failure: there is nothing to plan, and the replace goes ahead', async () => {
  const k = ports({ ownSecret: async () => undefined }); withRow(k.store);
  assert.deepEqual(await replaceContactBeaconKeyWith(k.p, TARGET), { kind: 'replaced', wasConfirmed: false });
});

test('IK6 a key write that does not apply (the contact moved) is a refusal, the queue stays committed, and the outcome never says replaced', async () => {
  const k = ports({ writeKeyIf: async () => false }); withRow(k.store);
  assert.deepEqual(await replaceContactBeaconKeyWith(k.p, TARGET), { kind: 'refused' });
  assert.deepEqual(k.store.data.get('pair-1')!.pendingWithdraws.map((w) => w.rowId), ['r1']);
});

test('IK7 it never throws, whatever a port does: a port that throws synchronously or rejects is a refusal', async () => {
  const sync = ports({ decodeKey: (() => { throw new Error('boom'); }) as KeyIntakePorts['decodeKey'] });
  assert.deepEqual(await replaceContactBeaconKeyWith(sync.p, TARGET), { kind: 'refused' });
});

test('IK8 NO STORAGE IMPORT, NO NETWORK, NO SWITCH: the composer imports no client store, no fetch, no wire switch; only the real-ports file touches storage', () => {
  const strip = (t: string) => t.replace(/\/\/[^\n]*/g, '');
  const src = strip(readFileSync(join(process.cwd(), 'src/lib/trust/beacon-key-intake.ts'), 'utf8'));
  assert.doesNotMatch(src, /\bfetch\b|isBeaconWireLive|claim-gates|createBeaconClient|createBeaconWire|identity\/client-store/);
  const real = strip(readFileSync(join(process.cwd(), 'src/lib/trust/beacon-key-intake-real.ts'), 'utf8'));
  assert.match(real, /identity\/client-store/, 'CONTROL: the real-ports file is where storage is imported');
  assert.doesNotMatch(real, /\bfetch\b|isBeaconWireLive|claim-gates/);
});

// ---- SOURCE-SHAPE pins for the two behaviours of the real-ports file that only the sealed stores can produce (the browser cannot make a key unreadable or move a contact
// mid-write). They are not behaviour tests, and they say so: they stop the file being edited into the unsafe shape without anyone noticing.
const realSrc = () => readFileSync(join(process.cwd(), 'src/lib/trust/beacon-key-intake-real.ts'), 'utf8').replace(/\/\/[^\n]*/g, '');

test('IK9 (source shape) an own beacon key that is held but unreadable THROWS in the real ports, and only a key that was never held answers "none"', () => {
  const src = realSrc();
  assert.match(src, /if \(r\.state === 'none'\) return undefined;/);
  assert.match(src, /if \(r\.state === 'unreadable'\) throw new Error\(/);
  assert.doesNotMatch(src, /unreadable'\)\s*return\s+undefined/, 'an unreadable key is never "no key"');
});

test('IK10 (source shape) the real key write is a compare-and-set on the old key, generation and signer and the same row keys, applied only if all still match', () => {
  const src = realSrc();
  assert.match(src, /updateContactIf\(contactId, \(cur\) => keyReplacePatch\(cur, expected, next\)\)/, 'the decision is the pure patch builder (tested on its own: KP2), run on the FRESH row each attempt');
  assert.match(src, /return r\.applied;/);
});

test('IK11 an old key that cannot be decoded refuses BY THE EXPLICIT RULE, not by a later accident: even with no own beacon key (so no plan would derive anything and nothing could throw), the replace is refused and nothing is written', async () => {
  // With an own key, a null old point happens to throw later, while deriving the plan, and the replace still refuses. With NO own key nothing is derived and nothing throws, so only the
  // explicit check stands between an undecodable old key and a replace. The rule is "if the old rows cannot be named, refuse": it must not depend on what happens to throw.
  const k = ports({ ownSecret: async () => undefined, decodeKey: async () => null }); withRow(k.store);
  const before = JSON.stringify(k.store.data.get('pair-1'));
  assert.deepEqual(await replaceContactBeaconKeyWith(k.p, TARGET), { kind: 'refused' });
  assert.ok(!k.log.some((l) => l.startsWith('writeKeyIf')), 'the key was never written');
  assert.equal(JSON.stringify(k.store.data.get('pair-1')), before, 'the pair record is exactly as it was');
});

test('IK12 a BUG error out of a port is a refusal AND is reported; an ordinary error is a refusal and is not (a refusal with no trace would hide a defect behind "could not save")', async () => {
  const seen: Array<{ where: string; err: unknown }> = [];
  const onUnexpected = (where: string, err: unknown) => { seen.push({ where, err }); };
  const bug = ports({ decodeKey: (() => { throw new ReferenceError('injected bug'); }) as KeyIntakePorts['decodeKey'], onUnexpected });
  assert.deepEqual(await replaceContactBeaconKeyWith(bug.p, TARGET), { kind: 'refused' });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].where, 'replace');
  assert.ok(seen[0].err instanceof ReferenceError);
  const plain = ports({ decodeKey: (() => { throw new Error('boom'); }) as KeyIntakePorts['decodeKey'], onUnexpected });
  assert.deepEqual(await replaceContactBeaconKeyWith(plain.p, TARGET), { kind: 'refused' });
  assert.equal(seen.length, 1, 'an ordinary error adds nothing');
});

test('IK13 (source shape) the real ports hand the reporter to the composer, so a bug in a replacement reaches the console and not nowhere', () => {
  const src = readFileSync('src/lib/trust/beacon-key-intake-real.ts', 'utf8');
  assert.match(src, /onUnexpected:\s*\(where,\s*err\)\s*=>\s*console\.error\(/);
});

test('IK14 the composer hands the reporter to the replacement: a bug in the sweep AFTER the key write reaches it, and the outcome is still replaced', async () => {
  const seen: Array<{ where: string; err: unknown }> = [];
  const x = ports({ onUnexpected: (where, err) => { seen.push({ where, err }); } });
  withRow(x.store);
  const realWrite = x.p.writeKeyIf;
  x.p.writeKeyIf = async (id, expected, next) => { const ok = await realWrite(id, expected, next); x.store.get = async () => { throw new TypeError('injected bug'); }; return ok; };
  assert.deepEqual(await replaceContactBeaconKeyWith(x.p, TARGET), { kind: 'replaced', wasConfirmed: false });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].where, 'replace-sweep');
});

test('IK15 a reporter that THROWS changes nothing in the composer: a bug out of a port is still a refusal, and does not reject', async () => {
  const x = ports({ decodeKey: (() => { throw new ReferenceError('injected bug'); }) as KeyIntakePorts['decodeKey'], onUnexpected: () => { throw new Error('reporter exploded'); } });
  assert.deepEqual(await replaceContactBeaconKeyWith(x.p, TARGET), { kind: 'refused' });
});

test('IK16 (source shape) the old key answers for THIS pair only: nothing in the replacement asks about another pair, so no behaviour can see this limit, and it is pinned as written', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/trust/beacon-key-intake.ts'), 'utf8');
  assert.match(src, /counterpartY:\s*async \(p\)\s*=>\s*\(p === pairId \? oldPoint : undefined\)/);
});

test('IK17 the signer travels with the key into the ONE compare-and-set: the write is told the signer the row holds NOW and the signer of the new key, and the outcome is replaced', async () => {
  const k = ports(); withRow(k.store);
  const seen: Array<[unknown, unknown]> = [];
  k.p.writeKeyIf = async (_id, expected, next) => { seen.push([expected.signer, next.signer]); return true; };
  const HELD_SIGNER = 'b'.repeat(64);
  assert.equal((await replaceContactBeaconKeyWith(k.p, { contact: { ...CONTACT, beacon_key_signer: HELD_SIGNER }, next: TARGET.next })).kind, 'replaced');
  assert.deepEqual(seen, [[HELD_SIGNER, SIGNER]], 'the write is told the signer the row holds NOW (expected) and the new key\'s signer (next): two different values, so neither can stand in for the other');
});

test('IK18 REFUSED, nothing touched: a replacement whose new key carries no durable signer (missing, a spelling, or not 64 lowercase hex) is never written: a key never lands without its signer', async () => {
  for (const signer of [undefined, null, '', SIGNER.toUpperCase(), SIGNER.slice(0, 16), SIGNER + '\n', ' ' + SIGNER, 42]) {
    const k = ports(); withRow(k.store);
    const out = await replaceContactBeaconKeyWith(k.p, { contact: CONTACT, next: { publicKey: 'KEY_NEW', keyGeneration: 6, signer: signer as unknown as string, rowKeys: ROWKEYS } });
    assert.deepEqual(out, { kind: 'refused' }, `signer ${JSON.stringify(signer)}`);
    assert.ok(!k.log.some((l) => l.startsWith('writeKeyIf')), `signer ${JSON.stringify(signer)}: the key was never written`);
    assert.equal(k.store.data.get('pair-1')!.pendingWithdraws.length, 0, `signer ${JSON.stringify(signer)}: and nothing was queued either (refused BEFORE the release)`);
  }
});

test('IK19 (source shape) the signer-only backfill is its own compare-and-set on the fresh row: THAT key at THAT generation, NO signer, the same row keys; it writes the signer alone', () => {
  const src = realSrc();
  assert.match(src, /export async function backfillContactBeaconSigner\(contactId: string, target: SignerBackfillTarget\): Promise<boolean>/);
  assert.match(src, /updateContactIf\(contactId, \(cur\) => signerBackfillPatch\(cur, target\)\)/, 'the decision is the pure patch builder (KP1), run on the FRESH row each attempt');
  assert.match(src, /export async function backfillContactBeaconSigner(?:(?!export )[\s\S])*?return r\.applied;\s*\} catch \{\s*return false;\s*\}/, 'it never throws: any failure answers false (anchored to THIS function)');
});

test('IK20 REFUSED, nothing touched: a replacement with no row keys to bind to (missing, or a key that is not a string) is never written: the id and the row it is checked against must be one read', async () => {
  for (const rowKeys of [undefined, {}, { ...ROWKEYS, public_key: undefined }, { ...ROWKEYS, pq_kem_public_key: 5 }, { ...ROWKEYS, pq_sig_public_key: '' }]) {
    const k = ports(); withRow(k.store);
    const out = await replaceContactBeaconKeyWith(k.p, { contact: CONTACT, next: { publicKey: 'KEY_NEW', keyGeneration: 6, signer: SIGNER, rowKeys: rowKeys as unknown as typeof ROWKEYS } });
    assert.deepEqual(out, { kind: 'refused' }, JSON.stringify(rowKeys));
    assert.ok(!k.log.some((l) => l.startsWith('writeKeyIf')), 'the key was never written');
    assert.equal(k.store.data.get('pair-1')!.pendingWithdraws.length, 0, 'and nothing was queued (refused BEFORE the release)');
  }
});

test('IK21 the row keys ride into the write with the new key (so the compare-and-set can bind to them)', async () => {
  const k = ports(); withRow(k.store);
  const seen: unknown[] = [];
  k.p.writeKeyIf = async (_id, _expected, next) => { seen.push(next.rowKeys); return true; };
  assert.equal((await replaceContactBeaconKeyWith(k.p, TARGET)).kind, 'replaced');
  assert.deepEqual(seen, [ROWKEYS]);
});

test('IK22 (source shape) the key BACKFILL onto an existing row is its own compare-and-set on the fresh row (no key, no generation, no signer, the same row keys), never the generic update; it never throws', () => {
  const src = realSrc();
  assert.match(src, /export async function backfillContactBeaconKey\(contactId: string, target: KeyBackfillTarget\): Promise<boolean>/);
  assert.match(src, /updateContactIf\(contactId, \(cur\) => keyBackfillPatch\(cur, target\)\)/, 'the decision is the pure patch builder (KP3), run on the FRESH row each attempt');
  assert.match(src, /export async function backfillContactBeaconKey(?:(?!export )[\s\S])*?return r\.applied;\s*\} catch \{\s*return false;\s*\}/, 'it never throws: any failure answers false (anchored to THIS function)');
});
