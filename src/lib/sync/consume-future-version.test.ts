// src/lib/sync/consume-future-version.test.ts
// A contact update whose number is ahead of this device's clock, with real signatures. Transport, decrypt and store are stand-ins.
// Run: npx tsx --test src/lib/sync/consume-future-version.test.ts

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readKey } from 'openpgp';
import { signWithEnvelope } from '@/lib/crypto/sign-envelope';
import { DOMAIN_CONTACT_UPDATE, contactUpdateSigningInput, type ContactUpdateEnvelope } from '@/lib/format/envelope';
import type { SignedContactUpdate, KnownContactIdentity } from '@/lib/trust/contact-update';
import type { StoredContact } from '@/lib/contacts/apply-contact-update';
import { consumeInboundContactUpdates, type ConsumeDeps, type KnownContact } from './consume-mailbox';

interface Identity { fingerprint: string; publicKey: string; privateKey: string; passphrase: string }

async function makeIdentity(name: string): Promise<Identity> {
  const passphrase = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart — 'ed25519' is valid at runtime (see core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }],
    passphrase,
    format: 'armored',
  });
  const fingerprint = (await readKey({ armoredKey: publicKey })).getFingerprint();
  return { fingerprint, publicKey, privateKey, passphrase };
}

async function signUpdate(env: ContactUpdateEnvelope, bob: Identity): Promise<SignedContactUpdate> {
  const signature = await signWithEnvelope(DOMAIN_CONTACT_UPDATE, contactUpdateSigningInput(env), bob.privateKey, bob.passphrase);
  return { envelope: env, signature };
}

let alice: Identity;
let bob: Identity;
let carol: Identity;

before(async () => {
  alice = await makeIdentity('alice');
  bob = await makeIdentity('bob');
  carol = await makeIdentity('carol');
});

/** A relay that lets go of what is acked. */
function relay(box: Array<{ envelope_id: string; blob: string }>) {
  const r = {
    box,
    fetchImpl: (async (url: string, init?: RequestInit) => {
      if (String(url).includes('/queue')) return new Response(JSON.stringify(r.box));
      const ids = (JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids;
      r.box = r.box.filter((e) => !ids.includes(e.envelope_id));
      return new Response('{}');
    }) as unknown as typeof fetch,
  };
  return r;
}

function aliceStore(records: Map<string, KnownContact>) {
  const persisted: Array<{ id: string; next: StoredContact }> = [];
  const store = {
    lookup: async (fp: string) => records.get(fp) ?? null,
    persist: async (id: string, next: StoredContact) => { persisted.push({ id, next }); },
  };
  return { store, persisted };
}

function bobKnownToAlice(atVersion = 0): KnownContact {
  const known: KnownContactIdentity = {
    fingerprint: bob.fingerprint,
    epoch: 0,
    version: atVersion,
    classicalPublicKeyArmored: bob.publicKey,
  };
  const current: StoredContact = {
    id: 'contact-bob',
    fingerprint: bob.fingerprint,
    name: 'Bob (old name)',
    email: 'bob@old.test',
    public_key: bob.publicKey,
    trust_level: 'verified',
    added_at: '2026-01-01T00:00:00.000Z',
    version: atVersion,
  };
  return { known, current };
}

function baseDeps(overrides: Partial<ConsumeDeps>): ConsumeDeps {
  return {
    owner: { fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKey, privateKeyArmored: alice.privateKey, passphrase: alice.passphrase },
    decrypt: async () => null,
    store: { lookup: async () => null, persist: async () => {} },
    relayBase: 'http://relay.test/api/relay',
    now: () => '2026-08-19T00:00:00.000Z',
    ...overrides,
  };
}

const T = Date.UTC(2026, 11, 28, 12) / 1000;
const iso = (s: number) => new Date(s * 1000).toISOString();
const update = (version: number, name = `v${version}`): ContactUpdateEnvelope => ({ fingerprint: bob.fingerprint, epoch: 0, version, updated_at: iso(T), changed_fields: ['display_name'], delta: { display_name: name } });
/** One mailbox; each letter's blob names the signed update it opens to. */
async function world(updates: Array<{ version: number; by?: Identity }>) {
  const signed = new Map<string, SignedContactUpdate>();
  for (const [i, u] of updates.entries()) signed.set(`b${i}`, await signUpdate(update(u.version), u.by ?? bob));
  const r = relay(updates.map((_, i) => ({ envelope_id: `e${i}`, blob: `b${i}` })));
  const records = new Map([[bob.fingerprint, bobKnownToAlice(9)]]);
  const { store, persisted } = aliceStore(records);
  const poll = (at: number) => consumeInboundContactUpdates(baseDeps({ decrypt: async (blob) => signed.get(blob) ?? null, store, now: () => iso(at), fetchImpl: r.fetchImpl }));
  return { r, persisted, poll, left: () => r.box.map((e) => e.envelope_id) };
}

test('FV1 an update of the contact numbered more than a day ahead waits on the relay, and is taken once this clock has caught up', async () => {
  const w = await world([{ version: T + 2 * 86400 }]);
  const s = await w.poll(T);
  assert.deepEqual([s.applied, s.acked, w.left()], [0, 0, ['e0']]);
  assert.equal(w.persisted.length, 0, 'the number does not become the floor');
  assert.equal((await w.poll(T + 86400)).applied, 1);
  assert.deepEqual(w.left(), []);
});

test('FV2 a number ahead by up to a day, one at the clock, and a small one above the last seen are all taken', async () => {
  for (const version of [T + 86400, T, 10]) {
    const w = await world([{ version }]);
    assert.equal((await w.poll(T)).applied, 1, String(version));
    assert.deepEqual(w.left(), []);
  }
});

test('FV3 a far number that the contact did not sign never waits: it is dropped and acked like any other forgery', async () => {
  const w = await world(Array.from({ length: 6 }, () => ({ version: 4102444800, by: alice })));
  const s = await w.poll(T);
  assert.deepEqual([s.applied, w.left()], [0, []]);
  assert.equal(s.lost['unverified-frame'], 6);
});

test('FV4 of waiting updates of the same field only the one with the highest number stays, whatever their order; an honest one between them is taken', async () => {
  const far = T + 10 * 86400;
  const w = await world([{ version: far + 4 }, { version: far + 1 }, { version: T }, { version: far + 5 }, { version: far + 2 }, { version: far + 3 }]);
  const s = await w.poll(T);
  assert.equal(s.applied, 1);
  assert.deepEqual(w.left(), ['e3']);
  assert.deepEqual(s.lost, {}, 'what is covered is no loss');
});

test('FV5 a device whose own clock is before the build can\'t judge, so it takes the update instead of keeping it for good', async () => {
  const w = await world([{ version: T }]);
  assert.equal((await w.poll(Date.UTC(2020, 0, 1) / 1000)).applied, 1);
});

/** One mailbox of signed updates of bob's with these deltas, numbered in the order they were sent. */
async function deltas(list: Array<Record<string, unknown>>, first: number) {
  const signed = new Map<string, SignedContactUpdate>();
  for (const [i, delta] of list.entries())
    signed.set(`b${i}`, await signUpdate({ fingerprint: bob.fingerprint, epoch: 0, version: first + i, updated_at: iso(first + i), changed_fields: Object.keys(delta), delta } as ContactUpdateEnvelope, bob));
  return () => {
    const r = relay(list.map((_, i) => ({ envelope_id: `e${i}`, blob: `b${i}` })));
    const { store, persisted } = aliceStore(new Map([[bob.fingerprint, bobKnownToAlice(9)]]));
    const poll = (at: number) => consumeInboundContactUpdates(baseDeps({ decrypt: async (blob) => signed.get(blob) ?? null, store, now: () => iso(at), fetchImpl: r.fetchImpl }));
    return { poll, persisted, left: () => r.box.map((e) => e.envelope_id) };
  };
}

test('FV6 this clock is three days behind and the contact changes different things: once the clock is right, every one has arrived', async () => {
  const open = await deltas([{ phones: ['+15550001'] }, { emails: ['bob@new.test'] }, { note: 'moved' }, { handles: { signal: '+15550002' } }, { handles: { telegram: 'bob' } }, { urls: ['https://bob.test'] }], T);
  for (const [label, first] of [['control: the clock is right from the start', T + 60], ['three days behind', T - 3 * 86400]] as const) {
    const w = open();
    const s = await w.poll(first);
    if (first < T) assert.deepEqual([s.applied, s.acked, w.left().length], [0, 0, 6], 'all wait');
    await w.poll(T + 60);
    assert.deepEqual(w.left(), [], label);
    const has = (f: (c: Record<string, unknown>) => unknown) => w.persisted.some((p) => f(p.next as Record<string, unknown>));
    const all = JSON.stringify(w.persisted.map((p) => p.next));
    assert.ok(has((c) => c.phone === '+15550001') && has((c) => c.email === 'bob@new.test') && has((c) => c.notes === 'moved'), label);
    assert.ok(all.includes('+15550002') && all.includes('"telegram":"bob"') && all.includes('https://bob.test'), label);
  }
});

test('FV7 twenty waiting updates of the same two messengers leave the newest of each', async () => {
  const w = (await deltas(Array.from({ length: 20 }, (_, i) => ({ handles: { [i % 2 ? 'signal' : 'telegram']: `x${i}` } })), T + 9 * 86400))();
  await w.poll(T);
  assert.deepEqual(w.left(), ['e18', 'e19']);
});

test('FV8 a newer update that empties the list of emails does not push out an older one that set the address', async () => {
  const w = (await deltas([{ emails: ['bob@new.test'] }, { emails: [] }], T + 9 * 86400))();
  await w.poll(T);
  assert.deepEqual(w.left(), ['e0', 'e1']);
});

test('FV9 a waiting update of one contact never pushes out one of another contact', async () => {
  const far = T + 9 * 86400;
  const signed = new Map<string, SignedContactUpdate>([
    ['b0', await signUpdate(update(far), bob)],
    ['b1', await signUpdate({ ...update(far + 5), fingerprint: carol.fingerprint }, carol)],
  ]);
  const b = bobKnownToAlice(9);
  const c: KnownContact = { known: { ...b.known, fingerprint: carol.fingerprint, classicalPublicKeyArmored: carol.publicKey }, current: { ...b.current, id: 'contact-carol', fingerprint: carol.fingerprint, public_key: carol.publicKey } };
  const r = relay([{ envelope_id: 'e0', blob: 'b0' }, { envelope_id: 'e1', blob: 'b1' }]);
  const { store, persisted } = aliceStore(new Map([[bob.fingerprint, b], [carol.fingerprint, c]]));
  const poll = (at: number) => consumeInboundContactUpdates(baseDeps({ decrypt: async (blob) => signed.get(blob) ?? null, store, now: () => iso(at), fetchImpl: r.fetchImpl }));
  await poll(T);
  assert.deepEqual(r.box.map((e) => e.envelope_id), ['e0', 'e1']);
  await poll(far + 60);
  assert.deepEqual(persisted.map((p) => p.id).sort(), ['contact-bob', 'contact-carol']);
});

/** A store that keeps what it is given, so the next update lands on the changed contact; the letters in the order they were sent. */
function livingWorld(signed: SignedContactUpdate[]) {
  let rec: KnownContact = structuredClone(bobKnownToAlice(9));
  const r = relay(signed.map((_, i) => ({ envelope_id: `e${i}`, blob: `b${i}` })));
  const store = {
    lookup: async (fp: string) => (fp === bob.fingerprint ? structuredClone(rec) : null),
    persist: async (_id: string, next: StoredContact) => {
      const current = { ...rec.current, ...structuredClone(next) } as StoredContact;
      rec = { current, known: { ...rec.known, version: current.version as number } };
    },
  };
  const poll = (at: number) => consumeInboundContactUpdates(baseDeps({ decrypt: async (blob) => signed[Number(blob.slice(1))] ?? null, store, now: () => iso(at), fetchImpl: r.fetchImpl }));
  const seen = () => {
    const c = rec.current as Record<string, unknown>;
    const info = (c.contact_info ?? {}) as Record<string, unknown>;
    return JSON.stringify([c.name, c.email, c.emails, c.phone, c.phones, c.notes, Object.entries((info.handles ?? {}) as Record<string, string>).sort(), info.urls]);
  };
  return { poll, seen, left: () => r.box.map((e) => e.envelope_id) };
}
const signDelta = (version: number, delta: Record<string, unknown>) =>
  signUpdate({ fingerprint: bob.fingerprint, epoch: 0, version, updated_at: iso(T), changed_fields: Object.keys(delta), delta } as ContactUpdateEnvelope, bob);

test('FV10 random series of updates: a clock three days behind that is set right later ends with the same contact as a right clock', async () => {
  let seed = 797;
  const rnd = (n: number) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >> 8) % n; };
  let letGo = 0;
  const SERIES = 6; // about two seconds each; 60 of them have been run once
  for (let run = 0; run < SERIES; run++) {
    const list: SignedContactUpdate[] = [];
    for (let i = 0; i < 9; i++) {
      const d: Record<string, unknown> = {};
      const x = `${run}-${i}`;
      for (let k = 0; k <= rnd(2); k++) {
        const f = rnd(6);
        if (f === 0) d.emails = rnd(3) ? [`a${x}@x.test`] : [];
        else if (f === 1) d.phones = rnd(3) ? [`+1555${run}${i}`] : [];
        else if (f === 2) d.note = x;
        else if (f === 3) d.display_name = `N${x}`;
        else if (f === 4) d.urls = rnd(3) ? [`https://${x}.test`] : [];
        else d.handles = { [['signal', 'telegram'][rnd(2)]]: rnd(3) ? x : '', ...(rnd(2) ? { signal: `s${x}` } : {}) };
      }
      list.push(await signDelta(T + i, d));
    }
    const right = livingWorld(list);
    await right.poll(T + 60);
    const late = livingWorld(list);
    await late.poll(T - 3 * 86400);
    letGo += 9 - late.left().length;
    await late.poll(T + 60);
    assert.equal(late.seen(), right.seen(), `series ${run}: ${JSON.stringify(list.map((u) => u.envelope.delta))}`);
  }
  assert.ok(letGo > 2 * SERIES, `control: updates were let go (${letGo})`);
});

test('FV11 two newer updates that together write everything an older one writes let it go; one of them alone does not', async () => {
  const far = T + 9 * 86400;
  const both = await signDelta(far, { emails: ['a@x.test'], phones: ['+15550001'] });
  const email = await signDelta(far + 1, { emails: ['b@x.test'] });
  const alone = livingWorld([both, email]);
  await alone.poll(T);
  assert.deepEqual(alone.left(), ['e0', 'e1']);
  const together = livingWorld([both, email, await signDelta(far + 2, { phones: ['+15550002'] })]);
  await together.poll(T);
  assert.deepEqual(together.left(), ['e1', 'e2']);
});
