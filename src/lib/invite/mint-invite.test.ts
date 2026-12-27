// src/lib/invite/mint-invite.test.ts
// Run: npx tsx --test src/lib/invite/mint-invite.test.ts
process.env.RELAY_DB_PATH = ':memory:';
process.env.GROW_CREATE_RATE_MAX = '1000000';
process.env.RELAY_DISK_WATERMARK_PCT = '100';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { generateKey } from 'openpgp';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { CLIENT_IP_HEADER } from '@/lib/relay/client-ip';
import { __closeGrowDbForTests, readGrowDrop, revokeHashOf } from '@/lib/relay/grow-store';
import { resolveRelay } from '@/lib/sync/relay';
import { inviteRelay } from './invite-relay';
import { deriveMeetingKeys, parseInvitePackage, verifyMeetBlock } from './meeting';
import {
  INVITE_LIFETIME_MS, KEYS_KEPT_AFTER_END_MS, MAX_OPEN_INVITES, TooManyInvites, UNFINISHED_AFTER_MS, changeInviteCap, mintInvite, revokeHashOfToken, revokeInvite, tidyInvites,
  type Giver, type InvitePorts, type MeetingRecord, type RevokeNote,
} from './mint-invite';

const T0 = 1_800_000_000_000;
const dsa = ml_dsa87.keygen();
let giver: Giver, pub: string;
before(async () => {
  const k = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name: 'svrnty' }], passphrase: 'p', format: 'armored' });
  pub = k.publicKey;
  giver = { fingerprint: 'a1'.repeat(32), card: { identity: {} } as never, signer: { privateKeyArmored: k.privateKey, passphrase: 'p', pqSigningSecret: dsa.secretKey }, relayOrigin: 'https://relay.example' };
});

/** The network: the app's requests go to the relay's own route handlers, on the test's clock. `answer` stands in for the relay when set. */
const net = { sent: [] as Array<{ url: string; init?: RequestInit }>, answer: null as null | (() => Response) };
const real = { fetch: globalThis.fetch, now: Date.now };
before(() => {
  Date.now = () => w?.clock ?? real.now();
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    net.sent.push({ url, init });
    if (net.answer) return net.answer();
    const req = new Request(`http://r.test${url}`, { ...init, headers: { ...init?.headers, [CLIENT_IP_HEADER]: '198.18.0.1' } });
    if (url === '/api/relay') return (await import('../../../app/api/relay/route')).POST(req);
    const route = await import('../../../app/api/relay/[code]/route');
    return (init?.method === 'POST' ? route.POST : route.GET)(req, { params: Promise.resolve({ code: url.split('/').pop()! }) });
  }) as typeof fetch;
});
after(() => { globalThis.fetch = real.fetch; Date.now = real.now; __closeGrowDbForTests(); });

/** A store in memory that copies what it is given, and the app's own way to the relay. */
function world() {
  const w = {
    clock: T0, log: [] as string[], fail: new Set<string>(), recs: new Map<string, MeetingRecord>(), roots: new Map<string, Uint8Array>(), codes: new Map<string, { cap: number; until: number }>(), notes: [] as RevokeNote[], texts: [] as string[],
    ports: null as unknown as InvitePorts,
  };
  const step = (n: string) => { w.log.push(n); if (w.fail.has(n)) throw new Error(`planned: ${n}`); };
  const gone = (box: string) => { w.roots.delete(box); return w.recs.delete(box); };
  w.ports = {
    now: () => w.clock,
    store: {
      async begin(r, root, now, max) { step('begin'); if ([...w.recs.values()].filter((x) => x.expires > now).length >= max) return false; w.recs.set(r.box, { ...r }); w.roots.set(r.box, root.slice()); return true; },
      async publish(box, code) { step('publish'); const r = w.recs.get(box); if (!r) throw new Error('gone'); r.code = code; w.codes.set(code, { cap: r.cap, until: r.expires }); },
      async list() { return [...w.recs.values()].map((r) => ({ ...r })); },
      async getRoot(box) { step('getRoot'); return w.roots.get(box)?.slice() ?? null; },
      async setCap(box, cap) { step('setCap'); const r = w.recs.get(box); if (!r) return false; r.cap = cap; w.codes.get(r.code!)!.cap = cap; return true; },
      async close(box, note) { step('close'); if (!gone(box)) return false; w.codes.get(note.code)!.until = 0; w.notes.push(note); return true; },
      async drop(box) { step('drop'); const r = w.recs.get(box); if (!r || (r.code !== null && r.expires + KEYS_KEPT_AFTER_END_MS > w.clock)) return false; return gone(box); },
      async notes() { return [...w.notes]; },
      async forgetNote(code) { w.notes = w.notes.filter((n) => n.code !== code); },
    },
    relay: {
      async upload(text, revokeHash) {
        step('upload'); w.texts.push(text);
        return inviteRelay.upload(text, revokeHash);
      },
      async revoke(code, token) {
        step('revoke');
        return inviteRelay.revoke(code, token);
      },
    },
  };
  return w;
}
let w: ReturnType<typeof world>;
beforeEach(() => { w = world(); net.sent = []; net.answer = null; });
const make = (cap = 3, channel: 'remote' | 'in_person' = 'remote') => mintInvite(giver, { cap, channel }, w.ports);
const onRelay = (code: string) => !!readGrowDrop(code, w.clock);

test('the secret is stored before the link goes up, and the code before the link is shown', async () => {
  const made = await make();
  assert.deepEqual(w.log, ['begin', 'upload', 'publish']);
  assert.equal(w.recs.get(made.box)!.code, made.code);
  assert.deepEqual(w.codes.get(made.code), { cap: 3, until: T0 + INVITE_LIFETIME_MS });
});

test('the link names the mailbox whose secret is stored, ends when the code does, and verifies', async () => {
  const made = await make();
  const pack = parseInvitePackage(w.texts[0])!;
  assert.equal(pack.meet.box, deriveMeetingKeys(w.roots.get(made.box)!).box);
  assert.equal(pack.meet.expires, w.codes.get(made.code)!.until);
  assert.equal(await verifyMeetBlock(pack.meet, { fingerprint: giver.fingerprint, publicKeyArmored: pub, pqSigningPublicKey: dsa.publicKey }, { relayOrigin: giver.relayOrigin, now: T0 }), 'ok');
});

test('a step that fails shows no link and leaves nothing: no record, no code, no link at the relay', async () => {
  for (const at of ['begin', 'upload', 'publish']) {
    w = world(); w.fail.add(at);
    let code = '';
    const upload = w.ports.relay.upload;
    w.ports.relay.upload = async (t, h) => { const r = await upload(t, h); code = r.code; return r; };
    await assert.rejects(make(), new RegExp(`planned: ${at}`));
    assert.equal(w.recs.size, 0, at); assert.equal(w.codes.size, 0, at);
    if (at === 'publish') { assert.ok(code); assert.equal(onRelay(code), false, 'the link nobody saw is gone'); }
  }
});

test('the relay hashes the token as this module does, so a revoke really deletes the link', async () => {
  assert.equal(revokeHashOfToken('ab'.repeat(32)), revokeHashOf('ab'.repeat(32)));
  const [a, b] = [await make(), await make()];
  assert.ok(onRelay(a.code));
  assert.equal(await revokeInvite(a.box, w.ports), true);
  assert.equal(onRelay(a.code), false);
  assert.ok(onRelay(b.code), 'the other invite stays');
  assert.equal(w.notes.length, 0);
});

test('after a revoke this device cannot poll the mailbox or open an answer, also when the relay cannot be reached; it is told later', async () => {
  const made = await make();
  const root = Buffer.from(w.roots.get(made.box)!).toString('hex');
  w.fail.add('revoke');
  assert.equal(await revokeInvite(made.box, w.ports), true);
  assert.equal(w.recs.size, 0); assert.equal(w.roots.size, 0);
  assert.equal(w.codes.get(made.code)!.until, 0);
  assert.ok(!JSON.stringify(w.notes).includes(root)); assert.ok(!JSON.stringify(w.notes).includes(made.box));
  assert.ok(onRelay(made.code), 'control: the relay has not heard');
  w.fail.clear();
  await tidyInvites(w.ports);
  assert.equal(onRelay(made.code), false);
  assert.equal(w.notes.length, 0);
});

test('a mint whose code was stored but which failed after that leaves no open code behind', async () => {
  const publish = w.ports.store.publish.bind(w.ports.store);
  w.ports.store.publish = async (box, code) => { await publish(box, code); throw new Error('planned: after the commit'); };
  await assert.rejects(make(), /after the commit/);
  assert.equal(w.recs.size, 0); assert.equal(w.roots.size, 0);
  assert.deepEqual([...w.codes.values()].map((c) => c.until), [0], 'the code takes nobody');
});

test('a note is not sent once the link has ended by itself', async () => {
  const made = await make();
  w.fail.add('revoke'); await revokeInvite(made.box, w.ports); w.fail.clear();
  w.clock = made.expires; w.log.length = 0;
  await tidyInvites(w.ports);
  assert.deepEqual(w.log, []); assert.equal(w.notes.length, 0);
});

test('a cap edit never moves the end, and is refused for a revoked, an expired and an in-person invite', async () => {
  const made = await make();
  w.clock += 1000;
  assert.equal(await changeInviteCap(made.box, 9, w.ports), true);
  assert.deepEqual(w.codes.get(made.code), { cap: 9, until: T0 + INVITE_LIFETIME_MS });
  for (const bad of [0, 1001, 1.5, NaN]) assert.equal(await changeInviteCap(made.box, bad, w.ports), false);
  const inPerson = await make(5, 'in_person');
  assert.equal(w.codes.get(inPerson.code)!.cap, 1);
  assert.equal(await changeInviteCap(inPerson.box, 2, w.ports), false);
  await revokeInvite(made.box, w.ports);
  assert.equal(await changeInviteCap(made.box, 4, w.ports), false);
  assert.equal(w.codes.get(made.code)!.until, 0, 'a revoked code stays closed');
  const late = await make(); w.clock = late.expires;
  assert.equal(await changeInviteCap(late.box, 4, w.ports), false);
});

test('at most ten open invites; one that ended makes room', async () => {
  for (let i = 0; i < MAX_OPEN_INVITES; i++) await make();
  w.log.length = 0;
  await assert.rejects(make(), TooManyInvites);
  assert.deepEqual(w.log, ['begin'], 'nothing went up');
  w.clock += INVITE_LIFETIME_MS;
  await make();
});

test('tidying keeps the keys of an ended invite for 30 days, and drops what never got a link, not a mint that may still be under way', async () => {
  const live = await make();
  w.recs.set('unfinished', { ...w.recs.get(live.box)!, box: 'unfinished', code: null, made: T0 });
  w.clock = T0 + UNFINISHED_AFTER_MS - 1; await tidyInvites(w.ports);
  assert.deepEqual([...w.recs.keys()], [live.box, 'unfinished']);
  w.clock += 1; await tidyInvites(w.ports);
  assert.deepEqual([...w.recs.keys()], [live.box]);
  w.clock = live.expires; await tidyInvites(w.ports);
  assert.ok(w.roots.has(live.box), 'an answer left on day 6 can still be opened on day 8');
  w.clock = live.expires + KEYS_KEPT_AFTER_END_MS - 1; await tidyInvites(w.ports);
  assert.ok(w.roots.has(live.box));
  w.clock += 1; await tidyInvites(w.ports);
  assert.equal(w.recs.size, 0); assert.equal(w.roots.size, 0);
});

test('nothing goes up but the package and the hash: not the root, not the token', async () => {
  const made = await make();
  const k = deriveMeetingKeys(w.roots.get(made.box)!);
  const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
  for (const s of [w.roots.get(made.box)!, k.revokeToken, k.sealX25519.secretKey, k.auth.edSecretKey]) assert.ok(!w.texts[0].includes(hex(s)));
});

test('a list hands out no root; only a revoke asks for one, and only for its own invite', async () => {
  const [a, b] = [await make(), await make()];
  for (const r of await w.ports.store.list()) for (const v of Object.values(r)) assert.ok(!((v as unknown) instanceof Uint8Array));
  w.log.length = 0;
  await changeInviteCap(a.box, 2, w.ports); await tidyInvites(w.ports);
  assert.ok(!w.log.includes('getRoot'));
  await revokeInvite(a.box, w.ports);
  assert.equal(w.log.filter((x) => x === 'getRoot').length, 1);
  assert.deepEqual([...w.roots.keys()], [b.box]);
});

test('the link opens to the package that was signed, until it is taken back; the token travels only in the body of the revoke', async () => {
  const made = await make();
  const open = () => resolveRelay(made.code, made.url.split('#')[1]);
  assert.equal(await open(), w.texts[0]);
  const token = Buffer.from(deriveMeetingKeys(w.roots.get(made.box)!).revokeToken).toString('hex');
  const upload = JSON.parse(String(net.sent[0].init!.body));
  assert.deepEqual(Object.keys(upload).sort(), ['encrypted', 'keep', 'revoke_hash']);
  assert.equal(upload.keep, true);
  assert.ok(net.sent[0].init!.signal instanceof AbortSignal, 'a relay that hangs is given up on');
  assert.equal(upload.revoke_hash, revokeHashOf(token));
  assert.ok(!JSON.stringify(net.sent).includes(token), 'not before the revoke');
  net.sent = [];
  await revokeInvite(made.box, w.ports);
  assert.equal(net.sent.length, 1);
  const { url, init } = net.sent[0];
  assert.equal(url, `/api/relay/${made.code}`);
  assert.deepEqual(JSON.parse(String(init!.body)), { revoke: token });
  assert.ok(!JSON.stringify(init!.headers).includes(token));
  assert.ok(init!.signal instanceof AbortSignal, 'a relay that hangs is given up on');
  await assert.rejects(open(), /isn't available/);
});

test('a relay that cannot open its file answers 500: the note stays, and the next try deletes the link', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'invite-500-'));
  const was = console.error; console.error = () => {};
  try {
    __closeGrowDbForTests(); process.env.GROW_DB_PATH = join(dir, 'grow.sqlite');
    const made = await make();
    __closeGrowDbForTests(); process.env.GROW_DB_PATH = dir; // a folder is no database
    assert.equal(await revokeInvite(made.box, w.ports), true);
    assert.equal(w.notes.length, 1, 'the relay still has the link, so it must be asked again');
    process.env.GROW_DB_PATH = join(dir, 'grow.sqlite');
    assert.ok(onRelay(made.code), 'control: the link is still there');
    await tidyInvites(w.ports);
    assert.equal(onRelay(made.code), false);
    assert.equal(w.notes.length, 0);
  } finally { console.error = was; __closeGrowDbForTests(); delete process.env.GROW_DB_PATH; rmSync(dir, { recursive: true, force: true }); }
});

test('only the relay\'s own yes counts as revoked', async () => {
  const answers: Array<[string, () => Response]> = [
    ['a sign-in page', () => new Response('<html>Welcome</html>', { status: 200 })],
    ['another 200', () => Response.json({ ok: false })],
    ['null', () => Response.json(null)],
    ['204', () => new Response(null, { status: 204 })],
    ['a yes that is no 200', () => Response.json({ ok: true }, { status: 202 })],
    ['404', () => Response.json({ ok: true }, { status: 404 })],
    ['429', () => Response.json({ error: 'later' }, { status: 429 })],
    ['no network', () => { throw new TypeError('fetch failed'); }],
  ];
  for (const [name, answer] of answers) { net.answer = answer; await assert.rejects(inviteRelay.revoke('aaaaaa', 'ab'.repeat(32)), Error, name); }
  net.answer = () => Response.json({ ok: true }); await inviteRelay.revoke('aaaaaa', 'ab'.repeat(32));
  net.answer = () => Response.json({}); await assert.rejects(inviteRelay.upload('x', 'ab'.repeat(32)), /no code/);
});
