// src/lib/relay/relay-frame-v2-opaque.test.ts
// The next mailbox frame (v 2) is the v 1 package without `mailbox_fp`: that field is a hash of the mailbox key, so today every frame
// sealed to one key carries the same clear value and the relay can tell that two mailboxes belong together. The crypto is unchanged.
// These tests hold the RELAY's half: it stores and returns such a frame byte for byte, it needs no field that is gone, and it writes
// nothing beside the frame that is the same in two mailboxes. No client sends v 2 yet, so the frame is made here from a v 1 one.
//
// Run: npx tsx --test src/lib/relay/relay-frame-v2-opaque.test.ts

process.env.RELAY_DB_PATH = join(mkdtempSync(join(tmpdir(), 'relay-frame-v2-')), 'mailbox.sqlite'); // a real file: R3 reads the rows with its own connection
process.env.RELAY_RATE_LIMIT_MAX = '1000000';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { x25519 } from '@noble/curves/ed25519.js';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { deriveMailboxFp, openMailboxEnvelope, sealToMailbox, type MailboxEnvelopePackage } from '@/lib/crypto/mailbox-envelope';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { resetMailboxStore } from './mailbox-store';
import { deriveMailboxId, signMailboxPollRequest } from './mailbox-auth';

type FrameV2 = Omit<MailboxEnvelopePackage, 'v' | 'mailbox_fp'> & { v: 2 };

/** v 2 = v 1 minus mailbox_fp, nothing else. */
function toV2(p: MailboxEnvelopePackage): FrameV2 {
  return { v: 2, alg: p.alg, epk: p.epk, kem_ct: p.kem_ct, nonce: p.nonce, ct: p.ct };
}

interface Owner { fp: string; pub: string; priv: string; pass: string; kemB64: string; sigB64: string }
async function mkOwner(name: string): Promise<Owner> {
  const pass = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }],
    passphrase: pass,
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fp: fingerprint, pub: publicKey, priv: privateKey, pass, kemB64: uint8ToBase64(pq.kem.publicKey), sigB64: uint8ToBase64(pq.signing.publicKey) };
}

// ONE mailbox key, used for two mailboxes: the case in which a repeating value would join them.
const pq = generatePQKeypairBundle();
const xSec = x25519.utils.randomSecretKey();
const KEY = { x25519Pub: x25519.getPublicKey(xSec), mlkem1024Pub: pq.kem.publicKey };
const SECRETS = { x25519Sec: xSec, mlkem1024Sec: pq.kem.secretKey };
const KEY_FP = deriveMailboxFp(KEY.x25519Pub, KEY.mlkem1024Pub);
const text = (s: string) => new TextEncoder().encode(s);

let A: Owner;
let B: Owner;
before(async () => { A = await mkOwner('a'); B = await mkOwner('b'); });
beforeEach(() => { resetMailboxStore(); });

async function deposit(mailboxId: string, blob: string): Promise<{ status: number; body: string; headers: string[] }> {
  const { POST } = await import('../../../app/api/relay/envelope/route');
  const r = await POST(new Request('http://r.test/api/relay/envelope', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ mailbox_id: mailboxId, blob }) }));
  return { status: r.status, body: await r.text(), headers: [...r.headers.entries()].map(([k, v]) => `${k}: ${v}`).sort() };
}

async function poll(o: Owner): Promise<Array<Record<string, string>>> {
  const { GET } = await import('../../../app/api/relay/queue/route');
  const mailboxId = deriveMailboxId(o.fp);
  const headers = await signMailboxPollRequest({ mailboxId, fingerprint: o.fp, publicKeyArmored: o.pub, privateKeyArmored: o.priv, passphrase: o.pass, now: Date.now(), kemPublicKey: o.kemB64, sigPublicKey: o.sigB64 });
  const r = await GET(new Request(`http://r.test/api/relay/queue?mailbox_id=${encodeURIComponent(mailboxId)}`, { headers }));
  assert.equal(r.status, 200);
  return await r.json() as Array<Record<string, string>>;
}

/** The names of the fields that hold the same value in both objects. */
const same = (a: object, b: object) => Object.keys(a).filter((k) => (a as Record<string, unknown>)[k] === (b as Record<string, unknown>)[k]).sort();

test('R1 a v 2 frame goes in and comes out byte for byte, and still opens with the mailbox key', async () => {
  const v1 = await sealToMailbox(text('hello'), KEY);
  const sent = JSON.stringify(toV2(v1));
  assert.ok(!sent.includes('mailbox_fp') && !sent.includes(KEY_FP), 'the frame under test must really lack the key hash');
  assert.equal((await deposit(deriveMailboxId(A.fp), sent)).status, 200);
  const list = await poll(A);
  assert.equal(list.length, 1);
  assert.equal(list[0].blob, sent, 'the relay must not parse, reorder or complete the frame');
  assert.deepEqual(Object.keys(list[0]).sort(), ['blob', 'envelope_id', 'expires_at']);
  // The reader puts back what it can work out from its own public keys; nothing the relay returned is needed for that.
  const got = JSON.parse(list[0].blob) as FrameV2;
  const opened = await openMailboxEnvelope({ ...got, v: 1, mailbox_fp: KEY_FP }, SECRETS, KEY_FP);
  assert.ok(opened);
  assert.equal(new TextDecoder().decode(opened), 'hello');
});

test('R2 the depositor gets the same answer for a v 1 and a v 2 frame', async () => {
  const v1 = await sealToMailbox(text('x'), KEY);
  assert.deepEqual(await deposit(deriveMailboxId(A.fp), JSON.stringify(toV2(v1))), await deposit(deriveMailboxId(A.fp), JSON.stringify(v1)));
});

test('R3 two frames to ONE key in two mailboxes: no stored value joins them, inside the frame or beside it', async () => {
  const [one, two] = [await sealToMailbox(text('same words'), KEY), await sealToMailbox(text('same words'), KEY)];
  assert.deepEqual(same(one, two), ['alg', 'mailbox_fp', 'v'], 'control: in v 1 the key hash repeats, and this comparison sees it');
  assert.deepEqual(same(toV2(one), toV2(two)), ['alg', 'v'], 'in v 2 only the two values that are the same for everybody repeat');

  const t0 = Date.now();
  await deposit(deriveMailboxId(A.fp), JSON.stringify(toV2(one)));
  await new Promise((r) => setTimeout(r, 5)); // two arrivals, two times
  await deposit(deriveMailboxId(B.fp), JSON.stringify(toV2(two)));
  const t1 = Date.now();

  const d = new DatabaseSync(process.env.RELAY_DB_PATH as string, { readOnly: true });
  try {
    const rows = d.prepare('SELECT * FROM envelopes ORDER BY deposited_at').all() as Array<Record<string, string | number>>;
    assert.equal(rows.length, 2);
    // Everything the relay keeps about a frame. A new column must be looked at here before it ships.
    assert.deepEqual(Object.keys(rows[0]).sort(), ['blob', 'deposited_at', 'envelope_id', 'expires_at', 'mailbox_id']);
    assert.deepEqual(same(rows[0], rows[1]), [], 'a value stored beside the frame repeats across two mailboxes');
    for (const r of rows) {
      assert.ok(Number(r.deposited_at) >= t0 && Number(r.deposited_at) <= t1, 'the time is the arrival, nothing from the frame');
      const beside = Object.entries(r).filter(([k]) => k !== 'blob').map(([, v]) => String(v)).join('\n');
      assert.ok(!beside.includes(KEY_FP), 'the key hash must not reappear beside the frame');
      assert.ok(!beside.includes(uint8ToBase64(KEY.x25519Pub)), 'nor the mailbox key');
    }
    // No other table may keep something about these two deposits either. The totals hold a mailbox and its bytes: a number anybody who has the rows above can work out, and nothing else.
    const tables = (d.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as Array<{ name: string }>).map((t) => t.name);
    assert.deepEqual(tables, ['envelopes', 'mailbox_totals']);
    const totals = (d.prepare('SELECT * FROM mailbox_totals ORDER BY mailbox_id').all() as Array<Record<string, string | number>>).map((r) => ({ ...r }));
    const fromRows = rows.map((r) => ({ mailbox_id: r.mailbox_id, bytes: Buffer.byteLength(String(r.blob)) })).sort((x, y) => (x.mailbox_id < y.mailbox_id ? -1 : 1));
    assert.deepEqual(totals, fromRows);
  } finally { d.close(); }
});
