// src/lib/trust/joiner-response-pass.test.ts
// #1105 M1a (pass exchange, plan v0 a42447d0fef7; ARCH Archie 605/608, SEC Flint 607): the joiner-response carries the JOINER's pass for the
// giver (pass, pass id, seq, the joiner's v2 mailbox id) and the pair key K, as five SIGNED fields, all-or-none, strict when present.
// Every NEG has a passing control, and every joiner is CANONICAL (a classical 40-hex joiner already fails fingerprintMatchesKey, so a NEG
// on it proves nothing). Real keys, real sealing. Run: npx tsx --test src/lib/trust/joiner-response-pass.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHeadlessAgent } from '@/lib/identity/headless-mint';
import { deriveOwnerHybridSecrets } from '@/lib/crypto/living-book-receive';
import type { LivingBookHybridSecrets } from '@/lib/crypto/living-book-sleeve';
import { uint8ToBase64 } from '@/lib/crypto/pq';
import { encryptJoinerResponseClassicalFixture } from '@/lib/messaging/seal-classical-fixture';
import {
  buildJoinerResponse,
  buildJoinerResponseEnvelope,
  encryptJoinerResponseTo,
  parseJoinerResponseWire,
  signJoinerResponse,
  verifyJoinerResponse,
  JoinerResponseSignError,
  type BuildJoinerResponseArgs,
  isPendingJoiner,
  type JoinerCarriedPass,
  type JoinerReplay,
  type PendingJoiner,
  type SignedJoinerResponse,
} from './joiner-response';
import { acceptJoinerAtGate } from './grow-gate';
import type { JoinerResponseEnvelope } from '../format/envelope';

type Id = { fp: string; pub: string; priv: string; pass: string; kem: string; kemSec: string; sig: string; sigSec: Uint8Array };
async function mint(): Promise<Id> {
  const a = await mintHeadlessAgent({ throwaway: true });
  const id = a.introduction.card.identity as unknown as { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
  return {
    fp: id.fingerprint, pub: id.public_key, priv: a.secret_material.classicalPrivateKey, pass: a.secret_material.classicalKpass,
    kem: id.pq_kem_public_key, kemSec: uint8ToBase64(a.secret_material.mlkem1024Sec), sig: id.pq_sig_public_key,
    sigSec: a.secret_material.mldsa87Secret,
  };
}

const CODE = 'M7aXyz'; // a minted-shape code: the receiver drops any other shape before the signature
// Stand-in values, never real material. Distinct per field so a swap between two fields is visible.
const CARRIED: JoinerCarriedPass = {
  pass: 'a1'.repeat(32),
  passId: 'b2'.repeat(16),
  seq: 1_765_000_000,
  mailboxId: 'mbx2_' + 'c3'.repeat(32),
  pairKey: 'd4'.repeat(32),
};
const FIELD_OF: Record<keyof JoinerCarriedPass, keyof JoinerResponseEnvelope> = {
  pass: 'joiner_gate_pass',
  passId: 'joiner_pass_id',
  seq: 'joiner_pass_seq',
  mailboxId: 'joiner_mailbox_id',
  pairKey: 'pair_key',
};
const FIVE = Object.values(FIELD_OF);

let alice: Id, bob: Id, aliceHybrid: LivingBookHybridSecrets;
before(async () => {
  [alice, bob] = [await mint(), await mint()];
  const h = await deriveOwnerHybridSecrets(alice.priv, alice.pass, alice.kem, alice.kemSec);
  assert.ok(h, 'fixture: the giver must derive hybrid secrets');
  aliceHybrid = h;
});

function args(o: Partial<BuildJoinerResponseArgs> = {}): BuildJoinerResponseArgs {
  return {
    joinerFp: bob.fp, joinerEpoch: 1, joinerPubKeyArmored: bob.pub, joinerName: 'Bob', giverFp: alice.fp, inviteNonce: CODE,
    ts: '2026-12-05T18:30:00Z', joinerPqKemPublicKey: bob.kem, joinerPqSigPublicKey: bob.sig, ...o,
  };
}
const sign = (env: JoinerResponseEnvelope): Promise<SignedJoinerResponse> => signJoinerResponse(env, bob.priv, bob.pass, bob.sigSec);
const sealHybrid = (s: SignedJoinerResponse): Promise<string> => encryptJoinerResponseTo(s, alice.pub, alice.kem);
// verifyRaw is the receiver as it answers (a response, a classed reply, or null): the pins that say "dropped" use it, so a wrongly classed reply cannot hide as null. verify is for the controls: a response or null.
const verifyRaw = (blob: string): Promise<PendingJoiner | JoinerReplay | null> =>
  verifyJoinerResponse(blob, { fingerprint: alice.fp, privateKeyArmored: alice.priv, passphrase: alice.pass, hybrid: aliceHybrid }, (n) => n === CODE, { requirePq: true });
const verify = async (blob: string): Promise<PendingJoiner | null> => {
  const r = await verifyRaw(blob);
  return isPendingJoiner(r) ? r : null;
};
const withCarried = (): JoinerResponseEnvelope => buildJoinerResponseEnvelope(args({ carriedPass: { ...CARRIED } }));

// ── Round trip + compatibility ─────────────────────────────────────────────────────────────────────────────────────
test('P1 round trip: a hybrid-sealed, hybrid-signed response with the five fields verifies and surfaces them exactly on PendingJoiner.carriedPass', async () => {
  const pj = await verify(await sealHybrid(await sign(withCarried())));
  assert.ok(pj, 'control: the honest response verifies');
  assert.deepEqual(pj!.carriedPass, CARRIED);
});

test('P1b a genuine REPEAT on an accepted invite hands its whole answer on when it carries a set; without one, or with a failed signature, nothing is handed on', async () => {
  const repeat = async (s: SignedJoinerResponse) => verifyJoinerResponse(await sealHybrid(s), { fingerprint: alice.fp, privateKeyArmored: alice.priv, passphrase: alice.pass, hybrid: aliceHybrid },
    (n) => (n === CODE ? 'already-accepted' : false), { requirePq: true });
  const r = await repeat(await sign(withCarried()));
  assert.ok(r && 'replay' in r && r.replay === 'duplicate');
  assert.deepEqual(r.again, await verify(await sealHybrid(await sign(withCarried()))), 'exactly what a first delivery would give');
  assert.deepEqual(await repeat(await sign(buildJoinerResponseEnvelope(args()))), { replay: 'duplicate', fingerprint: bob.fp, inviteNonce: CODE });
  const forged = await sign(withCarried());
  (forged.envelope as unknown as Record<string, unknown>)[FIELD_OF.passId] = 'f6'.repeat(16);
  const f = await repeat(forged);
  assert.ok(f && 'replay' in f && f.replay !== 'duplicate' && !('again' in f));
});

test('P2 compat: a response with NONE of the five fields still verifies (old joiner, or a joiner with no v2 mailbox) and has NO carriedPass key', async () => {
  const pj = await verify(await sealHybrid(await sign(buildJoinerResponseEnvelope(args()))));
  assert.ok(pj);
  assert.equal('carriedPass' in pj!, false);
});

test('P3 the builder OMITS the five keys when no pass is carried (canonical stays null-free, old bytes unchanged)', () => {
  const env = buildJoinerResponseEnvelope(args());
  for (const k of FIVE) assert.equal(k in env, false, `${k} must be absent`);
});

// ── S1 (Flint 607): the signature is the only thing that stops a downgrade ────────────────────────────────────────
test('P4 S1 strip-all: removing ALL five fields from a signed response fails the signature (-> a failed-check reply, nothing accepted)', async () => {
  const signed = await sign(withCarried());
  assert.ok(await verify(await sealHybrid(structuredClone(signed))), 'control: unstripped verifies');
  for (const k of FIVE) delete (signed.envelope as unknown as Record<string, unknown>)[k];
  assert.deepEqual(await verifyRaw(await sealHybrid(signed)), { replay: 'failed-check', inviteNonce: CODE });
});

test('P5 tamper: changing ANY one of the five fields after signing (to another well-formed value) fails (-> a failed-check reply, nothing accepted)', async () => {
  const other: Record<keyof JoinerCarriedPass, string | number> = {
    pass: 'e5'.repeat(32), passId: 'f6'.repeat(16), seq: CARRIED.seq + 1, mailboxId: 'mbx2_' + '07'.repeat(32), pairKey: '18'.repeat(32),
  };
  // Control: the untampered response carries the pass (else "tamper fails" would hold for an envelope that never had the fields).
  assert.deepEqual((await verify(await sealHybrid(await sign(withCarried()))))?.carriedPass, CARRIED);
  for (const f of Object.keys(FIELD_OF) as Array<keyof JoinerCarriedPass>) {
    const signed = await sign(withCarried());
    (signed.envelope as unknown as Record<string, unknown>)[FIELD_OF[f]] = other[f];
    assert.deepEqual(await verifyRaw(await sealHybrid(signed)), { replay: 'failed-check', inviteNonce: CODE }, `tampered ${f} must drop`);
  }
});

// ── All-or-none, strict when present (validly SIGNED bad envelopes: the structural gate, not the signature, drops them) ──
test('P6 a PARTIAL set is dropped even when validly signed: each single field missing -> null', async () => {
  for (const k of FIVE) {
    const env = withCarried();
    delete (env as unknown as Record<string, unknown>)[k];
    assert.equal(await verifyRaw(await sealHybrid(await sign(env))), null, `missing ${k} must drop`);
  }
});

test('P7 a SINGLE field alone is dropped (the other four missing), each in turn, validly signed', async () => {
  for (const k of FIVE) {
    const env = buildJoinerResponseEnvelope(args());
    (env as unknown as Record<string, unknown>)[k] = (withCarried() as unknown as Record<string, unknown>)[k];
    assert.equal(await verifyRaw(await sealHybrid(await sign(env))), null, `${k} alone must drop`);
  }
});

const BAD: Array<[keyof JoinerResponseEnvelope, unknown, string]> = [
  ['joiner_gate_pass', 'A1'.repeat(32), 'upper-case hex'],
  ['joiner_gate_pass', 'a1'.repeat(31) + 'a', '63 chars'],
  ['joiner_gate_pass', 'a1'.repeat(33), '66 chars'],
  ['joiner_gate_pass', 'g1'.repeat(32), 'not hex'],
  ['joiner_pass_id', 'b2'.repeat(15), '30 chars'],
  ['joiner_pass_id', 'B2'.repeat(16), 'upper-case'],
  ['joiner_pass_seq', -1, 'negative'],
  ['joiner_pass_seq', 0x1_0000_0000, '2^32'],
  ['joiner_pass_seq', 1.5, 'not an integer'],
  ['joiner_pass_seq', '17', 'a string'],
  ['joiner_mailbox_id', 'c3'.repeat(32), 'no mbx2_ prefix'],
  ['joiner_mailbox_id', 'mbx2_' + 'C3'.repeat(32), 'upper-case'],
  ['joiner_mailbox_id', 'mbx_' + 'c3'.repeat(32), 'v1 prefix'],
  ['pair_key', 'd4'.repeat(31), '62 chars'],
  ['pair_key', '', 'empty'],
  ['pair_key', null, 'null'],
];
test('P8 strict widths and spellings at VERIFY: each malformed value, validly signed, drops the whole response', async () => {
  const unsignable: string[] = [];
  for (const [k, v, why] of BAD) {
    const env = withCarried();
    (env as unknown as Record<string, unknown>)[k] = v;
    let blob: string;
    try {
      blob = await sealHybrid(await sign(env));
    } catch {
      unsignable.push(`${k} ${why}`); // canonical refuses to sign it: it cannot travel signed at all (covered unsigned by P14)
      continue;
    }
    assert.equal(await verifyRaw(blob), null, `${k} ${why} must drop`);
  }
  // Exactly these cannot be signed; every other case above reached verify. A change here means a case silently stopped testing anything.
  assert.deepEqual(unsignable, ['joiner_pass_seq not an integer', 'pair_key null']);
});

// ── Build side: the sender fails loud on its own bad input, and never echoes K ─────────────────────────────────────
test('P9 builder refuses a partial or malformed carried pass (reason bad-carried-pass), naming the field but NEVER the value', () => {
  const cases: Array<[Partial<JoinerCarriedPass>, string]> = [
    [{ pass: 'A1'.repeat(32) }, 'pass'],
    [{ passId: 'b2'.repeat(15) }, 'passId'],
    [{ seq: -1 }, 'seq'],
    [{ seq: 1.5 }, 'seq'],
    [{ mailboxId: 'c3'.repeat(32) }, 'mailboxId'],
    [{ pairKey: 'd4'.repeat(31) }, 'pairKey'],
  ];
  for (const [patch, field] of cases) {
    assert.throws(
      () => buildJoinerResponseEnvelope(args({ carriedPass: { ...CARRIED, ...patch } })),
      (e: unknown) => {
        assert.ok(e instanceof JoinerResponseSignError);
        assert.equal(e.reason, 'bad-carried-pass');
        assert.match(e.message, new RegExp(field));
        for (const secret of [CARRIED.pass, CARRIED.pairKey, patch.pass, patch.pairKey].filter((x): x is string => typeof x === 'string'))
          assert.equal(e.message.includes(secret), false, 'an error never carries a pass or K value');
        return true;
      },
      `bad ${field}`,
    );
  }
  const partial = { ...CARRIED } as Partial<JoinerCarriedPass>;
  delete partial.pairKey;
  assert.throws(() => buildJoinerResponseEnvelope(args({ carriedPass: partial as JoinerCarriedPass })), /bad-carried-pass/);
});

test('P10 builder: an extra key on the carried pass is refused (exact shape)', () => {
  assert.doesNotThrow(() => buildJoinerResponseEnvelope(args({ carriedPass: { ...CARRIED } })), 'control');
  assert.throws(() => buildJoinerResponseEnvelope(args({ carriedPass: { ...CARRIED, extra: 1 } as unknown as JoinerCarriedPass })), /bad-carried-pass/);
});

test('P14 parseJoinerResponseWire (the dual-read chokepoint parser) applies the same all-or-none rule: full set parses, a partial set is null', async () => {
  const full = await sign(withCarried());
  assert.ok(parseJoinerResponseWire(JSON.stringify(full)), 'control: the full set parses');
  const partial = structuredClone(full);
  delete (partial.envelope as unknown as Record<string, unknown>).pair_key;
  assert.equal(parseJoinerResponseWire(JSON.stringify(partial)), null);
  for (const v of [-1, 1.5, 0x1_0000_0000, '7']) {
    const badSeq = structuredClone(full);
    (badSeq.envelope as unknown as Record<string, unknown>).joiner_pass_seq = v;
    assert.equal(parseJoinerResponseWire(JSON.stringify(badSeq)), null, `seq ${String(v)}`);
  }
  const nullK = structuredClone(full);
  (nullK.envelope as unknown as Record<string, unknown>).pair_key = null;
  assert.equal(parseJoinerResponseWire(JSON.stringify(nullK)), null, 'pair_key null');
});

// ── Hybrid leg only (Flint 611, Archie 610): the five fields are accepted only from a blob the HYBRID opener opened ──────────────────
test('P11 the SAME signed response with the five fields: hybrid-sealed verifies, classical-sealed is dropped (the leg comes from the opener, Flint 611); an old-style classical response still verifies (compat)', async () => {
  const signed = await sign(withCarried());
  assert.deepEqual((await verify(await sealHybrid(signed)))?.carriedPass, CARRIED, 'control: hybrid leg');
  assert.equal(await verifyRaw(await encryptJoinerResponseClassicalFixture(signed, alice.pub)), null);
  const withoutK = await encryptJoinerResponseClassicalFixture(await sign(buildJoinerResponseEnvelope(args())), alice.pub);
  assert.ok(await verify(withoutK), 'control: an old-style classical response is still accepted');
});

// ── D1 / S2: nothing of the five reaches the plaintext Gate map ────────────────────────────────────────────────────
test('P12 acceptJoinerAtGate: the arrival it enqueues (the plaintext Gate map row) holds none of the five values', async () => {
  const pj = await verify(await sealHybrid(await sign(withCarried())));
  assert.ok(pj?.carriedPass, 'control: the pass reached the PendingJoiner');
  let stored: unknown = null;
  const store = {
    getContactByFingerprint: async () => null,
    getGateArrival: async () => null,
    enqueueGateArrival: async (_o: string, a: unknown) => { stored = a; },
    recordAcceptedJoiner: async () => undefined,
  } as unknown as Parameters<typeof acceptJoinerAtGate>[3];
  await acceptJoinerAtGate(alice.fp, pj!, {} as never, store);
  assert.ok(stored, 'control: an arrival was enqueued');
  const text = JSON.stringify(stored);
  for (const v of [CARRIED.pass, CARRIED.passId, CARRIED.mailboxId, CARRIED.pairKey]) assert.equal(text.includes(v), false);
  assert.equal(text.includes(String(CARRIED.seq)), false);
});

// ── Static: the module logs nothing (K never reaches a console) ────────────────────────────────────────────────────
test('P13 static: joiner-response.ts has no console call', () => {
  const src = readFileSync(new URL('./joiner-response.ts', import.meta.url), 'utf8');
  assert.equal(/\bconsole\./.test(src), false);
});

// Keep the helper referenced so an unused-import lint stays quiet if a case above is removed.
void buildJoinerResponse;
