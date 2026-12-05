// 0.9 invariant floor for 0.4 contact.update consume — the E2E-invariant made executable.
// Run: npx tsx --test src/lib/trust/contact-update.test.ts
//
// What this suite proves (maps to §S1):
//   • THE FLOOR: once-signed-never-unsigned. Every consume-path that would skip or
//     fail a check throws LOUDLY — the only success is a fully-verified return. No silent-false path.
//   • I-7 tamper-evidence: any mutation of a signed field fails verification.
//   • I-4 reachability-not-location / I-6 render-provenance: the field firewall refuses a location or
//     presence/last_seen field even under a valid signature.
//   • Inherited from the 0.1 primitive (we delegate, never re-implement): domain-separation (a
//     signature for another object type cannot verify here) and anti-downgrade (stripping the PQ half
//     of a hybrid signature fails).
//   • Replay/rollback: a version <= last-seen is dropped BEFORE any crypto (DoS-resistant ordering).
//
// Out of scope HERE (relay-side / other lanes, noted so the gap is explicit, not silent):
//   I-1/I-2 constant-shape+timing live in the satellite relay (satellite.py D2 leaks);
//   I-3 no-aggregate is architectural; I-5 recovery-soundness lives in crypto/recovery.ts.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readKey } from 'openpgp';
import { signWithEnvelope } from '../crypto/sign-envelope';
import {
  DOMAIN_CONTACT_UPDATE,
  DOMAIN_TRUST_SIGNAL,
  contactUpdateSigningInput,
  type ContactUpdateEnvelope,
} from '../format/envelope';
import { generateSigningKeypair, type PQSigningKeypair } from '../crypto/pq';
import {
  verifyIncomingContactUpdate,
  ContactUpdateRejected,
  CONTACT_UPDATE_ALLOWED_FIELDS,
  HANDLES_MAX_COUNT,
  HANDLE_VALUE_MAX_LEN,
  DISPLAY_NAME_MAX_LEN,
  NOTE_MAX_LEN,
  EMAILS_MAX_COUNT,
  EMAIL_VALUE_MAX_LEN,
  PHONES_MAX_COUNT,
  PHONE_VALUE_MAX_LEN,
  URL_VALUE_MAX_LEN,
  contactValueProblem,
  normalizeOutgoingValue,
  type ContactValueKind,
  type ContactUpdateRejectReason,
  type KnownContactIdentity,
  type SignedContactUpdate,
} from './contact-update';

const passphrase = 'test-passphrase-0';
const otherPass = 'test-passphrase-1';

// Keygen is expensive → generate once in before() (mirrors signals-envelope.test.ts).
let privateKey: string, publicKey: string, fingerprint: string;
let otherPriv: string, otherPub: string, otherFingerprint: string;
let pq: PQSigningKeypair;

before(async () => {
  ({ privateKey, publicKey } = await generateKey({
    type: 'curve25519',
    userIDs: [{ name: 'Alice', email: 'alice@example.test' }],
    passphrase,
    format: 'armored',
  }));
  fingerprint = (await readKey({ armoredKey: publicKey })).getFingerprint();
  pq = generateSigningKeypair(); // ML-DSA-87 { publicKey, secretKey }

  ({ privateKey: otherPriv, publicKey: otherPub } = await generateKey({
    type: 'curve25519',
    userIDs: [{ name: 'Mallory', email: 'm@example.test' }],
    passphrase: otherPass,
    format: 'armored',
  }));
  otherFingerprint = (await readKey({ armoredKey: otherPub })).getFingerprint();
});

function baseEnv(o: Partial<ContactUpdateEnvelope> = {}): ContactUpdateEnvelope {
  return {
    fingerprint,
    epoch: 1,
    version: 1,
    updated_at: '2026-08-17T00:00:00Z',
    changed_fields: ['display_name'],
    delta: { display_name: 'Alice Quinn' },
    ...o,
  };
}

function known(o: Partial<KnownContactIdentity> = {}): KnownContactIdentity {
  return { fingerprint, epoch: 1, version: 0, classicalPublicKeyArmored: publicKey, ...o };
}

async function signAs(
  env: ContactUpdateEnvelope,
  priv = privateKey,
  pass = passphrase,
  pqSecret?: Uint8Array,
): Promise<SignedContactUpdate> {
  const signature = await signWithEnvelope(DOMAIN_CONTACT_UPDATE, contactUpdateSigningInput(env), priv, pass, pqSecret);
  return { envelope: env, signature };
}

const rejectsWith =
  (reason: ContactUpdateRejectReason) =>
  (e: unknown): boolean =>
    e instanceof ContactUpdateRejected && e.reason === reason;

// ── Happy path ────────────────────────────────────────────────────────────────
test('valid contact.update verifies and returns the declared delta', async () => {
  const v = await verifyIncomingContactUpdate(await signAs(baseEnv()), known());
  assert.equal(v.fingerprint, fingerprint);
  assert.equal(v.version, 1);
  assert.deepEqual(v.changed_fields, ['display_name']);
  assert.deepEqual(v.delta, { display_name: 'Alice Quinn' });
});

// ── The floor: unsigned / malformed fails loud ─────────────────────────────────
test('FLOOR: an unsigned (no classical) blob is rejected malformed', async () => {
  const bad = { envelope: baseEnv(), signature: {} } as unknown as SignedContactUpdate;
  await assert.rejects(verifyIncomingContactUpdate(bad, known()), rejectsWith('malformed'));
});

test('FLOOR: a non-object payload is rejected malformed', async () => {
  await assert.rejects(
    verifyIncomingContactUpdate(null as unknown as SignedContactUpdate, known()),
    rejectsWith('malformed'),
  );
});

// ── I-7 tamper-evidence ────────────────────────────────────────────────────────
test('I-7: tampering the delta after signing fails bad-signature', async () => {
  const s = await signAs(baseEnv());
  s.envelope.delta.display_name = 'Mallory'; // mutate post-signature
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('bad-signature'));
});

test('I-7: bumping version after signing (still monotonic) fails bad-signature', async () => {
  const s = await signAs(baseEnv({ version: 5 }));
  s.envelope.version = 6; // 6 > known.version(0) so monotonic passes; signature was over 5 → fails
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('bad-signature'));
});

// ── Attribution ────────────────────────────────────────────────────────────────
test('attribution: envelope.fingerprint != known is rejected wrong-origin (before crypto)', async () => {
  const s = await signAs(baseEnv({ fingerprint: otherFingerprint }));
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('wrong-origin'));
});

test('attribution: a signature by a different key fails bad-signature', async () => {
  const s = await signAs(baseEnv(), otherPriv, otherPass); // Mallory signs a card claiming Alice's fp
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('bad-signature'));
});

// ── Domain separation (inherited from the 0.1 primitive) ───────────────────────
test('domain separation: a trust-signal signature does not verify as a contact.update', async () => {
  const env = baseEnv();
  // Same canonical bytes, but signed under the WRONG domain tag.
  const signature = await signWithEnvelope(DOMAIN_TRUST_SIGNAL, contactUpdateSigningInput(env), privateKey, passphrase);
  await assert.rejects(verifyIncomingContactUpdate({ envelope: env, signature }, known()), rejectsWith('bad-signature'));
});

// ── Replay / rollback: monotonic version, BEFORE any crypto ────────────────────
test('replay: version <= last-seen is rejected stale-version even with a valid signature', async () => {
  const s = await signAs(baseEnv({ version: 3 }));
  await assert.rejects(verifyIncomingContactUpdate(s, known({ version: 3 })), rejectsWith('stale-version'));
});

test('ordering: stale-version wins over a garbage signature (no crypto spent on a rollback)', async () => {
  const bad = { envelope: baseEnv({ version: 1 }), signature: { classical: 'not-a-signature' } };
  await assert.rejects(verifyIncomingContactUpdate(bad, known({ version: 9 })), rejectsWith('stale-version'));
});

// ── Epoch lineage ──────────────────────────────────────────────────────────────
test('epoch: a regressed epoch is rejected epoch-regression', async () => {
  const s = await signAs(baseEnv({ epoch: 1 }));
  await assert.rejects(verifyIncomingContactUpdate(s, known({ epoch: 2 })), rejectsWith('epoch-regression'));
});

test('epoch: an ahead epoch is rejected epoch-ahead-needs-lineage (not accepted blind)', async () => {
  const s = await signAs(baseEnv({ epoch: 2 }));
  await assert.rejects(verifyIncomingContactUpdate(s, known({ epoch: 1 })), rejectsWith('epoch-ahead-needs-lineage'));
});

// ── I-4 / I-6 field firewall ────────────────────────────────────────────────────
// The firewall fires BEFORE any crypto, so these need no valid signature — a dummy classical part is
// enough, and using one proves the field is refused regardless of whether it was "correctly" signed.
test('I-6: a last_seen/presence field is refused (field-not-allowed), pre-crypto', async () => {
  const env = baseEnv({ changed_fields: ['display_name', 'last_seen'], delta: { display_name: 'A', last_seen: 'now' } });
  const s = { envelope: env, signature: { classical: 'unused' } };
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('field-not-allowed'));
});

test('I-4: a device-location field is refused (field-not-allowed), pre-crypto', async () => {
  const env = baseEnv({ changed_fields: ['location'], delta: { location: { lat: 51.5, lng: -0.12 } } });
  const s = { envelope: env, signature: { classical: 'unused' } };
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('field-not-allowed'));
});

// ── Now-vocab allowlist (shrink → phones GROW; joint verify↔apply pass) ──────
// The allowlist is the SHARED verify↔apply contract. It must equal EXACTLY {display_name, phones, note,
// emails}; the same set is re-asserted on the apply side (apply-contact-update.ts) and the merge-guard
// cross-checks them post-merge. This test is the verify-side half of that divergence guard. Fields that
// moved to their own signed object type (public_key→key.rotate, routing→routing.update) or haven't
// earned a grow yet (rich vCard set) are refused by the firewall pre-crypto.
test('vocab: the allowlist is EXACTLY {display_name, phones, emails, note, handles, urls}', () => {
  assert.deepEqual(
    [...CONTACT_UPDATE_ALLOWED_FIELDS].sort(),
    ['display_name', 'emails', 'handles', 'note', 'phones', 'urls'],
  );
});

test('shrink: public_key is refused field-not-allowed (moved to key.rotate — not a card field)', async () => {
  const env = baseEnv({ changed_fields: ['public_key'], delta: { public_key: 'AAAA' } });
  const s = { envelope: env, signature: { classical: 'unused' } };
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('field-not-allowed'));
});

test('shrink: routing is refused field-not-allowed (moved to routing.update — not a card field)', async () => {
  const env = baseEnv({ changed_fields: ['routing'], delta: { routing: ['relay://x'] } });
  const s = { envelope: env, signature: { classical: 'unused' } };
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('field-not-allowed'));
});

test('shrink: a rich vCard field (org) is refused field-not-allowed (grow-later, no producer yet)', async () => {
  const env = baseEnv({ changed_fields: ['org'], delta: { org: 'Acme' } });
  const s = { envelope: env, signature: { classical: 'unused' } };
  await assert.rejects(verifyIncomingContactUpdate(s, known()), rejectsWith('field-not-allowed'));
});

test('grow: phones now verifies end-to-end', async () => {
  const env = baseEnv({ changed_fields: ['phones'], delta: { phones: ['+15551234567', '+442071234567'] } });
  const v = await verifyIncomingContactUpdate(await signAs(env), known());
  assert.deepEqual(v.changed_fields, ['phones']);
  assert.deepEqual(v.delta, { phones: ['+15551234567', '+442071234567'] });
});

test('retained: note + emails still verify end-to-end (the spartan set is functional)', async () => {
  const env = baseEnv({
    changed_fields: ['note', 'emails'],
    delta: { note: 'met at the equinox', emails: ['alice@example.test', 'a@alt.test'] },
  });
  const v = await verifyIncomingContactUpdate(await signAs(env), known());
  assert.deepEqual(v.changed_fields, ['note', 'emails']);
  assert.deepEqual(v.delta, { note: 'met at the equinox', emails: ['alice@example.test', 'a@alt.test'] });
});

// ── Honest manifest: changed_fields must equal delta's keys ─────────────────────
test('smuggling: a delta key not declared in changed_fields is rejected undeclared-delta-field', async () => {
  const env = baseEnv({ changed_fields: ['display_name'], delta: { display_name: 'A', emails: ['x@y.z'] } });
  await assert.rejects(verifyIncomingContactUpdate(await signAs(env), known()), rejectsWith('undeclared-delta-field'));
});

test('honesty: a declared field missing from delta is rejected declared-field-missing', async () => {
  const env = baseEnv({ changed_fields: ['display_name', 'emails'], delta: { display_name: 'A' } });
  await assert.rejects(verifyIncomingContactUpdate(await signAs(env), known()), rejectsWith('declared-field-missing'));
});

// ── PQ suite floor + anti-downgrade (inherited) ─────────────────────────────────
test('hybrid: a PQ-signed update verifies with the PQ public key', async () => {
  const s = await signAs(baseEnv(), privateKey, passphrase, pq.secretKey);
  const v = await verifyIncomingContactUpdate(s, known({ pqSigningPublicKey: pq.publicKey }), { requirePq: true });
  assert.equal(v.version, 1);
});

test('requirePq: a classical-only signature is rejected pq-required', async () => {
  const s = await signAs(baseEnv()); // classical only
  await assert.rejects(
    verifyIncomingContactUpdate(s, known({ pqSigningPublicKey: pq.publicKey }), { requirePq: true }),
    rejectsWith('pq-required'),
  );
});

test('anti-downgrade: stripping the PQ half of a hybrid signature fails bad-signature', async () => {
  const s = await signAs(baseEnv(), privateKey, passphrase, pq.secretKey);
  delete s.signature.pq_signature; // downgrade attempt: flips derived suite → classical sig no longer matches
  await assert.rejects(
    verifyIncomingContactUpdate(s, known({ pqSigningPublicKey: pq.publicKey })),
    rejectsWith('bad-signature'),
  );
});

// ── 5b VALUE firewall for the grown structured fields (handles + urls) ──────────
test('grow: a valid handles map (curated keys, bounded) verifies end-to-end', async () => {
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles: { signal: '@alice', telegram: 'alicetg' } } });
  const v = await verifyIncomingContactUpdate(await signAs(env), known());
  assert.deepEqual(v.delta, { handles: { signal: '@alice', telegram: 'alicetg' } });
});

test('grow: an empty-string handle value (explicit removal / merge-delete) verifies', async () => {
  // Removal is the empty string, NOT null — canonicalize forbids null in the signed form.
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles: { signal: '' } } });
  const v = await verifyIncomingContactUpdate(await signAs(env), known());
  assert.deepEqual(v.delta, { handles: { signal: '' } });
});

test('grow: a valid urls list verifies end-to-end', async () => {
  const env = baseEnv({ changed_fields: ['urls'], delta: { urls: ['https://alice.example'] } });
  const v = await verifyIncomingContactUpdate(await signAs(env), known());
  assert.deepEqual(v.delta, { urls: ['https://alice.example'] });
});

// The value firewall (5b) fires PRE-crypto → a dummy signature suffices; this proves the recipient
// fail-closes on an abusive SIGNED map regardless of whether the signature is "correct".
test('5b: handles that is not an object is field-value-invalid', async () => {
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles: 'not-a-map' } });
  await assert.rejects(
    verifyIncomingContactUpdate({ envelope: env, signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );
});

test('5b: an off-curated handle key is field-value-invalid (I-4 reach-only vocab)', async () => {
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles: { myspace: 'tom' } } });
  await assert.rejects(
    verifyIncomingContactUpdate({ envelope: env, signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );
});

test('5b: too many handles (> HANDLES_MAX_COUNT) is field-value-invalid (DoS/bloat guard)', async () => {
  const handles: Record<string, unknown> = {};
  for (let i = 0; i <= HANDLES_MAX_COUNT; i++) handles[`k${i}`] = 'x';
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles } });
  await assert.rejects(
    verifyIncomingContactUpdate({ envelope: env, signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );
});

test('5b: an over-long handle value is field-value-invalid', async () => {
  const env = baseEnv({ changed_fields: ['handles'], delta: { handles: { signal: 'x'.repeat(HANDLE_VALUE_MAX_LEN + 1) } } });
  await assert.rejects(
    verifyIncomingContactUpdate({ envelope: env, signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );
});

test('5b: urls that is not an array is field-value-invalid', async () => {
  const env = baseEnv({ changed_fields: ['urls'], delta: { urls: 'not-an-array' } });
  await assert.rejects(
    verifyIncomingContactUpdate({ envelope: env, signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );
});

// 5b value bounds for the plain method fields: a signed value is still another person's text, and it is later shown
// in the UI and written into exports. Line breaks, other controls and bidirectional overrides are refused, and every
// field has a size limit. Pre-crypto, so a dummy signature suffices.
const C = (n: number) => String.fromCharCode(n);
const BAD_CHARS = [0x00, 0x07, 0x0a, 0x0d, 0x1b, 0x7f, 0x85, 0x9b, 0x2028, 0x2029, 0x202e, 0x2066, 0x200f, 0x061c];
const rejectOnly = (delta: Record<string, unknown>) =>
  assert.rejects(
    verifyIncomingContactUpdate({ envelope: baseEnv({ changed_fields: Object.keys(delta), delta }), signature: { classical: 'x' } }, known()),
    rejectsWith('field-value-invalid'),
  );

for (const code of BAD_CHARS) {
  const bad = `a${C(code)}b`;
  test(`5b: U+${code.toString(16).padStart(4, '0')} in a single-line value is field-value-invalid`, async () => {
    await rejectOnly({ display_name: bad });
    await rejectOnly({ emails: ['ok@example.test', bad] });
    await rejectOnly({ phones: [bad] });
    await rejectOnly({ urls: [bad] });
    await rejectOnly({ handles: { signal: bad } });
  });
}

test('5b: a note keeps LF and TAB but refuses CR, other controls and bidi overrides', async () => {
  const ok = baseEnv({ changed_fields: ['note'], delta: { note: 'line one\nline\ttwo' } });
  const v = await verifyIncomingContactUpdate(await signAs(ok), known());
  assert.equal((v.delta as { note: string }).note, 'line one\nline\ttwo');
  for (const code of [0x00, 0x0d, 0x1b, 0x85, 0x2028, 0x202e]) await rejectOnly({ note: `a${C(code)}b` });
});

test('5b: size limits on display_name, note, emails and phones', async () => {
  await rejectOnly({ display_name: 'x'.repeat(DISPLAY_NAME_MAX_LEN + 1) });
  await rejectOnly({ note: 'x'.repeat(NOTE_MAX_LEN + 1) });
  await rejectOnly({ emails: Array.from({ length: EMAILS_MAX_COUNT + 1 }, (_, i) => `a${i}@example.test`) });
  await rejectOnly({ emails: ['x'.repeat(EMAIL_VALUE_MAX_LEN + 1)] });
  await rejectOnly({ phones: Array.from({ length: PHONES_MAX_COUNT + 1 }, (_, i) => `+1555010${i}`) });
  await rejectOnly({ phones: ['1'.repeat(PHONE_VALUE_MAX_LEN + 1)] });
  await rejectOnly({ display_name: 7 });
  await rejectOnly({ emails: 'a@example.test' });
  await rejectOnly({ phones: [5] });
});

test('5b: values at the limits still verify', async () => {
  const delta = {
    display_name: 'x'.repeat(DISPLAY_NAME_MAX_LEN),
    note: 'x'.repeat(NOTE_MAX_LEN),
    emails: Array.from({ length: EMAILS_MAX_COUNT }, (_, i) => `a${i}@example.test`),
    phones: Array.from({ length: PHONES_MAX_COUNT }, (_, i) => `+1555010${i}`),
  };
  const v = await verifyIncomingContactUpdate(await signAs(baseEnv({ changed_fields: Object.keys(delta), delta })), known());
  assert.deepEqual(v.delta, delta);
});

// ── One value rule for both ends (send-side companion) ─────────────────
// Every value the sender's check passes, verify accepts; every value it flags, verify refuses. So an owner's client can
// never sign an update that all recipients refuse.
const WIRE: Array<[ContactValueKind, (x: unknown) => Record<string, unknown>, number]> = [
  ['display_name', (x) => ({ display_name: x }), DISPLAY_NAME_MAX_LEN],
  ['note', (x) => ({ note: x }), NOTE_MAX_LEN],
  ['email', (x) => ({ emails: [x] }), EMAIL_VALUE_MAX_LEN],
  ['phone', (x) => ({ phones: [x] }), PHONE_VALUE_MAX_LEN],
  ['url', (x) => ({ urls: [x] }), URL_VALUE_MAX_LEN],
  ['handle', (x) => ({ handles: { signal: x } }), HANDLE_VALUE_MAX_LEN],
];
test('one rule: contactValueProblem flags exactly the values verify 5b refuses, for every kind, at the bounds', async () => {
  for (const [kind, wrap, max] of WIRE) {
    for (const sample of ['x'.repeat(max), 'x'.repeat(max + 1), `a${C(0x202e)}b`, `a${C(0x0d)}b`, 'a\nb', 'a\tb', 7, `a${C(0x200b)}b`, `a${C(0xfeff)}b`, `a${C(0x200d)}b`]) {
      const delta = wrap(sample);
      const accepted = await verifyIncomingContactUpdate(await signAs(baseEnv({ changed_fields: Object.keys(delta), delta })), known()).then(
        () => true,
        (e: unknown) => {
          assert.ok(rejectsWith('field-value-invalid')(e), `${kind}: unexpected rejection ${String(e)}`);
          return false;
        },
      );
      assert.equal(contactValueProblem(kind, sample) === null, accepted, `${kind} ${JSON.stringify(sample).slice(0, 24)}`);
    }
  }
});

test('send side: a phone pasted with bidi marks and a TAB is refused as pasted, cleaned by the sender, and then verifies', async () => {
  const pasted = `${C(0x202a)}+1 555 010 0199${C(0x202c)}${C(0x200e)}\t`;
  await rejectOnly({ phones: [pasted] }); // as pasted, every recipient would refuse it
  const clean = normalizeOutgoingValue('phone', pasted);
  assert.equal(clean, '+1 555 010 0199');
  const v = await verifyIncomingContactUpdate(await signAs(baseEnv({ changed_fields: ['phones'], delta: { phones: [clean] } })), known());
  assert.deepEqual((v.delta as { phones: string[] }).phones, [clean]);
});

test('send side: a note keeps its line breaks and tabs through the sender cleanup, and loses CR and bidi overrides', () => {
  assert.equal(normalizeOutgoingValue('note', `one\r\ntwo\tthree${C(0x202e)}`), 'one\ntwo\tthree');
});

test('phones: a real number with an extension (33 chars) verifies; the cap is 64', async () => {
  const ext = '+44 (0) 20 7946 0958 ext 12345678';
  assert.equal(ext.length, 33);
  assert.equal(PHONE_VALUE_MAX_LEN, 64);
  const v = await verifyIncomingContactUpdate(await signAs(baseEnv({ changed_fields: ['phones'], delta: { phones: [ext] } })), known());
  assert.deepEqual((v.delta as { phones: string[] }).phones, [ext]);
});

test('display_name lookalikes: ZWSP, WORD JOINER, BOM and SOFT HYPHEN are refused at verify and stripped by the sender; ZWJ stays', async () => {
  for (const cp of [0x200b, 0x2060, 0xfeff, 0x00ad]) {
    const spoof = `Mo${C(cp)}m`;
    assert.equal(contactValueProblem('display_name', spoof), 'forbidden-char', cp.toString(16));
    await rejectOnly({ display_name: spoof });
    assert.equal(normalizeOutgoingValue('display_name', spoof), 'Mom', cp.toString(16));
    // only the display name: the same character elsewhere is not this rule's business
    assert.equal(contactValueProblem('handle', spoof), null, `handle ${cp.toString(16)}`);
    assert.equal(normalizeOutgoingValue('note', spoof), spoof, `note ${cp.toString(16)}`);
  }
  const family = `Kim ${String.fromCodePoint(0x1f469)}${C(0x200d)}${String.fromCodePoint(0x1f467)}`; // an emoji family is joined by ZWJ
  assert.equal(contactValueProblem('display_name', family), null);
  assert.equal(normalizeOutgoingValue('display_name', family), family);
  const v = await verifyIncomingContactUpdate(await signAs(baseEnv({ changed_fields: ['display_name'], delta: { display_name: family } })), known());
  assert.equal((v.delta as { display_name: string }).display_name, family);
});
