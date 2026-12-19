// The roll frame codec. One typed frame, sealed to EXACTLY ROLL_FRAME_BYTES, signed once over a digest of
// fixed-size sections. Pins: 1 size, 2 sameness, 9 tamper, 10 recipient, 11 PQ required,
// 12 old digest, 13 domain, 18 constant; plus KATs from scripts/roll-frame-kat.py (an independent implementation).
// Run: npx tsx --test src/lib/sync/roll-frame/roll-frame.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { signWithEnvelope, verifyWithEnvelope } from '../../crypto/sign-envelope';
import { DOMAIN_CONTACT_UPDATE, DOMAIN_ROLL_FRAME } from '../../format/envelope';
import { openLivingBookHybrid, sealLivingBookHybrid } from '../../crypto/living-book-sleeve';
import { GATE_FRAME_BYTES, parseGateFrame } from '../../crypto/gate-frame';
import {
  ROLL_FRAME_BYTES, PLAINTEXT_BYTES, FRAME_BODY_BYTES, HEADER_BYTES, CARD_SECTION_BYTES, CARD_DELTA_MAX, TABLE_BYTES, PSI_SECTION_BYTES, KNOW_PSI_BYTES, TRUST_SUBRECORD_BYTES,
  CLASSICAL_SIG_MAX, PQ_SIG_CHARS, SIG_BUDGET,
  encodeHeader, parseHeader, encodeCardSection, parseCardSection, rollFrameDigest,
  buildRollFrameBody, openRollFrame, verifyRollFrame, assembleFrameBody, parseFrameBody, sealRollFrame,
  type BuildRollFrameBodyArgs, type RollFrameHeader, type RollFrameParts, type RollFrameRecipient,
} from './roll-frame';
import { mintFrameParty, headerFor, signerOf, recipientOf, openerOf, senderKeysOf, gated, planFor, ungatedOpen, outboundRow, fpOf, type FrameParty } from './roll-frame.fixtures';

// --- KATs: scripts/roll-frame-kat.py ---
const KAT = {
  header_hex: '0100004e5d000000001111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200001a64000012c0000010b9333333333333333333333333333333333333333333333333333333333333333355555555555555555555555555555555000000074444444444444444444444444444444444444444444444444444444444444444',
  card_section_sha256: '4e9127c9cbdb142fa7548102723752d8fd4ffe1d43894ec9ffbc7469a4f3fb7f',
  card_section_prefix_hex: '000000187b22646973706c61795f6e616d65223a2253616c6c79227d00000000',
  digest_hex: '84d963a47336488e30f0879f7fb244aff03e15e2c99973c8f6a4b379dd1c35de',
  digest_next_roll_hex: '8b30c5c3f2254f86c774da3f625369375f6610930667acfe9f1d02fc1dec9882',
  digest_pulled_forward_hex: '39107166e30ea308e8b077eea4d029d0c031f5959a90b914fc0ec5d728a09097',
  digest_empty_card_hex: '703c242d1149aae201ca2b5a9e1fbe67a4202b1194fa3d75c1596ab941e22612',
};
const katHeader = (roll: number, rollSeq = 0): RollFrameHeader => ({
  version: 1, roll, rollSeq, senderFp: '11'.repeat(32), recipientFp: '22'.repeat(32),
  pass: new Uint8Array(32).fill(0x33), passId: '55'.repeat(16), passSeq: 7, mailboxId: `mbx2_${'44'.repeat(32)}`,
});
const katTable = Uint8Array.from({ length: TABLE_BYTES }, (_, i) => (i * 7) & 0xff);
const katPsi = Uint8Array.from({ length: PSI_SECTION_BYTES }, (_, i) => (i * 13 + 5) & 0xff);
const katCard = new TextEncoder().encode('{"display_name":"Sally"}');

test('pin 18: the constants: 32,766 = 2 (mod 4), and the plaintext budget sums exactly', () => {
  assert.equal(ROLL_FRAME_BYTES, 32_766);
  assert.equal(ROLL_FRAME_BYTES % 4, 2);
  assert.equal(GATE_FRAME_BYTES, 73);
  assert.equal(PLAINTEXT_BYTES, 22_811);
  assert.equal(FRAME_BODY_BYTES, 22_738);
  assert.equal(HEADER_BYTES, 169);
  assert.equal(TABLE_BYTES, 150 * 32);
  assert.equal(KNOW_PSI_BYTES, 4_153);
  assert.equal(TRUST_SUBRECORD_BYTES, 128);
  assert.equal(PSI_SECTION_BYTES, 4_281);
  assert.equal(CARD_DELTA_MAX, 6_752);
  assert.equal(SIG_BUDGET, 4 + CLASSICAL_SIG_MAX + 4 + PQ_SIG_CHARS);
  assert.equal(GATE_FRAME_BYTES + SIG_BUDGET + HEADER_BYTES + CARD_SECTION_BYTES + TABLE_BYTES + PSI_SECTION_BYTES, PLAINTEXT_BYTES);
  assert.equal(CARD_DELTA_MAX, CARD_SECTION_BYTES - 4);
  assert.equal((PLAINTEXT_BYTES + 16) % 3, 0, 'the GCM ciphertext base64-encodes with no "=" padding');
});

test('KAT: header bytes match the Python reference', () => {
  assert.equal(bytesToHex(encodeHeader(katHeader(20061))), KAT.header_hex);
});

test('KAT: card section layout (u32 len || delta || zeros) matches the Python reference', () => {
  const s = encodeCardSection(katCard);
  assert.equal(s.length, CARD_SECTION_BYTES);
  assert.equal(bytesToHex(s.subarray(0, 32)), KAT.card_section_prefix_hex);
  assert.equal(bytesToHex(sha256(s)), KAT.card_section_sha256);
  assert.ok(s.subarray(4 + katCard.length).every((b) => b === 0));
});

test('KAT: the digest over LP(domain) || LP(header) || LP(card) || LP(table) || LP(psi)', () => {
  const card = encodeCardSection(katCard);
  assert.equal(bytesToHex(rollFrameDigest(encodeHeader(katHeader(20061)), card, katTable, katPsi)), KAT.digest_hex);
  assert.equal(bytesToHex(rollFrameDigest(encodeHeader(katHeader(20062)), card, katTable, katPsi)), KAT.digest_next_roll_hex);
  assert.equal(bytesToHex(rollFrameDigest(encodeHeader(katHeader(20061, 1)), card, katTable, katPsi)), KAT.digest_pulled_forward_hex);
  assert.equal(
    bytesToHex(rollFrameDigest(encodeHeader(katHeader(20061)), encodeCardSection(new Uint8Array(0)), katTable, katPsi)),
    KAT.digest_empty_card_hex,
  );
});

test('header: encode/parse round-trip, and strict parse refuses every malformed shape', () => {
  const h = katHeader(20061);
  const b = encodeHeader(h);
  assert.deepEqual(parseHeader(b), h);
  assert.equal(parseHeader(b.subarray(0, HEADER_BYTES - 1)), null, 'short');
  assert.equal(parseHeader(new Uint8Array([...b, 0])), null, 'long');
  const bad = (i: number, v: number) => { const c = b.slice(); c[i] = v; return c; };
  assert.equal(parseHeader(bad(0, 2)), null, 'version 2');
  assert.equal(parseHeader(bad(0, 0)), null, 'version 0');
  for (const off of [73, 77, 81]) assert.equal(parseHeader(bad(off + 3, b[off + 3] ^ 1)), null, `section size at ${off}`);
});

test('header: encode refuses bad input (sender side fails loud)', () => {
  const h = katHeader(1);
  assert.throws(() => encodeHeader({ ...h, senderFp: 'AB'.repeat(32) }), /senderFp/);
  assert.throws(() => encodeHeader({ ...h, recipientFp: '22'.repeat(31) }), /recipientFp/);
  // Only a v2 id: not the bare hex of a sealing key's id, not a v1 address, not another case or length.
  const hex = '44'.repeat(32);
  for (const mailboxId of ['zz'.repeat(32), hex, `mbx_${hex}`, `mbx2_${hex.slice(2)}`, `mbx2_${hex}44`, `mbx2_${'AB'.repeat(32)}`, undefined]) {
    assert.throws(() => encodeHeader({ ...h, mailboxId: mailboxId as string }), /mailboxId/, String(mailboxId));
  }
  for (const passId of ['55'.repeat(15), '55'.repeat(17), 'AB'.repeat(16), 'zz'.repeat(16), undefined]) {
    assert.throws(() => encodeHeader({ ...h, passId: passId as string }), /passId/, String(passId));
  }
  assert.throws(() => encodeHeader({ ...h, pass: new Uint8Array(31) }), /pass/);
  for (const roll of [-1, 1.5, 2 ** 32]) assert.throws(() => encodeHeader({ ...h, roll }), /roll/);
  for (const passSeq of [-1, 0.5, 2 ** 32]) assert.throws(() => encodeHeader({ ...h, passSeq }), /passSeq/);
  for (const rollSeq of [-1, 0.5, 2 ** 32]) assert.throws(() => encodeHeader({ ...h, rollSeq }), /rollSeq/);
});

test('card section: the cap is strict at encode and at parse; the fill must be zeros', () => {
  assert.equal(parseCardSection(encodeCardSection(new Uint8Array(CARD_DELTA_MAX)))!.length, CARD_DELTA_MAX);
  assert.throws(() => encodeCardSection(new Uint8Array(CARD_DELTA_MAX + 1)), /card/);
  const over = new Uint8Array(CARD_SECTION_BYTES);
  new DataView(over.buffer).setUint32(0, CARD_DELTA_MAX + 1);
  assert.equal(parseCardSection(over), null, 'a length field over the cap is refused (pin 15 at the codec)');
  const dirty = encodeCardSection(katCard);
  dirty[CARD_SECTION_BYTES - 1] = 1;
  assert.equal(parseCardSection(dirty), null, 'non-zero fill is refused');
  assert.equal(parseCardSection(encodeCardSection(katCard).subarray(1)), null, 'wrong section length');
});

// --- Built frames: real identities, real hybrid signature, real seal ---
let alice: FrameParty, bob: FrameParty, carol: FrameParty;
before(async () => {
  [alice, bob, carol] = await Promise.all([mintFrameParty(), mintFrameParty(), mintFrameParty()]);
});

/** What Alice does for Bob: sign the body, let the real send planner put the gate part in front, seal. */
async function buildRollFrame({ recipient, ...a }: BuildRollFrameBodyArgs & { recipient: RollFrameRecipient }): Promise<string> {
  return sealRollFrame(await gated(await buildRollFrameBody(a), alice, bob), recipient);
}
/** A frame's body as Bob's seal holds it, the gate part cut off. */
async function bodyOf(blob: string): Promise<Uint8Array> {
  const pt = await openLivingBookHybrid(blob, bob.hybrid.secrets, bob.hybrid.myFp);
  assert.ok(pt);
  assert.equal(pt.length, PLAINTEXT_BYTES);
  return pt.slice(GATE_FRAME_BYTES);
}

test('round trip: build -> open -> verify, and the sections come back as given', async () => {
  const table = randomBytes(TABLE_BYTES), psi = randomBytes(PSI_SECTION_BYTES);
  const blob = await buildRollFrame({
    header: headerFor(alice, bob, 20061), cardDelta: katCard, table, psi, signer: signerOf(alice), recipient: recipientOf(bob),
  });
  assert.equal(blob.length, ROLL_FRAME_BYTES);
  const f = await openRollFrame(blob, openerOf(bob));
  assert.ok(f);
  assert.deepEqual(f.header, headerFor(alice, bob, 20061));
  assert.deepEqual(f.cardDelta, katCard);
  assert.deepEqual(f.table, table);
  assert.deepEqual(f.psi, psi);
  const v = await verifyRollFrame(f, senderKeysOf(alice));
  assert.ok(v);
  assert.deepEqual(v.header, headerFor(alice, bob, 20061));
  assert.deepEqual(v.cardDelta, katCard);
  assert.deepEqual(v.table, table);
  assert.deepEqual(v.psi, psi);
  assert.equal(await verifyRollFrame(f, senderKeysOf(carol)), null, 'a different sender key does not verify');
});

test('pins 1+2: every built frame is EXACTLY ROLL_FRAME_BYTES: any card size, cover or real table/PSI, any roll', async () => {
  const sizes = new Set<number>();
  const cases: Array<[number, boolean, boolean]> = [
    [0, false, false], [0, true, true], [CARD_DELTA_MAX, false, true], [CARD_DELTA_MAX, true, false],
    [1, true, true], [1000, false, false], [5000, true, true],
  ];
  for (let i = 0; i < 8; i++) cases.push([Math.floor(Math.random() * (CARD_DELTA_MAX + 1)), Math.random() < 0.5, Math.random() < 0.5]);
  for (const [cardLen, realTable, realPsi] of cases) {
    const blob = await buildRollFrame({
      header: headerFor(alice, bob, Math.floor(Math.random() * 2 ** 32)),
      cardDelta: randomBytes(cardLen),
      table: realTable ? randomBytes(TABLE_BYTES) : null,
      psi: realPsi ? katPsi : randomBytes(PSI_SECTION_BYTES),
      signer: signerOf(alice), recipient: recipientOf(bob),
    });
    sizes.add(blob.length);
    sizes.add(new TextEncoder().encode(blob).length); // the relay counts ENCODED bytes
  }
  assert.deepEqual([...sizes], [ROLL_FRAME_BYTES]);
});

test('pin 2: table cover is random, never zeros or a fixed pattern; the psi section is never filled by the codec', async () => {
  const f1 = await openRollFrame(await buildRollFrame({
    header: headerFor(alice, bob, 5), cardDelta: new Uint8Array(0), table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: signerOf(alice), recipient: recipientOf(bob),
  }), openerOf(bob));
  const f2 = await openRollFrame(await buildRollFrame({
    header: headerFor(alice, bob, 5), cardDelta: new Uint8Array(0), table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: signerOf(alice), recipient: recipientOf(bob),
  }), openerOf(bob));
  assert.ok(f1 && f2);
  assert.notDeepEqual(f1.table, f2.table);
  assert.ok(f1.table.some((b) => b !== 0));
  // The psi section carries points, so random bytes are not a valid cover: build refuses to make one up.
  for (const psi of [null, undefined]) {
    await assert.rejects(buildRollFrame({
      header: headerFor(alice, bob, 5), cardDelta: new Uint8Array(0), table: null, psi: psi as unknown as Uint8Array,
      signer: signerOf(alice), recipient: recipientOf(bob),
    }), /psi section is required/);
  }
});

test('build refuses wrong-size sections and a classical-only signer (sender side fails loud)', async () => {
  const base = { header: headerFor(alice, bob, 1), cardDelta: katCard, signer: signerOf(alice), recipient: recipientOf(bob) };
  await assert.rejects(buildRollFrame({ ...base, table: new Uint8Array(TABLE_BYTES - 1), psi: randomBytes(PSI_SECTION_BYTES) }), /table/);
  await assert.rejects(buildRollFrame({ ...base, table: null, psi: new Uint8Array(PSI_SECTION_BYTES + 1) }), /psi/);
  await assert.rejects(buildRollFrame({ ...base, table: null, psi: randomBytes(PSI_SECTION_BYTES), cardDelta: new Uint8Array(CARD_DELTA_MAX + 1) }), /card/);
  await assert.rejects(
    buildRollFrame({ ...base, table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: { ...signerOf(alice), pqSigningSecretKey: undefined as unknown as Uint8Array } }),
    /PQ/,
  );
});

test('open: a blob of any other size is refused before the seal is touched', async () => {
  const blob = await buildRollFrame({
    header: headerFor(alice, bob, 1), cardDelta: katCard, table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: signerOf(alice), recipient: recipientOf(bob),
  });
  assert.equal(await openRollFrame(blob + ' ', openerOf(bob)), null);
  assert.equal(await openRollFrame(blob.slice(0, -1), openerOf(bob)), null);
  assert.equal(await openRollFrame('', openerOf(bob)), null);
  // Same character count, but a non-ASCII character makes the ENCODED size larger: refused.
  const i = blob.lastIndexOf('"');
  assert.equal(await openRollFrame(blob.slice(0, i - 1) + 'é' + blob.slice(i), openerOf(bob)), null);
});

test('pin 10: a frame for Bob, re-sealed to Carol (valid signature), is refused by Carol at parse', async () => {
  const blob = await buildRollFrame({
    header: headerFor(alice, bob, 9), cardDelta: katCard, table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: signerOf(alice), recipient: recipientOf(bob),
  });
  // Alice's valid gate part for CAROL in front, so Carol's gate lets it through and only the header can refuse it.
  const toCarol = await gated(await bodyOf(blob), alice, carol);
  const resealed = await sealRollFrame(toCarol, recipientOf(carol));
  assert.equal(resealed.length, ROLL_FRAME_BYTES);
  const opened = await openerOf(carol).open(JSON.parse(resealed));
  assert.equal(opened?.length, FRAME_BODY_BYTES, 'control: the gate accepts it');
  assert.equal(await openRollFrame(resealed, openerOf(carol)), null, 'header recipient != me');
  assert.equal(await openRollFrame(blob, openerOf(carol)), null, 'and Carol cannot open Bob\'s seal at all');
});

// A valid frame's plaintext, parsed, so the tamper tests can change ONE thing and re-seal it.
async function builtParts(roll = 20061) {
  const blob = await buildRollFrame({
    header: headerFor(alice, bob, roll), cardDelta: katCard, table: randomBytes(TABLE_BYTES), psi: randomBytes(PSI_SECTION_BYTES),
    signer: signerOf(alice), recipient: recipientOf(bob),
  });
  const pt = await bodyOf(blob);
  const parts = parseFrameBody(pt, bob.fingerprint);
  assert.ok(parts);
  return { blob, pt, parts };
}

async function reopen(body: Uint8Array) {
  return openRollFrame(await sealRollFrame(await gated(body, alice, bob), recipientOf(bob)), openerOf(bob));
}

test('pin 9: flip one byte in each signed section, re-sealed by a seal-holder: refused at verify, never accepted', async () => {
  const { parts } = await builtParts();
  for (const which of ['card', 'table', 'psi'] as const) {
    const p = { ...parts, [which === 'card' ? 'cardSection' : which]: (which === 'card' ? parts.cardSection : parts[which]).slice() };
    const target = which === 'card' ? p.cardSection : p[which];
    target[which === 'card' ? 6 : target.length - 1] ^= 0x01;
    const f = await reopen(assembleFrameBody(p));
    assert.ok(f, `${which}: still parses`);
    assert.equal(await verifyRollFrame(f, senderKeysOf(alice)), null, `${which}: refused`);
  }
});

test('pin 9: a header edit that stays well-formed (roll +1, pass seq, pass, pass id, mailbox) fails verify', async () => {
  const { parts } = await builtParts();
  const edits: Array<Partial<RollFrameHeader>> = [
    { roll: parts.header.roll + 1 }, { rollSeq: parts.header.rollSeq + 1 }, { passSeq: parts.header.passSeq + 1 },
    { pass: parts.header.pass.map((b, i) => (i === 0 ? b ^ 1 : b)) }, { passId: 'ab'.repeat(16) }, { mailboxId: carol.mailboxIdV2 },
  ];
  for (const e of edits) {
    const f = await reopen(assembleFrameBody({ ...parts, header: { ...parts.header, ...e } }));
    assert.ok(f);
    assert.equal(await verifyRollFrame(f, senderKeysOf(alice)), null, JSON.stringify(Object.keys(e)));
  }
});

test('pin 9: a signature byte flipped, the zero pad touched, or the sealed blob touched: refused', async () => {
  const { blob, pt, parts } = await builtParts();
  const cl = parts.signature.classical;
  const flippedCl = cl.slice(0, 200) + (cl[200] === 'A' ? 'B' : 'A') + cl.slice(201);
  const f1 = await reopen(assembleFrameBody({ ...parts, signature: { ...parts.signature, classical: flippedCl } }));
  assert.ok(!f1 || !(await verifyRollFrame(f1, senderKeysOf(alice))), 'classical leg');
  const pq = parts.signature.pq_signature!;
  const flippedPq = pq.slice(0, 100) + (pq[100] === 'A' ? 'B' : 'A') + pq.slice(101);
  const f2 = await reopen(assembleFrameBody({ ...parts, signature: { ...parts.signature, pq_signature: flippedPq } }));
  assert.ok(f2);
  assert.equal(await verifyRollFrame(f2, senderKeysOf(alice)), null, 'PQ leg');
  const padTouched = pt.slice();
  padTouched[FRAME_BODY_BYTES - 1] = 1;
  assert.equal(await reopen(padTouched), null, 'pad must be zeros');
  const j = blob.indexOf('"ct":"') + 50;
  const touched = blob.slice(0, j) + (blob[j] === 'A' ? 'B' : 'A') + blob.slice(j + 1);
  assert.equal(await openRollFrame(touched, openerOf(bob)), null, 'AEAD');
});

test('verify digests the header bytes AS CARRIED, and refuses a header object that does not match them', async () => {
  const { parts } = await builtParts();
  const keys = senderKeysOf(alice);
  assert.ok(await verifyRollFrame(parts, keys), 'control');
  // The parsed object no longer matches the carried (signed) bytes: refused, so a caller can never act on unsigned
  // header values while verify says true.
  for (const e of [{ roll: parts.header.roll + 1 }, { rollSeq: parts.header.rollSeq + 1 }, { senderFp: carol.fingerprint }, { passSeq: 0 }]) {
    assert.equal(await verifyRollFrame({ ...parts, header: { ...parts.header, ...e } }, keys), null, JSON.stringify(Object.keys(e)));
  }
  assert.equal(await verifyRollFrame({ ...parts, header: { ...parts.header, senderFp: 'NOT-HEX' } }, keys), null, 'malformed object');
  // The carried bytes are changed but the object is not: refused.
  const hb = parts.headerBytes.slice();
  hb[2] ^= 1;
  assert.equal(await verifyRollFrame({ ...parts, headerBytes: hb }, keys), null);
  assert.equal(await verifyRollFrame({ ...parts, headerBytes: parts.headerBytes.subarray(1) }, keys), null, 'wrong length');
});

test('verify works on copies taken before its first await: changes made while it is pending change nothing', async () => {
  const { parts } = await builtParts();
  const keys = senderKeysOf(alice);
  const want = { header: parts.header, cardDelta: katCard, table: parts.table.slice(), psi: parts.psi.slice() };
  const g = { ...parts, headerBytes: parts.headerBytes.slice(), cardSection: parts.cardSection.slice(), table: parts.table.slice(), psi: parts.psi.slice() };
  g.signature = { ...g.signature }; // a private copy, so the in-place changes below touch only g
  const pending = verifyRollFrame(g, keys);
  g.headerBytes[4] ^= 1; // the roll's low byte
  g.cardSection[4] = 0x5b; // the delta's first byte, '{' -> '['
  g.table[0] ^= 1;
  g.psi[0] ^= 1;
  g.header = { ...g.header, roll: g.header.roll - 1 };
  g.signature.pq_signature = 'x';
  g.signature.classical = 'x';
  const v = await pending;
  assert.ok(v, 'the frame as it was at the call verifies');
  assert.deepEqual(v.header, want.header);
  assert.deepEqual(v.cardDelta, want.cardDelta);
  assert.deepEqual(v.table, want.table);
  assert.deepEqual(v.psi, want.psi);
});

test('verify refuses a signed card section over the cap, or with non-zero fill, that came through parseFrameBody', async () => {
  // parseFrameBody doesn't check the card cap or the fill (openRollFrame does); verify's re-parse is the guard for a
  // caller that parses and verifies without open.
  const keys = senderKeysOf(alice);
  const header = headerFor(alice, bob, 20061);
  const table = randomBytes(TABLE_BYTES);
  const psi = randomBytes(PSI_SECTION_BYTES);
  const overCap = encodeCardSection(new Uint8Array(0));
  new DataView(overCap.buffer).setUint32(0, CARD_DELTA_MAX + 1);
  const dirtyFill = encodeCardSection(katCard);
  dirtyFill[CARD_SECTION_BYTES - 1] = 1;
  for (const [name, cardSection] of [['over cap', overCap], ['non-zero fill', dirtyFill]] as const) {
    const digest = rollFrameDigest(encodeHeader(header), cardSection, table, psi);
    const signature = await signWithEnvelope(DOMAIN_ROLL_FRAME, bytesToHex(digest), alice.privateKeyArmored, alice.passphrase, alice.pqSigSecretKey);
    const parts = parseFrameBody(assembleFrameBody({ signature, header, cardSection, table, psi }), bob.fingerprint);
    assert.ok(parts, `${name}: parse accepts it`);
    assert.equal(await verifyRollFrame(parts, keys), null, name);
  }
});

test('signature budget guard: the armored classical leg stays well under CLASSICAL_SIG_MAX, with no armor header lines', async () => {
  // A dependency change that grows the classical leg (an armor Version/Comment header, a new packet) must fail HERE,
  // in CI, and not at every send in production (assembleFrameBody would throw).
  let max = 0;
  for (const p of [alice, bob, carol]) {
    for (let i = 0; i < 12; i++) {
      const s = await signWithEnvelope(DOMAIN_ROLL_FRAME, bytesToHex(randomBytes(32)), p.privateKeyArmored, p.passphrase, p.pqSigSecretKey);
      assert.doesNotMatch(s.classical, /^(Version|Comment):/m);
      assert.equal(new TextEncoder().encode(s.pq_signature!).length, PQ_SIG_CHARS);
      max = Math.max(max, new TextEncoder().encode(s.classical).length);
    }
  }
  assert.ok(max <= CLASSICAL_SIG_MAX - 32, `classical leg ${max} B leaves less than 32 B of the ${CLASSICAL_SIG_MAX} B budget`);
});

test('pin 15 at open: a card section over the cap, or with a non-zero fill, is refused by openRollFrame', async () => {
  const { parts } = await builtParts();
  const over = parts.cardSection.slice();
  new DataView(over.buffer).setUint32(0, CARD_DELTA_MAX + 1);
  assert.equal(await reopen(assembleFrameBody({ ...parts, cardSection: over })), null, 'over the cap');
  const dirty = parts.cardSection.slice();
  dirty[CARD_SECTION_BYTES - 1] = 7;
  assert.equal(await reopen(assembleFrameBody({ ...parts, cardSection: dirty })), null, 'non-zero fill');
  assert.ok(await reopen(assembleFrameBody(parts)), 'control: the untouched parts re-open');
});

test('pin 11: PQ half required: a classical-only signature is refused at parse, and at verify', async () => {
  const { parts } = await builtParts();
  const classicalOnly = await signWithEnvelope(
    DOMAIN_ROLL_FRAME,
    bytesToHex(rollFrameDigest(encodeHeader(parts.header), parts.cardSection, parts.table, parts.psi)),
    alice.privateKeyArmored, alice.passphrase,
  );
  assert.equal(classicalOnly.pq_signature, undefined);
  // verifyWithEnvelope ALONE accepts it, which is why the frame must refuse it itself.
  assert.equal(await verifyWithEnvelope(DOMAIN_ROLL_FRAME,
    bytesToHex(rollFrameDigest(encodeHeader(parts.header), parts.cardSection, parts.table, parts.psi)),
    classicalOnly, alice.publicKeyArmored), true);
  assert.throws(() => assembleFrameBody({ ...parts, signature: classicalOnly }), /PQ/);
  assert.equal(await verifyRollFrame({ ...parts, signature: classicalOnly }, senderKeysOf(alice)), null);
  assert.equal(await verifyRollFrame(parts, { ...senderKeysOf(alice), dsaPublic: undefined as unknown as Uint8Array }), null, 'no held PQ key');
});

test('pin 12: a valid signature over the PREVIOUS roll\'s digest, with this roll\'s sections, is refused', async () => {
  const { parts } = await builtParts(20062);
  const prevDigest = rollFrameDigest(encodeHeader({ ...parts.header, roll: 20061 }), parts.cardSection, parts.table, parts.psi);
  const sigPrev = await signWithEnvelope(DOMAIN_ROLL_FRAME, bytesToHex(prevDigest), alice.privateKeyArmored, alice.passphrase, alice.pqSigSecretKey);
  const f = await reopen(assembleFrameBody({ ...parts, signature: sigPrev }));
  assert.ok(f);
  assert.equal(await verifyRollFrame(f, senderKeysOf(alice)), null);
});

test('pin 13: domain separation: a roll-frame signature never verifies as a contact update, nor the reverse', async () => {
  const { parts } = await builtParts();
  const hex = bytesToHex(rollFrameDigest(encodeHeader(parts.header), parts.cardSection, parts.table, parts.psi));
  const keys = senderKeysOf(alice);
  assert.equal(await verifyWithEnvelope(DOMAIN_CONTACT_UPDATE, hex, parts.signature, keys.classicalArmoredPub, keys.dsaPublic), false);
  const cu = await signWithEnvelope(DOMAIN_CONTACT_UPDATE, hex, alice.privateKeyArmored, alice.passphrase, alice.pqSigSecretKey);
  const f = await reopen(assembleFrameBody({ ...parts, signature: cu }));
  assert.ok(f);
  assert.equal(await verifyRollFrame(f, keys), null);
  assert.notEqual(DOMAIN_ROLL_FRAME, DOMAIN_CONTACT_UPDATE);
});

// A plaintext laid out by hand with the given signature legs and the frame's real header and sections, cut or zero-
// filled to exactly FRAME_BODY_BYTES. Every field after the legs stays ALIGNED, so the leg's own check is the only
// thing that can refuse it.
function handPlaintext(parts: RollFrameParts, cl: Uint8Array, pq: Uint8Array): Uint8Array {
  const lp = (b: Uint8Array) => { const o = new Uint8Array(4 + b.length); new DataView(o.buffer).setUint32(0, b.length); o.set(b, 4); return o; };
  const body = [lp(cl), lp(pq), encodeHeader(parts.header), parts.cardSection, parts.table, parts.psi];
  const out = new Uint8Array(FRAME_BODY_BYTES);
  let at = 0;
  for (const b of body) { const n = Math.min(b.length, FRAME_BODY_BYTES - at); out.set(b.subarray(0, n), at); at += n; }
  return out;
}

test('parse: each signature leg\'s size check is load-bearing (aligned hand-made plaintexts)', async () => {
  const { parts } = await builtParts();
  const enc = new TextEncoder();
  const cl = enc.encode(parts.signature.classical);
  const pq = enc.encode(parts.signature.pq_signature!);
  assert.ok(parseFrameBody(handPlaintext(parts, cl, pq), bob.fingerprint), 'control: the real legs parse');
  assert.equal(parseFrameBody(handPlaintext(parts, cl, pq.subarray(0, PQ_SIG_CHARS - 1)), bob.fingerprint), null, 'PQ leg 1 B short');
  assert.equal(parseFrameBody(handPlaintext(parts, new Uint8Array(0), pq), bob.fingerprint), null, 'empty classical leg');
  // One byte over the max: everything still lines up, but the PSI section would come out 1 byte short.
  const long = new Uint8Array(CLASSICAL_SIG_MAX + 1).fill(0x41);
  assert.equal(parseFrameBody(handPlaintext(parts, long, pq), bob.fingerprint), null, 'classical leg over the max');
  const atMax = new Uint8Array(CLASSICAL_SIG_MAX).fill(0x41);
  const p = parseFrameBody(handPlaintext(parts, atMax, pq), bob.fingerprint);
  assert.ok(p && p.psi.length === PSI_SECTION_BYTES, 'a classical leg of exactly the max still leaves every section whole');
});

test('parse: the signature fields are strict (lengths, UTF-8) and the plaintext length is exact', async () => {
  const { pt, parts } = await builtParts();
  assert.equal(parseFrameBody(pt.subarray(0, FRAME_BODY_BYTES - 1), bob.fingerprint), null);
  const longCl = { ...parts, signature: { ...parts.signature, classical: parts.signature.classical + 'x'.repeat(CLASSICAL_SIG_MAX) } };
  assert.throws(() => assembleFrameBody(longCl), /classical/);
  const shortPq = { ...parts, signature: { ...parts.signature, pq_signature: parts.signature.pq_signature!.slice(0, -1) } };
  assert.throws(() => assembleFrameBody(shortPq), /PQ signature must be/);
  const badLen = pt.slice();
  new DataView(badLen.buffer).setUint32(0, CLASSICAL_SIG_MAX + 1);
  assert.equal(parseFrameBody(badLen, bob.fingerprint), null, 'classical length over the max');
  const zeroLen = pt.slice();
  new DataView(zeroLen.buffer).setUint32(0, 0);
  assert.equal(parseFrameBody(zeroLen, bob.fingerprint), null, 'empty classical leg');
  const clLen = new DataView(pt.buffer, pt.byteOffset).getUint32(0);
  const badUtf8 = pt.slice();
  badUtf8[4] = 0xff;
  assert.equal(parseFrameBody(badUtf8, bob.fingerprint), null, 'invalid UTF-8 in the classical leg');
  const pqShort = pt.slice();
  new DataView(pqShort.buffer).setUint32(4 + clLen, PQ_SIG_CHARS - 1);
  assert.equal(parseFrameBody(pqShort, bob.fingerprint), null, 'PQ leg not exactly its size');
});

// --- The v2 mailbox: the gate part, the pass id and the mailbox id (note v8.3) ---
const bodyArgs = (header: RollFrameHeader, cardDelta: Uint8Array = katCard): BuildRollFrameBodyArgs => ({ header, cardDelta, table: null, psi: randomBytes(PSI_SECTION_BYTES), signer: signerOf(alice) });

test('33: the gate part is inside the seal, in front of the body; a card change of 6,752 fits and 6,753 is refused at send and at receive', async () => {
  const body = await buildRollFrameBody(bodyArgs(headerFor(alice, bob, 3), new Uint8Array(6_752).fill(0x61)));
  assert.equal(body.length, 22_738);
  const plaintext = await gated(body, alice, bob);
  assert.equal(plaintext.length, 22_811);
  const g = parseGateFrame(plaintext);
  assert.ok(g.ok);
  assert.deepEqual(g.body, body);
  const blob = await sealRollFrame(plaintext, recipientOf(bob));
  assert.equal(new TextEncoder().encode(blob).length, 32_766);
  const f = await openRollFrame(blob, openerOf(bob));
  assert.equal(f?.cardDelta.length, 6_752);
  await assert.rejects(buildRollFrameBody(bodyArgs(headerFor(alice, bob, 3), new Uint8Array(6_753))), /card delta 6753/);
  const { parts } = await builtParts();
  const over = parts.cardSection.slice();
  new DataView(over.buffer).setUint32(0, 6_753);
  assert.equal(await reopen(assembleFrameBody({ ...parts, cardSection: over })), null, 'receive');
});

test('a frame has no ungated road: the seal refuses a plaintext without a gate part, and open refuses a blob that skipped the gate', async () => {
  const body = await buildRollFrameBody(bodyArgs(headerFor(alice, bob, 4)));
  const plaintext = await gated(body, alice, bob);
  await assert.rejects(sealRollFrame(body, recipientOf(bob)), /plaintext size/, 'the bare body');
  const noGate = plaintext.slice();
  noGate[0] = 0;
  await assert.rejects(sealRollFrame(noGate, recipientOf(bob)), /gate part is required/, 'right length, no gate part');
  // A sender that doesn't use this codec seals the bare body: too short for a frame, and Bob's gate refuses it too.
  const bare = await sealLivingBookHybrid(body, bob.publicKeyArmored, bob.pqKemPublicKey);
  assert.equal(await openRollFrame(bare, openerOf(bob)), null);
  assert.equal(await openerOf(bob).open(JSON.parse(bare)), null);
  // A receiver that opens the seal without the gate gets the gate part too: never a frame.
  const blob = await sealRollFrame(plaintext, recipientOf(bob));
  assert.ok(await openRollFrame(blob, openerOf(bob)), 'control: through the gate it opens');
  assert.equal(await openRollFrame(blob, { open: ungatedOpen(bob), myFp: fpOf(bob) }), null, 'gate skipped');
  assert.equal(await openRollFrame(blob, { open: async () => { throw new Error('x'); }, myFp: fpOf(bob) }), null, 'an opener that throws');
  // The same gate session sees the same frame a second time under another seal: a replay, refused.
  const me = openerOf(bob);
  assert.ok(await openRollFrame(blob, me));
  assert.equal(await openRollFrame(await sealRollFrame(plaintext, recipientOf(bob)), me), null, 'replayed gate part');
});

test('30: a header that names the SEALING key of its sender as the mailbox is refused, at send and, signed by a sender that does it anyway, at verify', async () => {
  const h = headerFor(alice, bob, 6);
  await assert.rejects(buildRollFrameBody(bodyArgs({ ...h, mailboxId: alice.hybrid.myFp })), /mailboxId/, 'the bare id');
  const open = async (header: RollFrameHeader) => (await openRollFrame(await buildRollFrame({ ...bodyArgs(header), recipient: recipientOf(bob) }), openerOf(bob)))!;
  const wrong = await open({ ...h, mailboxId: `mbx2_${alice.hybrid.myFp}` });
  assert.ok(wrong, 'it opens: only the held keys can tell');
  assert.equal(await verifyRollFrame(wrong, senderKeysOf(alice)), null, 'dressed up as a v2 id');
  const good = await open(h);
  assert.equal((await verifyRollFrame(good, senderKeysOf(alice)))?.header.mailboxId, alice.mailboxIdV2, 'control: the real v2 id');
  // Without the sender's held KEM key the check can't be made, so nothing is accepted.
  for (const pqKemPublicKeyB64 of ['', 'AAAA', undefined]) {
    assert.equal(await verifyRollFrame(good, { ...senderKeysOf(alice), pqKemPublicKeyB64: pqKemPublicKeyB64 as string }), null, `KEM key ${pqKemPublicKeyB64}`);
  }
});

test('31 (codec half): what an accepted frame carries is enough to answer: the pass, its id and the mailbox make a v2 send that the other side\'s real gate accepts', async () => {
  const f = await openRollFrame(await buildRollFrame({ ...bodyArgs(headerFor(alice, bob, 7)), recipient: recipientOf(bob) }), openerOf(bob));
  const v = f && (await verifyRollFrame(f, senderKeysOf(alice)));
  assert.ok(v);
  const row = { peer: v.header.senderFp, passId: v.header.passId, pass: bytesToHex(v.header.pass), peerMailboxId: v.header.mailboxId, seq: v.header.passSeq };
  assert.deepEqual(row, outboundRow(bob, alice));
  const body = await buildRollFrameBody({ ...bodyArgs(headerFor(bob, alice, 7)), signer: signerOf(bob) });
  const send = async (r: typeof row) => {
    const route = await planFor(body, bob, alice, [r]);
    assert.ok(route.route === 'v2');
    assert.equal(route.mailboxId, alice.mailboxIdV2);
    return openRollFrame(await sealRollFrame(route.plaintext, recipientOf(alice)), openerOf(alice));
  };
  const back = await send(row);
  assert.ok(back && (await verifyRollFrame(back, senderKeysOf(bob))));
  assert.equal(await send({ ...row, passId: 'ab'.repeat(16) }), null, 'control: another pass id is refused, so the header has to carry the right one');
});
