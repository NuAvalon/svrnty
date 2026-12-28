import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { createMessage, decryptKey, readPrivateKey, readSignature, sign } from 'openpgp';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { mintHeadlessAgent } from './headless-mint';
import { buildCardWrapper, classifyImportedCard, cardIdentity, signIdentityCard, verifySignedIdentityCard, type CardWrapper } from './identity-card-sign';
import { mailboxPublicOf } from './device-mailbox';
import { carryFirst, messageKeys, readCarriedFirst, NO_HASH, type CarriedFirst } from './identity-document-carry';
import { encodeFirst, readFirst, readFirstKeys } from './identity-chain';
import { signDetached, verifyDetached } from '../crypto/detached-envelope';
import { signWithEnvelope, verifyWithEnvelope, buildSignedBytes, SUITE_CLASSICAL } from '../crypto/sign-envelope';
import { sealToMailbox, deriveMailboxFp } from '../crypto/mailbox-envelope';
import { buildInvitePackage, verifyInvitePackage, buildMeetBlock, deriveMeetingKeys, newMeetingRoot } from '../invite/meeting';
import { buildMeetAnswer, meetAnswerSigningInput, openMeetAnswer, readFirstMessage, sealMeetAnswer, verifyMeetAnswer } from '../invite/meeting-answer';
import { sealDirectNote } from '../messaging/direct-session';
import { createRelay } from '../sync/relay';
import { deriveMailboxId } from '../relay/mailbox-auth';
import { buildIntroductionConsent, buildSignedIntroduction, signIntroductionConsent, encryptIntroductionTo, verifyIntroduction,
  DOMAIN_INTRODUCTION_CONSENT_V2, type SignedIntroduction } from '../trust/introduction';
import { DOMAIN_IDENTITY_CARD, DOMAIN_INTRODUCTION, DOMAIN_INTRODUCTION_CONSENT, DOMAIN_MEET_ANSWER, identityCardSigningInput, introductionConsentSigningInput, introductionSigningInput } from '../format/envelope';

const b64 = (x: Uint8Array) => Buffer.from(x).toString('base64');
const bytes = (s: string) => Buffer.from(s, 'base64');
const sha = (x: Uint8Array) => createHash('sha256').update(x).digest();
const size = (x: unknown) => Buffer.byteLength(JSON.stringify(x));
function framed(x: Buffer) {
  const n = Buffer.alloc(4);
  n.writeUInt32BE(x.length);
  return Buffer.concat([n, x]);
}
function pieces(a: Buffer, b: Buffer): CarriedFirst {
  return { identity_first: b64(a), identity_first_sig: b64(b),
    identity_first_hash: sha(Buffer.concat([Buffer.from('svrnty:identity-first:v1'), framed(a), framed(b)])).toString('hex') };
}
async function mint() {
  const { introduction, secret_material: s } = await mintHeadlessAgent({ throwaway: true });
  const card = introduction.card;
  const { fingerprint: fp, public_key: pub, pq_kem_public_key: kem, pq_sig_public_key: sig } = card.identity;
  const keys = Buffer.from(await messageKeys(pub, kem, sig));
  const priv = s.classicalPrivateKey, pw = s.classicalKpass;
  return { fp, pub, kem, sig, keys, priv, pw, s, card, secret: { sign: s.ed25519Seed, sig: s.mldsa87Secret },
    signer: { privateKeyArmored: priv, passphrase: pw, pqSigningSecret: s.mldsa87Secret } };
}
type Person = Awaited<ReturnType<typeof mint>>;
const name = '界'.repeat(128);
const relayOrigin = 'https://' + 'a'.repeat(63) + '.' + 'b'.repeat(56);
const pass = { pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq: 4294967295, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) };
let d: Person, g: Person, i: Person, root: Person;
let doc: CarriedFirst, other: CarriedFirst, first: Buffer, tail: Buffer;
let meet: Awaited<ReturnType<typeof buildMeetBlock>>, own: typeof meet;
const here = { relayOrigin, now: Date.now() };
const mine = () => ({ giverFingerprint: g.fp, box: meet.box, code: 'M7aXyz', relayOrigin });
const bodies: string[] = [];
function makeDoc(subject: Person) {
  const p = encodeFirst({ rootKeys: root.keys, rootSecret: root.secret, everydayKeys: subject.keys, everydaySecret: subject.secret,
    authorityPubs: Buffer.concat([i.keys.subarray(0, 32), i.keys.subarray(-2592)]) });
  assert.ok(p.ok);
  const fields = carryFirst(p.value.first, p.value.firstKeys);
  assert.ok(!('refused' in fields));
  return fields;
}
before(async () => {
  [d, g, i, root] = await Promise.all([mint(), mint(), mint(), mint()]);
  doc = makeDoc(d);
  other = makeDoc(g);
  first = bytes(doc.identity_first);
  tail = bytes(doc.identity_first_sig);
  const block = (x: Person) => buildMeetBlock({ giverFingerprint: x.fp, keys: deriveMeetingKeys(newMeetingRoot()),
    relayOrigin, expires: here.now + 3600000 }, x.signer);
  meet = await block(g);
  own = await block(d);
  for (const n of [1, 2048]) {
    const body = await sealDirectNote(g.fp, 'x'.repeat(n), d.s, g.s, { read: async () => ({ state: 'absent' }), put: async () => {}, remove: async () => false });
    assert.ok(body);
    bodies[n] = body;
  }
});
function card() {
  return { ...d.card, identity: { ...d.card.identity, display_name: name, ...mailboxPublicOf(root.s), mailbox_sealed: true as const } };
}
function answer(document?: CarriedFirst, n = 0, carried = false, joinerName = name) {
  return buildMeetAnswer({ meet, relayOrigin, joinerName, joinerFp: d.fp, joinerEpoch: 0, joinerPubKeyArmored: d.pub,
    joinerPqKemPublicKey: d.kem, joinerPqSigPublicKey: d.sig, inviteNonce: mine().code, document,
    joinerNextAuthorityCommitment: '00'.repeat(32), ...(carried ? { carriedPass: pass } : {}), ...(n ? { firstMessage: bodies[n] } : {}) }, d.signer);
}
async function intro(document?: CarriedFirst, context = '', ts?: string) {
  const who = { introducedFp: d.fp, introducerFp: i.fp, recipientFp: g.fp };
  const consent = buildIntroductionConsent({ ...who, document, displayName: name, nonce: 'a'.repeat(32), ts });
  const consentSignature = await signIntroductionConsent(consent, d.priv, d.pw, d.s.mldsa87Secret);
  return buildSignedIntroduction({ ...who, document, consent, consentSignature, introducedName: name, context, ts,
    introducedPubKeyArmored: d.pub, introducedPqKemPublicKey: d.kem, introducedPqSigPublicKey: d.sig }, i.priv, i.pw, i.s.mldsa87Secret);
}
async function readIntro(x: SignedIntroduction) {
  const blob = await encryptIntroductionTo(x, g.pub, g.kem);
  return verifyIntroduction(blob, { fingerprint: g.fp, hybrid: { secrets: g.s, myFp: deriveMailboxFp(g.s.x25519Pub, g.s.mlkem1024Pub) } },
    () => ({ publicKeyArmored: i.pub, pqSigningPublicKey: bytes(i.sig) }));
}
const both = (domain: string, input: string, who: Person) => signDetached(domain, input, who.priv, who.pw, who.s.mldsa87Secret);
/** The four messages as an app without our builders' checks would sign them: any document, or a hash or fields of the caller's choice. */
async function formats(document: CarriedFirst, hash: object = { identity_first_hash: document.identity_first_hash }): Promise<Formats> {
  const fields = { identity_first: document.identity_first, identity_first_sig: document.identity_first_sig };
  const unsigned = { ...card(), identity: { ...card().identity, ...hash } };
  const { classical } = await signDetached(DOMAIN_IDENTITY_CARD, identityCardSigningInput(unsigned), d.priv, d.pw);
  const signed = { ...unsigned, signature: classical };
  const wrapper = { type: 'svrnty-card-v2', card: signed, ...fields } as CardWrapper;
  const invite = { type: 'svrnty-invite-v1' as const, card: signed, meet: own, ...fields };
  const a = await answer();
  Object.assign(a, fields); Object.assign(a.envelope, hash);
  a.signature = await both(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(a.envelope), d) as typeof a.signature;
  const n = await intro();
  Object.assign(n, fields);
  if ('identity_first_hash' in hash) Object.assign(n.envelope.consent, { introduced_first_hash: hash.identity_first_hash });
  n.consent_signature = await both('introduced_first_hash' in n.envelope.consent ? DOMAIN_INTRODUCTION_CONSENT_V2 : DOMAIN_INTRODUCTION_CONSENT, introductionConsentSigningInput(n.envelope.consent), d);
  n.signature = await both(DOMAIN_INTRODUCTION, introductionSigningInput(n.envelope), i);
  return { wrapper, invite, answer: a, intro: n };
}
async function built(document: CarriedFirst) {
  return { wrapper: await buildCardWrapper(card(), d.priv, d.pw, document),
    invite: await buildInvitePackage(card(), own, d.signer, document), answer: await answer(document), intro: await intro(document) };
}
type Formats = Awaited<ReturnType<typeof built>>;
async function results(x: Formats) {
  const a = await classifyImportedCard(x.wrapper);
  const b = await verifyInvitePackage(x.invite, here);
  const c = await verifyMeetAnswer(x.answer, mine());
  const e = await readIntro(x.intro);
  return [a.importClassical ? a.document : null, 'card' in b ? b.card.document : null, 'joiner' in c ? c.joiner.document : null, e?.document ?? null];
}

test('sender-bound damage leaves the person and names the failure', async () => {
  assert.deepEqual(doc, pieces(first, tail));
  const flip = (b: Buffer) => { const copy = Buffer.from(b); copy[copy.length - 1] ^= 1; return copy; };
  for (const [a, b, bad] of [
    [flip(first), tail, 'signature'], [first, flip(tail), 'signature'],
    [first.subarray(1), tail, 'length'], [Buffer.concat([first, Buffer.of(1)]), tail, 'length'],
    [first, tail.subarray(1), 'length'], [first, Buffer.concat([tail, Buffer.of(1)]), 'length'],
  ] as const) {
    assert.deepEqual(await results(await formats(pieces(a, b))), Array(4).fill({ bad }), 'signed damage is local');
  }
});

test('a different subject never supplies its own reconstruction keys', async () => {
  assert.deepEqual(await results(await formats(other)), Array(4).fill({ bad: 'fingerprint' }), 'all four use message keys');
});

test('attachment borders and spellings are authenticated across all formats', async () => {
  const good = await built(doc);
  for (const f of [good, await formats(doc)]) for (const x of await results(f)) assert.ok(x && x !== 'absent' && 'parsed' in x);
  const joined = Buffer.concat([first, tail]);
  const refuse = async (change: (v: Record<string, unknown>) => void, label: string) => {
    const altered = structuredClone(good);
    for (const item of Object.values(altered)) change(item as unknown as Record<string, unknown>);
    assert.deepEqual(await results(altered), [null, null, null, null], label);
  };
  for (const delta of [-1, 1]) {
    const n = first.length + delta;
    await refuse(x => { x.identity_first = b64(joined.subarray(0, n)); x.identity_first_sig = b64(joined.subarray(n)); }, 'moved border');
  }
  for (const k of ['identity_first', 'identity_first_sig'] as const) {
    const s = doc[k], alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const changed = bytes(s);
    changed[42] ^= 1;
    for (const v of [null, '', 7, ' ' + s, s.slice(0, -1), s.replace(/[+/]/, '-'),
      s.slice(0, -2) + alphabet[alphabet.indexOf(s.at(-2)!) + 1] + '=', b64(changed)]) {
      await refuse(x => { x[k] = v; }, 'field ' + k);
    }
    await refuse(x => { delete x[k]; }, 'one attachment missing');
  }
  await refuse(x => { delete x.identity_first; delete x.identity_first_sig; }, 'both attachments missing');
  await refuse(x => { x.identity_first = other.identity_first; x.identity_first_sig = other.identity_first_sig; }, 'other fields');
  assert.deepEqual(await results(await formats(doc, {})), [null, null, null, null], 'fields signed for without a hash');
  for (const h of [null, '', doc.identity_first_hash.toUpperCase()]) {
    // null can't be signed: the canonical form refuses it, so it goes to the reader directly
    if (h === null) assert.deepEqual(readCarriedFirst(h, doc, d.keys), { refused: 'hash' });
    else assert.deepEqual(await results(await formats(doc, { identity_first_hash: h })), [null, null, null, null], 'hash ' + h);
  }
  assert.equal(readCarriedFirst(NO_HASH, {}, d.keys), 'absent');
  for (const hash of [undefined, null, '']) assert.deepEqual(readCarriedFirst(hash, {}, d.keys), { refused: 'encoding' });
  assert.deepEqual(readCarriedFirst(NO_HASH, { identity_first: undefined }, d.keys), { refused: 'encoding' });
});

test('wrapper follows the same paste and kept link classification', async () => {
  const w = await buildCardWrapper(card(), d.priv, d.pw, doc);
  const bare = await signIdentityCard(card(), d.priv, d.pw);
  assert.equal(cardIdentity(w), w.card.identity);
  assert.ok(await verifySignedIdentityCard(bare));
  const expected = await classifyImportedCard(bare);
  for (const kept of [w, JSON.parse(JSON.stringify(w))]) {
    const got = await classifyImportedCard(kept);
    assert.deepEqual({ ...got, document: 'absent' }, expected);
  }
  assert.equal((await classifyImportedCard(w.card)).branch, 1);
  assert.equal((await classifyImportedCard({ ...w, extra: 1 })).branch, 1);
  const stripped = structuredClone(w.card);
  delete stripped.identity.identity_first_hash;
  assert.equal((await classifyImportedCard({ ...stripped, signature: undefined })).branch, 2);
  const link = readFileSync('src/components/JoinerCeremony.tsx', 'utf8');
  assert.match(link, /card: invitePkg \?\? parsed,/, 'keep the wrapper, or the whole package from a meeting, through second classification');
  assert.match(link, /classifyImportedCard\(peer\.card,/);
  assert.match(readFileSync('src/components/ContactManagement.tsx', 'utf8'), /cardIdentity\(card\)/);
});

test('strict detached form, suite and domain', async () => {
  const domain = 'example', input = 'two\nlines';
  const sig = await signDetached(domain, input, d.priv, d.pw);
  const check = (classical: string) => verifyDetached(domain, input, { classical }, d.pub);
  assert.ok(await check(sig.classical));
  assert.equal(await verifyDetached('other', input, sig, d.pub), false, 'domain');
  assert.equal(await verifyDetached(domain, input, sig, d.pub + g.pub), false, 'single key');
  // One line: a line break makes the inline form fail for another reason, and this check would prove nothing.
  const inline = await signWithEnvelope(domain, 'one line', d.priv, d.pw);
  assert.ok(await verifyWithEnvelope(domain, 'one line', inline, d.pub), 'control: the inline signature is good');
  assert.equal(await verifyDetached(domain, 'one line', inline, d.pub), false, 'inline');
  const parsed = await readSignature({ armoredSignature: sig.classical });
  parsed.packets.push(parsed.packets[0]);
  assert.equal(await check(parsed.armor()), false, 'two packets');
  const text = buildSignedBytes(domain, SUITE_CLASSICAL, input);
  const key = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: d.priv }), passphrase: d.pw });
  const textSig = await sign({ message: await createMessage({ text }), signingKeys: key, detached: true });
  assert.equal(await check(textSig), false, 'text signature');
  assert.equal(await check(sig.classical + 'extra'), false, 'trailer');
  assert.equal(await check('extra' + sig.classical), false, 'prefix');
  for (const pq of ['', null, false, undefined]) {
    assert.equal(await verifyDetached(domain, input, { ...sig, pq_signature: pq as string }, d.pub), false, 'pq ' + String(pq));
  }
  const a = await answer();
  const classical = await signDetached(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(a.envelope), d.priv, d.pw);
  assert.ok('refused' in await verifyMeetAnswer({ ...a, signature: classical as typeof a.signature }, mine()), 'required pq');
  const detached = (await buildInvitePackage(card(), own, d.signer)).card;
  assert.equal(await verifySignedIdentityCard(detached), false, 'bare detached');
  assert.equal((await classifyImportedCard(detached)).branch, 3);
});

test('consent version and document survive an introducer signing again', async () => {
  const x = await intro(doc);
  const c = x.envelope.consent;
  const input = introductionConsentSigningInput(c);
  const oldReader = () => verifyWithEnvelope(DOMAIN_INTRODUCTION_CONSENT, input, x.consent_signature, d.pub, bytes(d.sig));
  assert.equal(await oldReader(), false);
  assert.equal(await verifyDetached(DOMAIN_INTRODUCTION_CONSENT, input, x.consent_signature, d.pub, bytes(d.sig)), false, 'old tag');
  assert.ok(await verifyDetached(DOMAIN_INTRODUCTION_CONSENT_V2, input, x.consent_signature, d.pub, bytes(d.sig)));
  const resign = async (y: SignedIntroduction) => {
    y.signature = await signDetached(DOMAIN_INTRODUCTION, introductionSigningInput(y.envelope), i.priv, i.pw, i.s.mldsa87Secret);
    assert.equal(await readIntro(y), null, 'rebuilt introduction');
  };
  const stripped = structuredClone(x);
  delete stripped.identity_first;
  delete stripped.identity_first_sig;
  await resign(stripped);
  const removed = structuredClone(stripped);
  delete removed.envelope.consent.introduced_first_hash;
  await resign(removed);
  for (const y of [x, await intro()]) {
    const domain = y.identity_first ? DOMAIN_INTRODUCTION_CONSENT : DOMAIN_INTRODUCTION_CONSENT_V2;
    y.consent_signature = await signDetached(domain, introductionConsentSigningInput(y.envelope.consent), d.priv, d.pw, d.s.mldsa87Secret);
    assert.equal(await readIntro(y), null);
  }
  await assert.rejects(intro(doc, '界'.repeat(683)));
  assert.ok(!('identity_first_hash' in x.envelope), 'the hash stands in the consent only');
  const long = await intro(doc);
  long.envelope.context = 'x'.repeat(2049);
  await resign(long);
});

test('fixed opened size and exact space suffix', async () => {
  const a = await answer(doc, 2048, true);
  const raw = await sealMeetAnswer(a, meet, async data => data);
  assert.equal(raw.length, 40960, 'one target');
  const open = (data: Uint8Array) => openMeetAnswer(data, deriveMeetingKeys(newMeetingRoot()), async x => x);
  assert.deepEqual(await open(raw), a);
  assert.equal(await open(raw.slice(1)), null);
  assert.equal(await open(Buffer.concat([raw, Buffer.of(32)])), null);
  raw[raw.length - 1] = 10;
  assert.equal(await open(raw), null);
  a.envelope.ts += 'x'.repeat(40961 - size(a));
  assert.equal(size(a), 40961);
  assert.throws(() => sealMeetAnswer(a, meet, async () => assert.fail('sealed')), /too long/);
});

test('letter form is local to the letter and replacement breaks the signature', async () => {
  const a = await answer(doc, 1);
  const body = bodies[2048];
  assert.equal(Buffer.byteLength(body), 7109);
  assert.deepEqual(readFirstMessage({ first_message: body }), { body });
  assert.equal(readFirstMessage({}), 'absent');
  const changed = (fn: (x: ReturnType<typeof JSON.parse>) => void) => {
    const x = JSON.parse(bodies[1]);
    fn(x);
    return JSON.stringify(x);
  };
  for (const [label, first_message] of [
    ['index', changed(x => { x.packet.header.n = 5; })], ['previous', changed(x => { x.packet.header.pn = 1; })],
    ['number', 7], ['long', body + ' '], ['other', '{}'], ['missing', changed(x => { delete x.packet.nonce; })],
  ] as const) {
    const envelope = { ...a.envelope, first_message };
    assert.deepEqual(readFirstMessage(envelope), { refused: 'first-message' }, label);
    const signature = await signDetached(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(envelope), d.priv, d.pw, d.s.mldsa87Secret);
    const result = await verifyMeetAnswer({ ...a, envelope, signature: signature as typeof a.signature }, mine());
    assert.ok('joiner' in result && result.joiner.fingerprint === d.fp);
    assert.deepEqual(result.joiner.firstMessage, { refused: 'first-message' });
  }
  const envelope = { ...a.envelope, first_message: body };
  assert.ok('refused' in await verifyMeetAnswer({ ...a, envelope }, mine()));
  await assert.rejects(answer(undefined, 1));
  bodies[2] = '{}';
  await assert.rejects(answer(doc, 2));
});

test('canonical X coordinates precede either signature check', () => {
  for (let j = 0; j < 50; j++) {
    const keys = Buffer.from(d.keys);
    keys.set(x25519.keygen().publicKey, 32);
    const p = encodeFirst({ rootKeys: root.keys, rootSecret: root.secret, everydayKeys: keys, everydaySecret: d.secret,
      authorityPubs: Buffer.concat([i.keys.subarray(0, 32), i.keys.subarray(-2592)]) });
    assert.ok(p.ok);
  }
  const signBody = (role: string, body: Buffer, person: Person) => {
    const msg = Buffer.concat([framed(Buffer.from('svrnty:identity-first-' + role + ':v1')), body]);
    return Buffer.concat([ed25519.sign(msg, person.secret.sign), ml_dsa87.sign(msg, person.secret.sig)]);
  };
  for (const rootSide of [true, false]) for (const high of [true, false]) {
    const r = Buffer.from(root.keys), k = Buffer.from(d.keys);
    const bad = rootSide ? r : k;
    if (high) bad[63] |= 128;
    else { bad.fill(255, 32, 64); bad[32] = 237; bad[63] = 127; }
    const body = Buffer.concat([Buffer.of(1, 0), r, sha(k), first.subarray(4258, 4290)]);
    const f = Buffer.concat([body, signBody('root', body, root)]);
    const sig = signBody('everyday', body, d);
    const parsed = readFirst(f);
    if (!rootSide) assert.ok(parsed.ok);
    const result = parsed.ok ? readFirstKeys(Buffer.concat([k, sig]), parsed.value) : parsed;
    assert.deepEqual(result, { ok: false, reason: 'keys' }, 'canonical coordinate');
    const fields = pieces(f, sig);
    assert.deepEqual(readCarriedFirst(fields.identity_first_hash, fields, k), { bad: 'keys' });
  }
});

test('finished requests fit with widest name and real seals', async () => {
  const sizes: Record<string, number> = {};
  const original = globalThis.fetch;
  try {
    for (const [kind, pkg] of [['card', await buildCardWrapper(card(), d.priv, d.pw, doc)],
      ['invite', await buildInvitePackage(card(), own, d.signer, doc)], ['plain', await buildInvitePackage(card(), own, d.signer)]] as const) {
      globalThis.fetch = async (_url, init) => {
        sizes[kind] = Buffer.byteLength(String(init?.body));
        return Response.json({ code: mine().code, expiresAt: here.now });
      };
      await createRelay(JSON.stringify(pkg), { keep: true });
    }
  } finally {
    globalThis.fetch = original;
  }
  const lengths = new Set<number>();
  for (const document of [undefined, doc]) for (const n of document ? [0, 1, 2048] : [0]) {
    for (const carried of [true, false]) for (const display of ['', name]) {
      const a = await answer(document, n, carried, display);
      const pkg = await sealMeetAnswer(a, meet, sealToMailbox);
      lengths.add(size({ mailbox_id: meet.box, blob: JSON.stringify(pkg) }));
    }
  }
  assert.equal(lengths.size, 1);
  sizes.answer = [...lengths][0];
  const x = await intro(doc, 'x'.repeat(2048));
  assert.ok(await readIntro(x));
  sizes.introduction = size({ mailbox_id: deriveMailboxId(g.fp), blob: await encryptIntroductionTo(x, g.pub, g.kem) });
  console.log('Request bytes', JSON.stringify(sizes));
  assert.equal(Object.keys(sizes).length, 5);
  for (const n of Object.values(sizes)) assert.ok(n <= 60000);
});

test('a builder signs nothing around a document that is not good for its own keys', async () => {
  const damaged = Buffer.from(first); damaged[damaged.length - 1] ^= 1;
  for (const [label, x] of [['of somebody else', other], ['damaged', pieces(damaged, tail)], ['with another hash', { ...doc, identity_first_hash: other.identity_first_hash }]] as const) {
    await assert.rejects(buildCardWrapper(card(), d.priv, d.pw, x), /document/, 'card ' + label);
    await assert.rejects(buildInvitePackage(card(), own, d.signer, x), /document/, 'invite ' + label);
    await assert.rejects(answer(x), /document/, 'answer ' + label);
    await assert.rejects(intro(x), /document/, 'introduction ' + label);
  }
});

test('an invite says why it was refused, and the card comes first', async () => {
  const good = await buildInvitePackage(card(), own, d.signer, doc);
  const why = async (x: typeof good, at = here) => { const v = await verifyInvitePackage(x, at); return 'refused' in v ? v.refused : 'ok'; };
  assert.equal(await why(good), 'ok');
  assert.equal(await why(good, { ...here, relayOrigin: 'https://other.example' }), 'other-server');
  assert.equal(await why(good, { ...here, now: own.expires }), 'expired');
  assert.equal(await why({ ...good, meet }), 'not-the-giver');
  assert.equal(await why({ ...good, meet: { ...own, expires: own.expires + 1 } }), 'bad-signature');
  const broken = structuredClone(good); broken.card.identity.display_name = 'Eve';
  assert.equal(await why(broken, { ...here, now: own.expires }), 'bad-card');
});

test('a sender whose clock runs ahead is read in all four formats', async () => {
  const RealDate = Date, now = Date.now(), ts = new Date(now).toISOString();
  /** Builds with a clock that is off by ms. The reader runs on the true one. */
  const ahead = async <T>(ms: number, build: () => Promise<T>): Promise<T> => {
    globalThis.Date = class extends RealDate {
      constructor(...x: []) { super(...(x.length ? x : [RealDate.now() + ms]) as []); }
      static now() { return RealDate.now() + ms; }
    } as DateConstructor;
    try { return await build(); } finally { globalThis.Date = RealDate; }
  };
  for (const ms of [0, 5000, 86400000]) {
    const x = await ahead(ms, async () => {
      const block = await buildMeetBlock({ giverFingerprint: d.fp, keys: deriveMeetingKeys(newMeetingRoot()), relayOrigin, expires: now + 3600000 }, d.signer);
      // The introduction's own signed time is the true one here, so only the signature's time is off.
      return { ...await built(doc), invite: await buildInvitePackage(card(), block, d.signer, doc), intro: await intro(doc, '', ts) };
    });
    const made = (await readSignature({ armoredSignature: x.wrapper.card.signature! })).packets[0].created!;
    assert.ok(Math.abs(made.getTime() - now - ms) < 120000, 'the signature carries the shifted time');
    for (const r of await results(x)) assert.ok(r && r !== 'absent' && 'parsed' in r, `${ms} ms ahead`);
  }
  // An introduction whose signed time is a day ahead is still refused, by its own rule.
  assert.equal(await readIntro(await intro(doc, '', new Date(now + 86400000).toISOString())), null);
});

test('a signature written by an earlier version still reads', async () => {
  // Frozen bytes. The reader compares the armor letter by letter, so a new version of the library that writes it differently must turn this red, not cut two apps off from each other.
  const key = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nxjMEazDEuRYJKwYBBAHaRw8BAQdAemQPBe0f+AX3OlXGM7fRQQkhMgovH1PI\nBhX1s5S+MBLNBnZlY3RvcsLAEwQTFgoAhQWCazDEuQMLCQcJkMAYTPz1P8Nv\nRRQAAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmfA4SpsDFrD\n/TU8YzIjQfl4GID1qkDSOaxYzYKKosHvxgUVCggODAQWAAIBAhkBApsDAh4B\nFiEEeqVZYktKUGfzX1z+wBhM/PU/w28AAAJpAP9/Vh7PVJpyFtCc35YZgWNg\nqrR3WfnJInlWBv5SznVJmgEAmswgs1+VLXTeKDFtsve04sxvqL3/ZxBKZeaR\nlFQxZAnOOARrMMS5EgorBgEEAZdVAQUBAQdAk9RRD/Klmz8Yyo7AUeqfUnCi\ncUuY8LnP/AbZx/KA+mUDAQgHwr4EGBYKAHAFgmswxLkJkMAYTPz1P8NvRRQA\nAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmd0eOpsgQCt3VZ4\nCMBdFLuHeLPCQuAroDnWWZLQjGaoUAKbDBYhBHqlWWJLSlBn819c/sAYTPz1\nP8NvAADXyQD6A1b42nbSfJnG887CQVIkqxuDxT/MjWhgf8aDimIV9jQBALCW\n8sjC3kluFHplAfFqq7cAWQpgFqK479LY5z54efAM\n=h+om\n-----END PGP PUBLIC KEY BLOCK-----\n";
  const classical = "-----BEGIN PGP SIGNATURE-----\n\nwrsEABYKAG0FgmswxLkJkMAYTPz1P8NvRRQAAAAAABwAIHNhbHRAbm90YXRp\nb25zLm9wZW5wZ3Bqcy5vcmfL/LiaiebOOGiSuBB5b/9GHFVz/hSOj4WAVgqo\nuvHLhhYhBHqlWWJLSlBn819c/sAYTPz1P8NvAACIYQD7BaYGuxwX69MpIVYh\nelOa5DZLoQgCoVBj11yt6Kk3F58A/iQZvKDSdaNmJI0+7ex+5+wGCVNdgVoN\n05cb3nVhjjcF\n=D/vQ\n-----END PGP SIGNATURE-----\n";
  assert.ok(await verifyDetached('example', 'one line', { classical }, key));
  assert.equal(await verifyDetached('example', 'one lime', { classical }, key), false);
});

test('nobody sends a document yet', () => {
  const callers: string[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = dir + '/' + e.name;
      if (e.isDirectory()) walk(p);
      else if (/\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) && /\b(carryFirst|buildCardWrapper|buildInvitePackage|buildMeetAnswer|firstMessage:)/.test(readFileSync(p, 'utf8'))) callers.push(p);
    }
  };
  walk('src');
  assert.deepEqual(callers.sort(), ['src/lib/identity/identity-card-sign.ts', 'src/lib/identity/identity-document-carry.ts', 'src/lib/invite/meeting-answer.ts', 'src/lib/invite/meeting.ts', 'src/lib/sync/send-meet-answer.ts']);
  // The joiner's answer from a meeting builds one, but hands no document and no first message along.
  assert.doesNotMatch(readFileSync('src/lib/sync/send-meet-answer.ts', 'utf8'), /\bdocument\b|identity_first|firstMessage/);
});
