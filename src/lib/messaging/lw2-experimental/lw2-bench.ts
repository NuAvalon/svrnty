// src/lib/messaging/lw2-experimental/lw2-bench.ts
// Byte + CPU benchmark: LW2 frames vs the legacy v0 note envelope shape.
// Run: npx tsx src/lib/messaging/lw2-experimental/lw2-bench.ts
// Honesty: legacy sizes are MEASURED on a faithful v0 shape (JSON note packet
// carrying full card + repeated kemPk/kemCt, double-b64) — the same shape the
// spec audited at 14-16KB/note on dev @0e92a3ce.

import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) (globalThis as { crypto?: unknown }).crypto = webcrypto;
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes as nobleRand } from '@noble/hashes/utils.js';
import { Lw2Session, pocCrypto } from './lw2-session';
import { encodeFrame, Lw2Type } from './lw2-frame';
import { uint8ToBase64 } from '@/lib/crypto/pq';

const SECRET = sha256(new TextEncoder().encode('lw2-bench-secret'));
const PT = new TextEncoder().encode('meet at the usual place tomorrow at noon');

function makeCardMaterial() {
  const signPk = nobleRand(32), encPk = nobleRand(32), kemPk = nobleRand(1568), sigPk = nobleRand(2592);
  const fromFp = sha256(concatBytes(signPk, encPk, kemPk, sigPk));
  return { fromFp, signPk, encPk, kemPk, sigPk, cardSig: { ed25519: nobleRand(64), mldsa: nobleRand(4627) } };
}

// Faithful legacy v0 wire shape (see spec §1 audit): full card b64'd every
// note + kemPk/kemCt repeated on same-dir ratchet steps + armored seal wrapper.
function legacyNoteBytes(card: ReturnType<typeof makeCardMaterial>): number {
  const packet = {
    v: 0, type: 'note',
    from_fingerprint: uint8ToBase64(card.fromFp),
    card: {
      sign_pk: uint8ToBase64(card.signPk),
      enc_pk: uint8ToBase64(card.encPk),
      kem_pk: uint8ToBase64(card.kemPk),
      sig_pk: uint8ToBase64(card.sigPk),
      card_sig: { ed25519: uint8ToBase64(card.cardSig.ed25519), mldsa: uint8ToBase64(card.cardSig.mldsa) },
    },
    ratchet_header: { kemPk: uint8ToBase64(nobleRand(1568)), kemCt: uint8ToBase64(nobleRand(1568)), dh: uint8ToBase64(nobleRand(32)), pn: 0, n: 1 },
    nonce: uint8ToBase64(nobleRand(12)),
    ct: uint8ToBase64(PT),
  };
  const sealed = { armored: uint8ToBase64(new TextEncoder().encode(JSON.stringify(packet))) };
  return new TextEncoder().encode(JSON.stringify(sealed)).length; // double-b64 POST body
}

function cardFrameBytes(card: ReturnType<typeof makeCardMaterial>): Uint8Array {
  return encodeFrame({
    v: 2, t: Lw2Type.CTRL_CARD,
    fields: { 10: card.fromFp, 11: card.signPk, 12: card.encPk, 13: card.kemPk, 14: card.sigPk,
              15: { ed25519: card.cardSig.ed25519, mldsa: card.cardSig.mldsa } },
  });
}

async function main() {
  const cardA = makeCardMaterial(), cardB = makeCardMaterial();
  const lowIsA = Buffer.compare(Buffer.from(cardA.fromFp), Buffer.from(cardB.fromFp)) < 0;
  const [lowCard, respCard] = lowIsA ? [cardA, cardB] : [cardB, cardA];
  const low = new Lw2Session(lowCard.fromFp, pocCrypto(SECRET), {}, lowCard);
  const resp = new Lw2Session(respCard.fromFp, pocCrypto(SECRET), {}, respCard);
  const lowCardFrame = cardFrameBytes(lowCard);
  const respCardFrame = cardFrameBytes(respCard);
  const r1 = await low.ingress(respCardFrame, Date.now());
  await resp.ingress(lowCardFrame, Date.now());
  const ef = (r1 as { maybeEpoch: Uint8Array }).maybeEpoch!;
  const acc = await resp.ingress(ef, Date.now());
  await low.ingress((acc as { ack: Uint8Array }).ack, Date.now());

  const legacy = legacyNoteBytes(cardB);

  // -- byte measurements --
  const data0 = await low.encodeData(PT, Date.now());
  console.log('=== BYTES ===');
  console.log(`legacy v0 note (card+KEM repeat, double-b64): ${legacy} B`);
  console.log(`LW2 CTRL-CARD:    ${lowCardFrame.length} B`);
  console.log(`LW2 CTRL-EPOCH:   ${ef.length} B`);
  console.log(`LW2 DATA @${PT.length}B pt: ${data0.length} B  (overhead ${data0.length - PT.length} B)`);
  const loraSafe = 200;
  console.log(`LoRa 200B-safe max text: ~${loraSafe - (data0.length - PT.length)} B`);
  console.log(`steady-state ratio vs legacy: ${(legacy / data0.length).toFixed(0)}x smaller`);

  // -- CPU measurements --
  const N = 200;
  let t0 = performance.now();
  for (let i = 0; i < N; i++) await low.encodeData(PT, Date.now());
  const encMs = (performance.now() - t0) / N;
  t0 = performance.now();
  for (let i = 0; i < N; i++) encodeFrame({ v: 2, t: Lw2Type.DATA, fields: { 10: nobleRand(8), 11: i, 12: nobleRand(12), 13: nobleRand(64) } });
  const cborMs = (performance.now() - t0) / N;
  t0 = performance.now();
  for (let i = 0; i < N; i++) JSON.stringify({ packet: uint8ToBase64(nobleRand(14000)) });
  const jsonMs = (performance.now() - t0) / N;
  console.log('=== CPU (avg/op over ' + N + ' ops) ===');
  console.log(`LW2 encodeData (CBOR+AEAD): ${encMs.toFixed(3)} ms`);
  console.log(`LW2 frame encode only:      ${cborMs.toFixed(3)} ms`);
  console.log(`legacy JSON+b64 serialize:  ${jsonMs.toFixed(3)} ms`);
}

main();
