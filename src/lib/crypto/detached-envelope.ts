import { createMessage, decryptKey, enums, readKeys, readPrivateKey, readSignature, sign, verify } from 'openpgp';
import { buildSignedBytes, SUITE_CLASSICAL, SUITE_HYBRID, type EnvelopeSignature } from './sign-envelope';
import { base64ToUint8, sign as pqSign, uint8ToBase64, verify as pqVerify } from './pq';
import type { UnlockCycle } from './unlock-cycle';

function payload(domain: string, input: string, hybrid: boolean) {
  return new TextEncoder().encode(buildSignedBytes(domain, hybrid ? SUITE_HYBRID : SUITE_CLASSICAL, input));
}

export async function signDetached(
  domain: string, input: string, armoredKey: string, passphrase: string,
  pqSecret?: Uint8Array, cycle?: UnlockCycle,
): Promise<EnvelopeSignature> {
  const binary = payload(domain, input, !!pqSecret);
  const signingKeys = cycle && !pqSecret ? await cycle.key()
    : await decryptKey({ privateKey: await readPrivateKey({ armoredKey }), passphrase });
  const classical = await sign({ message: await createMessage({ binary }), signingKeys, detached: true });
  return pqSecret ? { classical, pq_signature: uint8ToBase64(pqSign(binary, pqSecret)) } : { classical };
}

export async function verifyDetached(
  domain: string, input: string, sig: EnvelopeSignature, armoredKeys: string, pqPublic?: Uint8Array,
): Promise<boolean> {
  try {
    const { classical, pq_signature: pq } = sig;
    if ('pq_signature' in sig && (typeof pq !== 'string' || !pq)) return false;
    if (typeof classical !== 'string' || !classical.startsWith('-----BEGIN PGP SIGNATURE-----')) return false;
    const signature = await readSignature({ armoredSignature: classical });
    // Re-armor the parsed packets so ignored prefixes, trailers and stray packets cannot disappear.
    if (signature.armor() !== classical) return false;
    if (signature.packets.length !== 1 || signature.packets[0].signatureType !== enums.signature.binary) return false;
    if (armoredKeys.split('-----BEGIN PGP PUBLIC KEY BLOCK-----').length !== 2) return false;
    const keys = await readKeys({ armoredKeys });
    if (keys.length !== 1 || keys[0].isPrivate()) return false;
    const binary = payload(domain, input, !!pq);
    // date null: the signature's own time is not held against the reader's clock, or a sender whose clock runs seconds ahead would be refused.
    // What must not be too old or too new says so in its signed text (`expires`, `ts`).
    const result = await verify({ message: await createMessage({ binary }), signature, verificationKeys: keys[0], date: null });
    if (result.signatures.length !== 1 || !await result.signatures[0].verified) return false;
    return !pq || (!!pqPublic && pqVerify(binary, base64ToUint8(pq), pqPublic));
  } catch {
    return false;
  }
}
