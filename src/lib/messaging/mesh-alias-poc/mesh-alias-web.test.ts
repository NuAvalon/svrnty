// mesh-alias-web.test.ts — byte-for-byte parity between the Node reference
// implementation and the WebView-safe @noble/hashes implementation.
import { describe, it, expect } from 'vitest';
import {
  chainBoot as refBoot,
  chainStep as refStep,
  chainTo as refTo,
  deriveMeshAlias as refAlias,
  hdrMacKey as refHdrMacKey,
  frameMac as refFrameMac,
  rootCommitment as refRootCommitment,
} from './mesh-alias';
import {
  chainBoot,
  chainStep,
  chainTo,
  deriveMeshAlias,
  hdrMacKey,
  frameMac,
  rootCommitment,
  bytesToHex,
  hexToBytes,
} from './mesh-alias-web';

const rootBuf = Buffer.from('00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', 'hex');
const root = new Uint8Array(rootBuf);
const fpBuf = Buffer.from('ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100', 'hex');
const fp = new Uint8Array(fpBuf);
const invariantBuf = Buffer.from('frame-invariant-bytes-for-parity', 'utf8');
const invariant = new Uint8Array(invariantBuf);

function eq(webBytes: Uint8Array, refBytes: Buffer) {
  expect(bytesToHex(webBytes)).toBe(refBytes.toString('hex'));
}

describe('mesh-alias-web parity with spec-r5 reference', () => {
  it('chainBoot / chainStep / chainTo match byte-for-byte for w0 0..5', () => {
    for (let w0 = 0; w0 <= 5; w0++) {
      const rb = refBoot(rootBuf, w0);
      const wb = chainBoot(root, w0);
      expect(wb.window).toBe(rb.window);
      eq(wb.key, rb.key);

      const rs = refStep(rb);
      const ws = chainStep(wb);
      expect(ws.window).toBe(rs.window);
      eq(ws.key, rs.key);

      const rt = refTo(rb, w0 + 7);
      const wt = chainTo(wb, w0 + 7);
      expect(wt.window).toBe(rt.window);
      eq(wt.key, rt.key);
    }
  });

  it('deriveMeshAlias / hdrMacKey / frameMac / rootCommitment match byte-for-byte', () => {
    for (let w0 = 0; w0 <= 5; w0++) {
      const rb = refBoot(rootBuf, w0);
      const wb = chainBoot(root, w0);
      eq(deriveMeshAlias(wb.key, fp, w0), refAlias(rb.key, fpBuf, w0) as Buffer);
      eq(hdrMacKey(wb.key), refHdrMacKey(rb.key));
      eq(frameMac(wb.key, invariant), refFrameMac(rb.key, invariantBuf));
    }
    eq(rootCommitment(root), refRootCommitment(rootBuf));
  });

  it('hex helpers round-trip lowercase hex', () => {
    const hex = bytesToHex(root);
    expect(hex).toBe(rootBuf.toString('hex'));
    expect(bytesToHex(hexToBytes(hex))).toBe(hex);
  });
});
