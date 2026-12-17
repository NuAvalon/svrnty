// mesh-alias.test.ts — conformance vectors for spec r5 §7, implementable subset.
// r1-corotation/r2-replay-silence are RF-layer tests (hardware harness); what
// can be proven here at the derivation layer IS proven here.
import { describe, it, expect } from 'vitest';
import {
  chainBoot, chainStep, chainTo, deriveMeshAlias, hdrMacKey, frameMac,
  rootCommitment, newEpochRoot, windowOf,
} from './mesh-alias';

const fp32 = (n: number) => Buffer.alloc(32, n);

describe('mesh-alias spec r5 conformance', () => {
  it('deterministic derivation — same root+fp+window, same alias', () => {
    const root = newEpochRoot();
    const c = chainBoot(root, 1000);
    expect(deriveMeshAlias(c.key, fp32(1), 1000)).toEqual(deriveMeshAlias(c.key, fp32(1), 1000));
  });

  it('aliases are 8 bytes and distinct per member', () => {
    const c = chainBoot(newEpochRoot(), 1000);
    const a = deriveMeshAlias(c.key, fp32(1), 1000);
    const b = deriveMeshAlias(c.key, fp32(2), 1000);
    expect(a.length).toBe(8);
    expect(a.equals(b)).toBe(false);
  });

  it('rotation: alias differs across windows for same member', () => {
    const boot = chainBoot(newEpochRoot(), 1000);
    const c1 = chainTo(boot, 1001);
    const c2 = chainTo(boot, 1002);
    const a1 = deriveMeshAlias(c1.key, fp32(1), 1001);
    const a2 = deriveMeshAlias(c2.key, fp32(1), 1002);
    expect(a1.equals(a2)).toBe(false);
  });

  it('outsider-unlink (positive control): holder of chain links windows, non-holder cannot compute', () => {
    const root = newEpochRoot();
    const boot = chainBoot(root, 1000);
    const fp = fp32(7);
    // positive control: with chain positions the same member's aliases are computable per window
    const windows = [1000, 1001, 1002, 1003];
    const aliases = windows.map(w => deriveMeshAlias(chainTo(boot, w).key, fp, w).toString('hex'));
    expect(new Set(aliases).size).toBe(4); // all distinct
    // negative leg: a random wrong chain derives NOTHING matching
    const wrong = chainBoot(newEpochRoot(), 1000);
    const wrongAliases = windows.map(w => deriveMeshAlias(chainTo(wrong, w).key, fp, w).toString('hex'));
    expect(wrongAliases.some(a => aliases.includes(a))).toBe(false);
  });

  it('r3-no-backward-derivation: chain position at w cannot reproduce past aliases', () => {
    const root = newEpochRoot();
    const boot = chainBoot(root, 1000);
    const fp = fp32(3);
    const pastAlias = deriveMeshAlias(boot.key, fp, 1000);
    // device at window 1003 holds only chainTo(boot,1003).key — everything derivable forward
    const atW3 = chainTo(boot, 1003);
    // there is no API to step backward; verify the one-way property structurally:
    expect(() => chainTo(atW3, 1000)).toThrow(/backward/);
    // and forward-derived keys never reproduce the past alias for past windows:
    // (they reproduce only their own window's alias — checked here as inequality)
    const fwdAliasAt1003 = deriveMeshAlias(atW3.key, fp, 1000); // wrong window, wrong key
    expect(fwdAliasAt1003.equals(pastAlias)).toBe(false);
  });

  it('offline catch-up: stepping forward N windows is exact', () => {
    const root = newEpochRoot();
    const boot = chainBoot(root, 1000);
    const stepped = chainTo(boot, 1100);
    let manual = boot;
    for (let i = 0; i < 100; i++) manual = chainStep(manual);
    expect(stepped.key.equals(manual.key)).toBe(true);
    expect(stepped.window).toBe(1100);
  });

  it('independent roots: same fp, two epochs — nothing correlates', () => {
    const fp = fp32(9);
    const e1 = chainBoot(newEpochRoot(), 1000);
    const e2 = chainBoot(newEpochRoot(), 1000);
    expect(deriveMeshAlias(e1.key, fp, 1000).equals(deriveMeshAlias(e2.key, fp, 1000))).toBe(false);
  });

  it('root commitment: sha256 over label+root, verifiable, reveals nothing', () => {
    const root = newEpochRoot();
    const c1 = rootCommitment(root);
    expect(c1.length).toBe(32);
    expect(rootCommitment(root).equals(c1)).toBe(true);
    expect(rootCommitment(newEpochRoot()).equals(c1)).toBe(false);
  });

  it('hdr mac key is domain-separated from alias derivation', () => {
    const c = chainBoot(newEpochRoot(), 1000);
    const fp = fp32(5);
    const aliasKeyMaterial = deriveMeshAlias(c.key, fp, 1000);
    const mac = frameMac(c.key, Buffer.from('invariant-frame-bytes'));
    expect(mac.length).toBe(8);
    expect(mac.equals(aliasKeyMaterial)).toBe(false);
    // deterministic
    expect(frameMac(c.key, Buffer.from('invariant-frame-bytes')).equals(mac)).toBe(true);
    // body-sensitive (finding J): different body, different mac
    expect(frameMac(c.key, Buffer.from('other-bytes')).equals(mac)).toBe(false);
  });

  it('windowOf: floor division, 900s default', () => {
    expect(windowOf(0)).toBe(0);
    expect(windowOf(899)).toBe(0);
    expect(windowOf(900)).toBe(1);
    expect(windowOf(1799)).toBe(1);
    expect(windowOf(1800)).toBe(2);
  });
});
