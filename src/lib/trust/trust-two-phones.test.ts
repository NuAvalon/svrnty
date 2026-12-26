/** trust-half.ts and trust-rules.ts together: two phones, real halves, letters delivered in order. */
import assert from 'node:assert/strict';
import test from 'node:test';
import { bytesToHex, randomBytes } from '@noble/hashes/utils.js';
import { makeTrustField, newRestoreNumber, newTrustShare, readTrustField, trustBondKey, trustHalfFits } from './trust-half';
import { isLit, receive, restored, takeBack, tap, type TrustResult, type TrustState } from './trust-rules';

class Phone {
  state: TrustState = { g: 0, share: null, litWith: null, mine: null, theirs: null, got: null };
  box: Uint8Array[] = [];
  peer!: Phone;

  constructor(readonly fp: string, readonly K: Uint8Array) {}

  private pair() {
    return { K: this.K, myFp: this.fp, peerFp: this.peer.fp };
  }

  private fitsAt(field: TrustState['got']) {
    return (g: number) => field !== null && trustHalfFits({ ...this.pair(), g, field });
  }

  letter(): Uint8Array {
    const { g, share, mine, theirs } = this.state;
    return makeTrustField({ ...this.pair(), g, share, fits: share !== null, own: mine, echo: theirs });
  }

  lit(): boolean {
    return isLit(this.state, this.state.share !== null && this.fitsAt(this.state.got)(this.state.g), true);
  }

  key(): string {
    const { g, share, litWith } = this.state;
    assert.ok(this.lit() && share && litWith);
    return bytesToHex(trustBondKey({ ...this.pair(), g, myShare: share, peerShare: litWith.share }));
  }

  apply(result: TrustResult): void {
    this.state = result.state;
    if (result.send) this.peer.box.push(this.letter());
  }

  tap() { this.apply(tap(this.state, newTrustShare(), this.fitsAt(this.state.got), true)); }
  takeBack() { this.apply(takeBack(this.state)); }
  restore(saved: TrustState) { this.apply(restored({ ...saved, got: null }, newRestoreNumber())); }

  take(bytes: Uint8Array): void {
    const field = readTrustField(bytes);
    this.apply(receive(this.state, field, this.fitsAt(field), true));
  }
}

function twoPhones(): [Phone, Phone] {
  const K = randomBytes(32);
  const [a, b] = [0, 1].map(() => new Phone(bytesToHex(randomBytes(32)), K));
  a.peer = b;
  b.peer = a;
  return [a, b];
}

function deliverAll(a: Phone, b: Phone): void {
  for (let round = 0; round < 20; round++) {
    if (!a.box.length && !b.box.length) return;
    for (const phone of [a, b]) for (const bytes of phone.box.splice(0)) phone.take(bytes);
  }
  assert.fail('the letters never stop');
}

function litPair(): [Phone, Phone] {
  const [a, b] = twoPhones();
  a.tap();
  b.tap();
  deliverAll(a, b);
  assert.ok(a.lit() && b.lit());
  return [a, b];
}

test('both tap at the same moment: lit on both, with the same bond key', () => {
  const [a, b] = litPair();
  assert.equal(a.key(), b.key());
});

test('one tap alone lights nothing on either phone', () => {
  const [a, b] = twoPhones();
  a.tap();
  deliverAll(a, b);
  assert.equal(a.lit() || b.lit(), false);
});

test('my own letter sent back to me never lights me and never breaks a bond', () => {
  const [a, b] = twoPhones();
  a.tap();
  a.take(b.box[0]);
  assert.equal(a.lit(), false);

  const [c, d] = litPair();
  const { g, share } = c.state;
  c.take(c.letter());
  assert.equal(c.lit(), false);
  assert.deepEqual([c.state.g, c.state.share], [g, share]);
  c.take(d.letter());
  assert.equal(c.key(), d.key());
});

test('after a restore an old letter stays dark, and the answer brings back the same key', () => {
  const [a, b] = litPair();
  const old = b.letter();
  const key = a.key();
  a.restore(a.state);
  a.take(old);
  assert.equal(a.lit(), false);
  deliverAll(a, b);
  assert.deepEqual([a.key(), b.key()], [key, key]);
});

test('both restore at once and light again', () => {
  const [a, b] = litPair();
  a.restore(a.state);
  b.restore(b.state);
  deliverAll(a, b);
  assert.equal(a.key(), b.key());
});

test('a backup from before a break does not bring the bond back', () => {
  const [a, b] = litPair();
  const saved = a.state;
  a.takeBack();
  deliverAll(a, b);
  assert.equal(b.state.share, null);
  a.restore(saved);
  deliverAll(a, b);
  assert.equal(a.lit() || b.lit(), false);
  assert.equal(a.state.share, null);
});
