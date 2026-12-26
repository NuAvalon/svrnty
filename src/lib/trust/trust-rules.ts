/**
 * Trust for one contact. Start at g = 0 with all other fields null.
 * A share is a standing tap. An unchecked tap is refused and returns
 * unchanged state, send false and bond 'none'. A pause keeps litWith,
 * the peer share and restore number last used to light this tap.
 *
 * Back up everything except got. Only this device keeps that field.
 * The caller supplies fresh bytes and delivers opened fields once, in order.
 * tap and restored keep a copy of those bytes, so the caller may wipe its own.
 * fitsAt checks the incoming field on receive and got on a tap or key check.
 * Only check a half while a tap stands. Send a letter when send is true.
 *
 * Never back up the bond key. After a restore the light can come back with
 * the same litWith and bond 'none'. Whenever isLit holds and the caller has
 * no key, derive it from share, litWith.share and g without waiting for 'new'.
 */
import { ctEqual } from '../crypto/ct-equal';
import type { readTrustField } from './trust-half';

type Field = ReturnType<typeof readTrustField>;
type Peer = Pick<Field, 'share' | 'own'>;
type FitsAt = (g: number) => boolean;

export type TrustState = {
  g: number;
  share: Uint8Array | null;
  litWith: Peer | null;
  mine: Uint8Array | null;
  theirs: Uint8Array | null;
  got: Field | null;
};

export type TrustResult = { state: TrustState; send: boolean; bond: 'none' | 'new' | 'end' };

const MAX_G = 0xffffffff;
const ZERO_SHARE = new Uint8Array(32);
const ZERO_NUMBER = new Uint8Array(16);

function requireShape(value: object, keys: string[]): void {
  if (!value || typeof value !== 'object' || Reflect.ownKeys(value).length !== keys.length ||
      !keys.every(key => Object.hasOwn(value, key))) throw new TypeError('Invalid Trust data');
}

function checkG(g: number): void {
  if (!Number.isInteger(g) || g < 0 || g > MAX_G) throw new RangeError('Invalid break number');
}

function checkShare(share: Uint8Array): void {
  if (!(share instanceof Uint8Array) || share.length !== 32 || ctEqual(share, ZERO_SHARE)) {
    throw new TypeError('Invalid Trust share');
  }
}

function checkNumber(value: Uint8Array): void {
  if (!(value instanceof Uint8Array) || value.length !== 16 || ctEqual(value, ZERO_NUMBER)) {
    throw new TypeError('Invalid restore number');
  }
}

function checkField(field: Field): void {
  requireShape(field, ['g', 'share', 'half', 'own', 'echo']);
  checkG(field.g);
  checkShare(field.share);
  if (!(field.half instanceof Uint8Array) || field.half.length !== 32) throw new TypeError('Invalid Trust half');
  if (field.own !== null) checkNumber(field.own);
  if (field.echo !== null) checkNumber(field.echo);
}

function checkState(state: TrustState): void {
  requireShape(state, ['g', 'share', 'litWith', 'mine', 'theirs', 'got']);
  checkG(state.g);
  if (state.share !== null) checkShare(state.share);
  if (state.litWith !== null) {
    if (!state.share) throw new TypeError('Missing standing tap');
    requireShape(state.litWith, ['share', 'own']);
    checkShare(state.litWith.share);
    if (state.litWith.own !== null) checkNumber(state.litWith.own);
  }
  if (state.mine !== null) checkNumber(state.mine);
  if (state.theirs !== null) checkNumber(state.theirs);
  if (state.got !== null) checkField(state.got);
}

function same(a: Uint8Array | null, b: Uint8Array | null): boolean {
  return a === b || (a !== null && b !== null && ctEqual(a, b));
}

// Only a changed peer app could drive g to the limit in practice. At the
// limit a break still clears the tap and light. Only this pair is affected.
function next(g: number): number {
  return Math.min(MAX_G, g + 1);
}

export function isLit(state: TrustState, fits: boolean, checked: boolean): boolean {
  checkState(state);
  const { share, got, g, mine } = state;
  return share !== null && checked && got !== null && got.g === g && fits &&
    (mine === null || same(mine, got.echo));
}

function settle(state: TrustState, fits: boolean, checked: boolean, send: boolean): TrustResult {
  const { got, litWith } = state;
  if (got && isLit(state, fits, checked) &&
      (!litWith || !same(litWith.share, got.share) || !same(litWith.own, got.own))) {
    const peer = { share: got.share, own: got.own };
    return { state: { ...state, litWith: peer }, send, bond: 'new' };
  }
  return { state, send, bond: 'none' };
}

export function tap(state: TrustState, freshShare: Uint8Array, fitsAt: FitsAt, checked: boolean): TrustResult {
  checkState(state);
  checkShare(freshShare);
  if (!checked || state.share) return { state, send: false, bond: 'none' };
  return settle({ ...state, share: new Uint8Array(freshShare) }, !!state.got && fitsAt(state.g), checked, true);
}

function clearTap(state: TrustState, g: number, send: boolean): TrustResult {
  return { state: { ...state, g, share: null, litWith: null }, send, bond: state.litWith ? 'end' : 'none' };
}

export function takeBack(state: TrustState): TrustResult {
  checkState(state);
  if (!state.share) return { state, send: false, bond: 'none' };
  return clearTap(state, state.litWith ? next(state.g) : state.g, true);
}

export function checkedChanged(state: TrustState, fitsAt: FitsAt, checked: boolean): TrustResult {
  checkState(state);
  return settle(state, !!state.share && !!state.got && fitsAt(state.g), checked, true);
}

export function cut(state: TrustState): TrustResult {
  checkState(state);
  return clearTap({ ...state, got: null }, state.g, false);
}

export function restored(state: TrustState, freshNumber: Uint8Array): TrustResult {
  checkState(state);
  checkNumber(freshNumber);
  return { state: { ...state, mine: new Uint8Array(freshNumber), got: null }, send: true, bond: 'none' };
}

export function receive(state: TrustState, field: Field, fitsAt: FitsAt, checked: boolean): TrustResult {
  checkState(state);
  checkField(field);
  // Only a changed number needs an answer, so echoing it cannot start a loop.
  const send = !same(state.theirs, field.own);
  const current = send ? { ...state, theirs: field.own } : state;
  // Ignore even a break until the peer answers this restore. Their next
  // letter will carry both their break number and the echo.
  if (current.mine && !same(current.mine, field.echo)) return { state: current, send, bond: 'none' };

  let updated = current;
  if (field.g > current.g) {
    const g = field.g - current.g > 65_536 ? next(current.g) : field.g;
    updated = { ...current, g, share: null, litWith: null };
  }

  const fits = updated.share !== null && fitsAt(updated.g);
  const previous = updated.litWith;
  const broken = field.g === updated.g && updated.share !== null && previous !== null && fits &&
    !same(previous.share, field.share) && same(previous.own, field.own);
  if (broken) updated = { ...updated, g: next(updated.g), share: null, litWith: null };

  const result = settle({ ...updated, got: field }, fits, checked, send || broken);
  return current.litWith && !updated.litWith ? { ...result, bond: 'end' } : result;
}
