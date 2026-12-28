// src/lib/invite/mint-invite.ts
// Make an invite, change its cap, take it back: the ORDER of the steps. Pure and dark: storage, network and clock come in as ports, nothing imports it yet.
//
// The secret of an invite (its meeting root) is stored, sealed, BEFORE the link goes up, and the link is shown only after the code is stored with it.
// So a link somebody holds always has a mailbox this device can read, and a step that fails shows no link.

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import type { SignedIdentityCard } from '@/lib/identity/identity-card-sign';
import { INVITE_PACKAGE_TYPE, buildMeetBlock, deriveMeetingKeys, newMeetingRoot, wipeMeetingKeys, type BothHalvesSigner, type InvitePackage } from './meeting';

export const INVITE_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_OPEN_INVITES = 10;
export const MAX_INVITE_CAP = 1000;
/** An answer left before the end may be fetched after it, so the keys stay past the end: until one complete fetch was taken in, and this long at most. */
export const KEYS_KEPT_AFTER_END_MS = 30 * 24 * 60 * 60 * 1000;
/** Open invites, ended ones that still have their keys, and notes, together. A new invite is refused at this number; taking one back never adds to it. */
export const MAX_HELD_INVITES = 64;
/** A record without a code after this long belongs to a mint that died. A younger one may be a mint under way in another tab. */
export const UNFINISHED_AFTER_MS = 10 * 60 * 1000;

export type InviteChannel = 'in_person' | 'remote';

/** The meeting record of one invite, without its root. Root and record are sealed at rest, and are in no export and no backup. */
export interface MeetingRecord {
  box: string;
  made: number;
  expires: number;
  cap: number;
  channel: InviteChannel;
  /** Null until the link is up and its code is stored. */
  code: string | null;
  /** The last envelope read from the mailbox. */
  after: string | null;
}
/** What is left of a revoked invite until the relay has heard of it. It opens no answer and polls no mailbox. */
export interface RevokeNote {
  code: string;
  token: string;
  until: number;
}

/** Every method is ONE commit, and refuses when the device is locked. */
export interface InviteStore {
  /** Add the record, unless `max` unexpired ones or MAX_HELD_INVITES in all are already held (decided in the same commit): then false. */
  begin(rec: MeetingRecord, root: Uint8Array, now: number, max: number): Promise<boolean>;
  /** The code into the record, and the issued-code row { cap, channel, acceptUntil = the record's expires }. Throws when the record is gone. */
  publish(box: string, code: string): Promise<void>;
  list(): Promise<MeetingRecord[]>;
  /** The root of one invite, a copy the caller wipes; null when the record is gone. */
  getRoot(box: string): Promise<Uint8Array | null>;
  /** The new cap on the issued-code row and the record. Never the window. False when no such invite is open. */
  setCap(box: string, cap: number, now: number): Promise<boolean>;
  /** End the code's window, delete the record, keep the note. False when the record is gone. */
  close(box: string, note: RevokeNote): Promise<boolean>;
  /** Delete a record that has no code, or whose keys were kept long enough: decided in the commit. False when nothing was deleted. */
  drop(box: string): Promise<boolean>;
  notes(): Promise<RevokeNote[]>;
  forgetNote(code: string): Promise<void>;
}
export interface InviteRelay {
  upload(packageText: string, revokeHash: string): Promise<{ code: string; url: string }>;
  /** Resolves ONLY on a 200, which says the relay looked and holds no such link now. Anything else rejects: a relay that could not open its file still has the link. */
  revoke(code: string, token: string): Promise<void>;
}
export interface Giver {
  fingerprint: string;
  card: SignedIdentityCard;
  signer: BothHalvesSigner;
  relayOrigin: string;
}
export interface InvitePorts {
  store: InviteStore;
  relay: InviteRelay;
  now: () => number;
}

export class TooManyInvites extends Error {
  constructor() { super('too many open invites; nothing was made'); this.name = 'TooManyInvites'; }
}

/** What the relay keeps: the hash of the token's TEXT, as revokeHashOf in relay/grow-store.ts computes it. */
export const revokeHashOfToken = (token: string): string => bytesToHex(sha256(utf8ToBytes(token)));

const isCap = (n: number) => Number.isSafeInteger(n) && n >= 1 && n <= MAX_INVITE_CAP;

/** Make one invite. Returns its link, or throws and there is no link. The link holds the key and is stored nowhere. */
export async function mintInvite(giver: Giver, want: { channel: InviteChannel; cap: number }, { store, relay, now }: InvitePorts): Promise<{ url: string; code: string; box: string; expires: number }> {
  const cap = want.channel === 'in_person' ? 1 : want.cap;
  if (!isCap(cap)) throw new Error('not a number of people an invite can take; nothing was made');
  const made = now();
  const expires = made + INVITE_LIFETIME_MS;
  const root = newMeetingRoot();
  const keys = deriveMeetingKeys(root);
  try {
    const meet = await buildMeetBlock({ giverFingerprint: giver.fingerprint, keys, relayOrigin: giver.relayOrigin, expires }, giver.signer);
    const pack: InvitePackage = { type: INVITE_PACKAGE_TYPE, card: giver.card, meet };
    const token = bytesToHex(keys.revokeToken);
    if (!(await store.begin({ box: keys.box, made, expires, cap, channel: want.channel, code: null, after: null }, root, made, MAX_OPEN_INVITES))) throw new TooManyInvites();
    let up: { code: string; url: string } | null = null;
    try {
      up = await relay.upload(JSON.stringify(pack), revokeHashOfToken(token));
      await store.publish(keys.box, up.code);
    } catch (e) {
      // The link is not shown, so nothing of it should stay. Best effort: what fails here is tidied later, and the link itself ends by its own date.
      if (up) await relay.revoke(up.code, token).catch(() => undefined);
      // A record that has its code after all is taken back like any other.
      const dropped = await store.drop(keys.box).catch(() => true);
      if (!dropped && up) await store.close(keys.box, { code: up.code, token, until: expires }).catch(() => undefined);
      throw e;
    }
    return { url: up.url, code: up.code, box: keys.box, expires };
  } finally {
    wipeMeetingKeys(keys);
    root.fill(0);
  }
}

/** Change how many people an open invite takes. Its end does not move. False when it is not open, or was made in person (always one). */
export async function changeInviteCap(box: string, cap: number, { store, now }: InvitePorts): Promise<boolean> {
  if (!isCap(cap)) return false;
  const at = now();
  const rec = (await store.list()).find((r) => r.box === box);
  if (!rec || rec.code === null || rec.channel === 'in_person' || rec.expires <= at) return false;
  return store.setCap(box, cap, at);
}

/**
 * Take an invite back. On this device it is done when this returns true: the code takes nobody, and nothing here can poll the mailbox or open an answer.
 * The relay is told next, and told again by {@link tidyInvites} until it has answered.
 */
export async function revokeInvite(box: string, ports: InvitePorts): Promise<boolean> {
  const rec = (await ports.store.list()).find((r) => r.box === box);
  if (!rec) return false;
  if (rec.code === null) {
    if (await ports.store.drop(box)) return true; // its link was never shown
    const again = (await ports.store.list()).find((r) => r.box === box);
    if (!again) return true; // another tab dropped it
    if (again.code === null) return false;
    return revokeInvite(box, ports); // it got its code in between: taken back the full way
  }
  const root = await ports.store.getRoot(box);
  if (!root) return false;
  let closed: boolean;
  const keys = deriveMeetingKeys(root);
  try {
    closed = await ports.store.close(box, { code: rec.code, token: bytesToHex(keys.revokeToken), until: rec.expires });
  } finally {
    wipeMeetingKeys(keys);
    root.fill(0);
  }
  if (closed) await tellRelay(ports);
  return closed;
}

/**
 * At unlock, app open and coming back: drop what never got a link and what ended KEYS_KEPT_AFTER_END_MS ago, and tell the relay what it has not heard.
 * An invite that has only ended keeps its keys here: an answer may still be waiting for it.
 */
export async function tidyInvites(ports: InvitePorts): Promise<void> {
  const at = ports.now();
  for (const r of await ports.store.list()) {
    if (r.expires + KEYS_KEPT_AFTER_END_MS <= at || (r.code === null && r.made + UNFINISHED_AFTER_MS <= at)) await ports.store.drop(r.box);
  }
  await tellRelay(ports);
}

async function tellRelay({ store, relay, now }: InvitePorts): Promise<void> {
  for (const n of await store.notes()) {
    if (n.until > now()) {
      try {
        await relay.revoke(n.code, n.token);
      } catch {
        continue; // asked again at the next event
      }
    }
    await store.forgetNote(n.code);
  }
}
