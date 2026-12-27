// src/lib/invite/invite-book.ts
// What the device keeps about its open invites, as ONE value: the open ones with their roots, and a note for each one taken back until the relay has heard.
// Pure: the shape, its strict reader, nothing else. client-store.ts seals it and commits it (inviteStoreFor).

import { isMailboxIdV2 } from '@/lib/relay/mailbox-auth-v2';
import { INVITE_LIFETIME_MS, MAX_HELD_INVITES, MAX_INVITE_CAP, type MeetingRecord, type RevokeNote } from './mint-invite';

export interface HeldInvite extends MeetingRecord {
  /** The meeting root: 32 bytes as 64 lower-case hex. Whoever has it reads this invite's mailbox. */
  root: string;
}
export interface InviteBook {
  open: HeldInvite[];
  notes: RevokeNote[];
}

const HEX_32 = /^[0-9a-f]{64}$/;
/** The relay picks the code, so it is outside text and becomes a key of a map: letters and digits only, which no name like __proto__ is. */
const CODE = /^[A-Za-z0-9]{1,64}$/;
const isTime = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;
const isCode = (x: unknown): x is string => typeof x === 'string' && CODE.test(x);
const hasExactly = (x: unknown, keys: string[]): x is Record<string, unknown> =>
  !!x && typeof x === 'object' && !Array.isArray(x) && Object.keys(x).length === keys.length && keys.every((k) => Object.hasOwn(x, k));

/** The strict reader: exact fields, no mailbox and no code twice. Anything else is null: the record is then unreadable, never partly used. */
export function parseInviteBook(x: unknown): InviteBook | null {
  if (!hasExactly(x, ['open', 'notes']) || !Array.isArray(x.open) || !Array.isArray(x.notes)) return null;
  if (x.open.length + x.notes.length > MAX_HELD_INVITES) return null;
  const boxes = new Set<unknown>();
  const codes = new Set<unknown>();
  for (const e of x.open) {
    if (!hasExactly(e, ['box', 'made', 'expires', 'cap', 'channel', 'code', 'after', 'root'])) return null;
    if (!isMailboxIdV2(e.box) || boxes.has(e.box) || typeof e.root !== 'string' || !HEX_32.test(e.root)) return null;
    if (!isTime(e.made) || !isTime(e.expires) || e.expires <= e.made || e.expires - e.made > INVITE_LIFETIME_MS) return null;
    if (e.channel !== 'in_person' && e.channel !== 'remote') return null;
    if (!Number.isSafeInteger(e.cap) || (e.cap as number) < 1 || (e.cap as number) > (e.channel === 'in_person' ? 1 : MAX_INVITE_CAP)) return null;
    if (e.after !== null && (typeof e.after !== 'string' || !e.after || e.after.length > 256)) return null;
    if (e.code !== null && (!isCode(e.code) || codes.has(e.code))) return null;
    boxes.add(e.box);
    if (e.code !== null) codes.add(e.code);
  }
  for (const n of x.notes) {
    if (!hasExactly(n, ['code', 'token', 'until']) || !isCode(n.code) || codes.has(n.code) || typeof n.token !== 'string' || !HEX_32.test(n.token) || !isTime(n.until)) return null;
    codes.add(n.code);
  }
  return x as unknown as InviteBook;
}
