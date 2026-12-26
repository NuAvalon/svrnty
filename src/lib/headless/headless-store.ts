// src/lib/headless/headless-store.ts
// Node-backed store for a headless (CLI/docker) svrnty client — the storage half of L2b (headless
// receive/poll/send). The browser client persists contacts + notes in IndexedDB (client-store.ts +
// messaging/store.ts); a headless client has no IndexedDB, so this provides the SAME surfaces the consume
// seams + admit + mutual-apply + note-persist need, backed by an in-memory map with OPTIONAL JSON-file
// persistence. Dependency-light (node:fs only) + storage-agnostic, so a sqlite backend can replace the
// file later with zero caller change.
//
// NOTE: this is a HEADLESS-ONLY module (imports node:fs) — never import it into the browser bundle.

import { readJsonStrict, sweepAtomicTmpOrphans, writeFileAtomic } from './atomic-file';
import { dirname } from 'node:path';
import type { DeliveryDefaultRead } from '@/lib/trust/delivery-receipt-setting';
import { withWriterLock } from './writer-lock';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { assertFingerprintUnchanged } from '@/lib/identity/contact-identity';

/** The fields that make a row WHO it is; updateContact may repeat them, never change them (#724). */
const IDENTITY_KEY_FIELDS = ['public_key', 'pq_sig_public_key', 'pq_kem_public_key'] as const;
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { KnownContactIdentity } from '@/lib/trust/contact-update';
import { admitContact } from '@/lib/trust/admit-contact';
import { admitPerson, admitsPersonOfRow } from '@/lib/trust/admit-person';
import type { StoredContact } from '@/lib/contacts/apply-contact-update';
import type { KnownContact, ContactStore, ChunkTxn, ListingScope } from '@/lib/sync/consume-mailbox';
import type { NoteRecord, NoteThread } from '@/lib/messaging/types';
import { aliasFor, aliasThatFits, freshThreadIdFor, parseThreadAliasRow, threadHasParticipant, withAlias, type ThreadAliasRow } from '@/lib/messaging/thread-alias';
import { normalizeResetFp } from '@/lib/messaging/reset-flag';

/** A stored contact in the headless book — the fields the consume seams + admit + mutual-apply touch. */
export interface HeadlessContact {
  id: string;
  fingerprint: string;
  name?: string;
  email?: string;
  public_key: string; // armored classical (OpenPGP) public key
  trusted?: boolean;
  trust_level?: string;
  epoch?: number;
  version?: number;
  pq_sig_public_key?: string; // base64
  pq_kem_public_key?: string; // base64
  delivery_receipts?: 'on' | 'off'; // #714 R2a: this contact's override of the book's Delivery default (absent = follow it)
  next_authority_commitment?: string; // 64 lowercase hex: the contact's pin, kept only from a signature-verified source (a verified joiner response admitted from the Gate)
  mutual?: { they_trust_me: boolean | null; last_sync: string | null; reciprocal: boolean; last_affirm_at?: string };
  [key: string]: unknown;
}

interface HeadlessData {
  contacts: HeadlessContact[];
  notes: NoteRecord[];
  threads: NoteThread[];
  // #712 C1: envelopes whose contents a chunk commit already holds, keyed by consume's envelopeDedupeKey (a hash, never the raw id).
  // A redelivered one (killed between commit and ack) is acked WITHOUT being opened again. Bounded: see commitChunk.
  applied_envelopes?: AppliedEnvelope[];
  // #714 R2a: the book's Delivery-receipt default. Absent = On (an agent's default; the spec keeps agent-to-agent receipts on).
  delivery_receipts_default?: 'on' | 'off';
  // Thread membership: per sender, the newest few (claimed thread id -> local thread id) pairs, so a sender who names a thread they are not in keeps ONE fresh thread (thread-alias.ts: the
  // same rule and bound as the browser's). Local only: written with the rest of the book under the writer lock, never part of any other output. Absent in an older file; a row that does not parse is dropped (no alias = a split, never a join).
  thread_aliases?: ThreadAliasRow[];
}

interface AppliedEnvelope {
  key: string;
  at: string; // ISO, when the commit that holds it ran
}

/**
 * Age bound for entries NO listing covers (another relay's or mailbox's scope, or a commit without a listing). It is NOT a trust bound:
 * it is the relay's hold, read BY NAME (relay-hold.ts), because until then an envelope can still be listed again; a relay can be set to hold
 * longer (RELAY_ENVELOPE_TTL_MS, mailbox-config.ts).
 * Inside a listing's own scope, membership in that clean listing decides, never age (G-RO-5, #326 L1): an entry is written only by a
 * commit that holds its envelope's contents, so it is acked without a second open (for a ratchet frame, whose key the first open spent,
 * a second open fails and records a false loss).
 */
const APPLIED_TTL_MS = RELAY_ENVELOPE_HOLD_MS;

function freshEntry(e: AppliedEnvelope, nowMs: number): boolean {
  const at = Date.parse(e.at);
  return Number.isFinite(at) && nowMs - at < APPLIED_TTL_MS;
}

/**
 * At-rest encryption envelope for the headless book. When the agent supplies an at-rest key (32 bytes,
 * derived ONCE upstream from its custody master-secret), the on-disk file is an AES-256-GCM envelope
 * instead of plaintext JSON, so a headless agent's notes/contacts are not plaintext on a volume that
 * iCloud/Android auto-backup can copy (the book and its .bak are both sealed; Flint
 * #168811). Symmetric + SYNCHRONOUS (node:crypto) so flush() stays sync (no ripple into the consume seams);
 * the key is already KDF-derived upstream, this is not a per-flush KDF. No key → plaintext JSON (dev/test
 * parity). The HNDL hybrid envelope is a WIRE concern and is stripped on receive — at rest we keep ONE
 * symmetric key, not per-message hybrid (Peter #168761 / Flint #168811 / Archie: keep-at-rest-enc).
 *
 * NOT covered (known residuals, Flint #275 N1/N2): this is confidentiality + per-file integrity only. A writer on
 * the filesystem can still roll the book back to an older valid envelope (e.g. the .bak), and with a key present a
 * plaintext file is still accepted as a one-way migration.
 */
interface AtRestEnvelope {
  svrnty_at_rest: 1;
  alg: 'aes-256-gcm';
  iv: string; // base64, 12 bytes
  ct: string; // base64 ciphertext
  tag: string; // base64, 16-byte GCM auth tag
}

function encryptAtRest(plaintext: string, key: Uint8Array): AtRestEnvelope {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    svrnty_at_rest: 1,
    alg: 'aes-256-gcm',
    iv: Buffer.from(iv).toString('base64'),
    ct: ct.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

function decryptAtRest(env: AtRestEnvelope, key: Uint8Array): string {
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(env.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(env.tag, 'base64'));
  // GCM auth failure (wrong key / tampered file) THROWS here — the caller must not swallow it into a
  // fresh-start, or the agent silently loses its book. decryptAtRest never returns garbage.
  return Buffer.concat([decipher.update(Buffer.from(env.ct, 'base64')), decipher.final()]).toString('utf8');
}

function isAtRestEnvelope(obj: unknown): obj is AtRestEnvelope {
  return !!obj && typeof obj === 'object' && (obj as { svrnty_at_rest?: unknown }).svrnty_at_rest === 1;
}

/**
 * The previous file kept as <path>.bak must never be MORE exposed than the file it backs up. When we hold an
 * at-rest key and the previous file is still plaintext (the first flush after migrating), keep it sealed with the
 * same key: still restorable with that key, but no plaintext copy of the book stays on disk (Flint R3 on #275).
 */
function sealBackup(previousText: string, key: Uint8Array): string {
  try {
    if (isAtRestEnvelope(JSON.parse(previousText))) return previousText; // already sealed
  } catch { /* not JSON: seal it anyway */ }
  return JSON.stringify(encryptAtRest(previousText, key));
}

/**
 * In-memory book with optional JSON-file persistence. Writes are atomic (tmp + rename, previous good copy
 * kept as .bak) and an existing file that won't parse is an error, never "start fresh" (atomic-file.ts).
 * With lockDir set, every mutation is one locked unit: take the agent-dir writer lock, RE-READ the file,
 * apply this one change, flush, release. A concurrent writer's records survive (writer-lock.ts). Reads use
 * the snapshot from the last load or mutation. The consume core (consume-mailbox.ts) drives this ONLY through asContactStore() + the
 * note/affirm seams (headless-client.ts), so the shape stays swappable.
 */
/** A fresh local thread id for a sender who named a thread they are not in (random, never the claimed id). */
function freshLocalThreadId(): string {
  return `thr_${globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
}

export class HeadlessStore {
  private data: HeadlessData = { contacts: [], notes: [], threads: [] };
  private readonly path: string | null;
  private readonly lockDir: string | null;
  private readonly atRestKey: Uint8Array | null;
  private writeCount = 0;
  // #712: while a chunk is open, mutations apply to the in-memory copy AND are recorded (closures over their ARGUMENTS) for the commit.
  private chunk: { ops: Array<{ key: string | null; op: () => unknown }>; key: string | null; stored: Set<string>; acked: Set<string> } | null = null;

  constructor(opts: { path?: string; lockDir?: string; atRestKey?: Uint8Array } = {}) {
    this.path = opts.path ?? null;
    this.lockDir = opts.lockDir ?? null;
    this.atRestKey = opts.atRestKey ?? null;
    if (this.atRestKey && this.atRestKey.length !== 32) {
      throw new Error('HeadlessStore atRestKey must be 32 bytes (AES-256-GCM)');
    }
    if (this.path) sweepAtomicTmpOrphans(dirname(this.path));
    this.load();
  }

  private load(): void {
    if (!this.path) return;
    // A torn or corrupt book must stop the command: "start fresh" here meant the next flush
    // persisted an empty book over the real one (Flint 2026-10-24). Main's fail-closed read wins over the
    // S14 branch's old "unparseable -> start fresh".
    let parsed = readJsonStrict<Partial<HeadlessData> | AtRestEnvelope | null>(this.path, null);
    if (isAtRestEnvelope(parsed)) {
      // Encrypted file. Refuse to clobber it: no key, or a wrong key (GCM auth throws), must NOT
      // silently start-fresh — that would delete the agent's book. Surface the error to the caller.
      if (!this.atRestKey) {
        throw new Error('HeadlessStore: file is encrypted at rest but no atRestKey was supplied');
      }
      parsed = JSON.parse(decryptAtRest(parsed, this.atRestKey)) as Partial<HeadlessData>;
    }
    // plaintext file + atRestKey present = legacy/migration: the next flush() re-writes it encrypted.
    const book = parsed as Partial<HeadlessData> | null;
    this.data = {
      contacts: book?.contacts ?? [],
      notes: book?.notes ?? [],
      threads: book?.threads ?? [],
      ...(Array.isArray(book?.applied_envelopes) ? { applied_envelopes: book.applied_envelopes } : {}),
      ...(book?.delivery_receipts_default === 'on' || book?.delivery_receipts_default === 'off' ? { delivery_receipts_default: book.delivery_receipts_default } : {}),
      ...(Array.isArray(book?.thread_aliases) ? { thread_aliases: book.thread_aliases.map((r) => parseThreadAliasRow(r)).filter((r): r is ThreadAliasRow => r !== null) } : {}),
    };
  }

  /** How many times this instance wrote the book (counts only; #712 S3/S5). */
  get writes(): number {
    return this.writeCount;
  }

  /** Size of the #712 dedupe set on this copy (counts only). */
  appliedEnvelopeCount(): number {
    return this.data.applied_envelopes?.length ?? 0;
  }

  private flush(): void {
    if (!this.path) return;
    this.writeCount++;
    const json = JSON.stringify(this.data, null, 2);
    // at-rest: encrypt when a key is present (prod agents MUST pass one); plaintext only for dev/test parity.
    const key = this.atRestKey;
    writeFileAtomic(
      this.path,
      key ? JSON.stringify(encryptAtRest(json, key)) : json,
      key ? { backupTransform: (prev) => sealBackup(prev, key) } : {},
    );
  }

  /**
   * One read-modify-write unit: under the writer lock, re-read, apply, flush (see class doc). Inside an open chunk (#712) the change
   * applies to the in-memory copy now and is re-applied onto a fresh read at commitChunk, so `apply` must compute everything it needs
   * from this.data and its own arguments, never from a value read before it ran.
   */
  private mutate<T>(apply: () => T): T {
    if (this.chunk) {
      const r = apply();
      this.chunk.ops.push({ key: this.chunk.key, op: apply });
      return r;
    }
    if (!this.path || !this.lockDir) {
      const r = apply();
      this.flush();
      return r;
    }
    return withWriterLock(this.lockDir, () => {
      this.load();
      const r = apply();
      this.flush();
      return r;
    });
  }

  /**
   * #712: write one ack chunk. Under the writer lock ONCE: re-read, re-apply the chunk's ops in order (a concurrent writer's records
   * survive; a block it wrote wins, C2), record the chunk's stored envelopes in the dedupe set (C1, same write = S3), write once.
   * Returns the keys whose note a re-apply refused (the sender is no longer admitted). Throws if the write fails: the caller acks NONE
   * of the chunk, and this copy is rolled back to the disk.
   * The dedupe set drops an entry acked by this process. Otherwise, for an entry of the listing's OWN relay + mailbox (`live` given):
   * kept, whatever its age (G-RO-5), while the mailbox has not been seen whole (`keys` null) or the whole listing still holds its id, and
   * dropped once a whole listing does not (pruneApplied): it was acked or expired then and can never be redelivered. That also bounds this scope by the listing's size (the relay's per-mailbox cap). Any OTHER entry (another relay's or
   * mailbox's, which this listing can't speak for: Flint #2417; or every entry when no listing is given) is kept only while younger
   * than APPLIED_TTL_MS.
   */
  commitChunk(now: string, live?: ListingScope): { refused: string[] } {
    const c = this.chunk;
    this.chunk = null;
    // nothing consumed into this chunk: no write (the dedupe set is pruned at the next real commit)
    if (!c || (c.ops.length === 0 && c.stored.size === 0)) return { refused: [] };
    const nowMs = Date.parse(now);
    const run = (reapply: boolean) => {
      // Without the lock nothing else writes this copy, so the ops already ran on it (a refusal then was returned to its caller).
      // A refusal only counts for an envelope consume marked stored: one refused on its first apply never was.
      const refused = new Set<string>();
      if (reapply) for (const { key, op } of c.ops) if (op() === false && key && c.stored.has(key)) refused.add(key);
      const ownScope = (e: AppliedEnvelope) => !!live && e.key.startsWith(`${live.scope}.`);
      const keep = (this.data.applied_envelopes ?? []).filter(
        (e) => !c.acked.has(e.key) && (ownScope(e) ? live!.keys === null || live!.keys.has(e.key) : freshEntry(e, nowMs)),
      );
      for (const k of c.stored) if (!refused.has(k) && !keep.some((e) => e.key === k)) keep.push({ key: k, at: now });
      this.data.applied_envelopes = keep;
      this.flush();
      return [...refused];
    };
    try {
      if (!this.path || !this.lockDir) return { refused: run(false) };
      return { refused: withWriterLock(this.lockDir, () => {
        this.load();
        return run(true);
      }) };
    } catch (err) {
      try {
        this.load(); // drop the chunk's in-memory changes: nothing of it was written
      } catch {
        /* the book is unreadable: the next command stops on it (fail-closed load) */
      }
      throw err;
    }
  }

  /** After a poll that saw the mailbox whole: forget this scope's entries it no longer holds. Writes only when something goes. */
  pruneApplied(live: ListingScope): void {
    const goes = (e: AppliedEnvelope) => live.keys !== null && e.key.startsWith(`${live.scope}.`) && !live.keys.has(e.key);
    const run = () => {
      const all = this.data.applied_envelopes ?? [];
      const keep = all.filter((e) => !goes(e));
      if (keep.length === all.length) return;
      this.data.applied_envelopes = keep;
      this.flush();
    };
    if (!(this.data.applied_envelopes ?? []).some(goes)) return;
    if (!this.path || !this.lockDir) return run();
    withWriterLock(this.lockDir, () => {
      this.load();
      run();
    });
  }

  /** Drop an open chunk without writing it (consume exited mid-chunk). The copy goes back to the disk. */
  abortChunk(): void {
    if (!this.chunk) return;
    this.chunk = null;
    if (this.path) this.load();
  }

  /**
   * The #712 transaction seam consume drives (ConsumeDeps.chunk). `now` stamps dedupe entries. Mutations through this store between
   * enter() and commit() belong to the entered envelope.
   */
  asChunkTxn(now: () => string): ChunkTxn {
    const open = () => (this.chunk ??= { ops: [], key: null, stored: new Set(), acked: new Set() });
    let pendingAcked = new Set<string>();
    return {
      enter: (key) => {
        open().key = key;
      },
      // consume asks only for an envelope of the listing it is consuming, so the key is in that listing: trusted whatever its age
      // (G-RO-5). Keys are hashes of relay + mailbox + the relay-assigned id (#338: never a client id), so an old entry can't match a new one.
      isStored: (key) => (this.data.applied_envelopes ?? []).some((e) => e.key === key),
      stored: (key) => {
        open().stored.add(key);
      },
      acked: (keys) => {
        for (const k of keys) pendingAcked.add(k);
      },
      commit: (live) => {
        const c = open();
        for (const k of pendingAcked) c.acked.add(k);
        const r = this.commitChunk(now(), live);
        pendingAcked = new Set();
        return r;
      },
      prune: (live) => this.pruneApplied(live),
      abort: () => this.abortChunk(),
    };
  }

  // --- delivery-receipt default (#714 R2a) ---
  /** The book's Delivery default as the shared rule reads it. Nothing set = On. A value that is not exactly 'on' or 'off' was already dropped at load. */
  getDeliveryDefault(): DeliveryDefaultRead {
    return { state: 'ok', rec: { v: 1, value: this.data.delivery_receipts_default ?? 'on' } };
  }
  setDeliveryDefault(value: 'on' | 'off'): void {
    this.mutate(() => { this.data.delivery_receipts_default = value; });
  }

  // --- contacts ---
  getContactByFingerprint(fingerprint: string): HeadlessContact | null {
    return this.data.contacts.find((c) => c.fingerprint === fingerprint) ?? null;
  }

  /**
   * Add or merge a contact, keyed by FINGERPRINT only (#724). A row's identity never changes here:
   *  - an id already held by a DIFFERENT fingerprint is refused (that collision used to overwrite the other contact's
   *    fingerprint and keys while keeping its trust: a substitution);
   *  - on a fingerprint match the row keeps its own id, and the key set (public_key + both PQ keys) is replaced as ONE
   *    unit when the incoming record carries any key field, so an old key can't survive under a new one (a mixed set
   *    hashes to nothing). A record with no key fields (a metadata/trust update) leaves the keys untouched.
   * The fingerprint↔key binding itself is checked by the callers that take a card from outside (admit, join, gate).
   */
  upsertContact(c: HeadlessContact): void {
    this.mutate(() => {
      const i = this.data.contacts.findIndex((x) => x.fingerprint === c.fingerprint);
      const clash = this.data.contacts.findIndex((x) => x.id === c.id && x.fingerprint !== c.fingerprint);
      if (clash !== -1) {
        throw new Error('headless upsertContact: that id belongs to a different fingerprint; refusing (a new fingerprint is a new contact)');
      }
      if (i === -1) {
        this.data.contacts.push(c);
        return;
      }
      const old = this.data.contacts[i];
      const keyed = 'public_key' in c || 'pq_sig_public_key' in c || 'pq_kem_public_key' in c;
      const keys = keyed
        ? { public_key: c.public_key, pq_sig_public_key: c.pq_sig_public_key, pq_kem_public_key: c.pq_kem_public_key }
        : {};
      this.data.contacts[i] = { ...old, ...c, ...keys, id: old.id, fingerprint: old.fingerprint };
    });
  }

  updateContact(id: string, patch: Partial<HeadlessContact>): void {
    this.mutate(() => {
      const i = this.data.contacts.findIndex((x) => x.id === id);
      if (i === -1) throw new Error(`headless updateContact: contact ${id} not found`);
      const row = this.data.contacts[i];
      // #724 follow-up (Apollo #2203): the invariant lives in the writer, not only in today's callers. A patch may repeat the
      // row's own identity (persist passes whole rows) but never change it: a new fingerprint or key is a new contact.
      if ('fingerprint' in patch) assertFingerprintUnchanged(row.fingerprint, patch.fingerprint);
      for (const k of IDENTITY_KEY_FIELDS) {
        if (k in patch && patch[k] !== row[k]) {
          throw new Error(`headless updateContact: refusing to change ${k} on an existing contact (a new key is a new contact)`);
        }
      }
      // The row's own fingerprint string is pinned on write: assertFingerprintUnchanged ignores case and whitespace, but lookups compare with ===,
      // so a case-only patch would otherwise rewrite the stored string and detach the contact from its trust row.
      this.data.contacts[i] = { ...row, ...patch, id, fingerprint: row.fingerprint };
    });
  }

  listContacts(): HeadlessContact[] {
    return [...this.data.contacts];
  }

  // --- notes (mirror the messaging store surface the note-accept uses) ---
  /**
   * Returns false only when an INBOUND note was REFUSED because it reused a stored note_id with different content (FIRST WRITE WINS, Archie #2653):
   * the stored row is kept as it was. Everything else stores (true). A byte-identical redelivery re-persists harmlessly.
   */
  putNote(n: NoteRecord): boolean {
    let stored = true;
    this.mutate(() => {
      // note_id is sender-chosen: keyed on it alone, a peer who knew one of our ids (our outbound copies)
      // could replace that row. Same sender + direction + id = redelivery, re-persisted harmlessly (Chaos #170).
      const i = this.data.notes.findIndex((x) =>
        x.note_id === n.note_id && x.direction === n.direction && x.from_fingerprint === n.from_fingerprint);
      if (i === -1) this.data.notes.push(n);
      else if (n.direction === 'inbound' && (this.data.notes[i].body !== n.body || this.data.notes[i].thread_id !== n.thread_id || this.data.notes[i].sent_at !== n.sent_at)) stored = false;
      else this.data.notes[i] = n;
    });
    return stored;
  }
  listNotes(): NoteRecord[] {
    return [...this.data.notes];
  }
  putThread(t: NoteThread): void {
    this.mutate(() => {
      const i = this.data.threads.findIndex((x) => x.thread_id === t.thread_id);
      if (i === -1) this.data.threads.push(t);
      else this.data.threads[i] = t;
    });
  }

  /**
   * Store an inbound note and its thread as ONE change, admitted against the copy it is applied to (#712 C2): re-applied at a chunk
   * commit, a sender blocked by a concurrent writer since the note was opened is refused there, exactly as before the poll. `threadFor`
   * builds the thread from the CURRENT one on that copy. Returns 'not-admitted' (nothing stored) when the sender is not admitted, and
   * 'kept' (nothing changed) when the note reuses a stored inbound id with different content: FIRST WRITE WINS, the same rule as putNote.
   * 'created' (#714 R1) is a NEW row; 'stored' is the same note stored again (a byte-identical redelivery): only 'created' earns a receipt.
   * The op returns false ONLY for not-admitted: that is the refusal commitChunk reports (a 'kept' note is stored, the stored row stands).
   */
  acceptInboundNote(n: NoteRecord, threadFor: (existing: NoteThread | undefined) => NoteThread, admit: (c: HeadlessContact | null) => boolean, senderId?: string): 'created' | 'stored' | 'kept' | 'not-admitted' {
    const r = this.mutate((): 'created' | 'stored' | 'kept' | false => {
      // given the sender's DERIVED id (verifiedNoteSenderId), admission is for the PERSON over every row of theirs; without it, the row as before.
      if (senderId !== undefined ? !admitPerson(this.data.contacts, senderId) : !admit(this.getContactByFingerprint(n.from_fingerprint))) return false;
      // same key as putNote: sender + direction + id (Chaos #170)
      const i = this.data.notes.findIndex((x) =>
        x.note_id === n.note_id && x.direction === n.direction && x.from_fingerprint === n.from_fingerprint);
      const prev = i === -1 ? undefined : this.data.notes[i];
      // THREAD MEMBERSHIP (same rule as the browser accept path, thread-alias.ts): thread_id is chosen by the SENDER, so a sender
      // could name another contact's thread. A sender who is not a participant of the thread they name never joins it: the note goes to a fresh local thread (the alias keeps one conversation in one),
      // the claimed thread is untouched. The membership test runs first; an absent, evicted or unreadable alias only costs a split. Everything is computed from this.data and the arguments, because
      // a chunk re-applies this op onto a fresh read (a fresh id minted on the first pass is simply minted again).
      const claimed = n.thread_id;
      const claimedThread = this.data.threads.find((x) => x.thread_id === claimed);
      let threadId = claimed;
      let remember = false;
      const senderFp = normalizeResetFp(n.from_fingerprint);
      if (claimedThread && !threadHasParticipant(claimedThread, n.from_fingerprint)) {
        const mapped = senderFp ? aliasThatFits(aliasFor((this.data.thread_aliases ?? []).find((r) => r.fp === senderFp) ?? null, claimed), this.data.threads, n.from_fingerprint) : null;
        threadId = freshThreadIdFor({ mapped, priorThreadId: prev ? prev.thread_id : null, claimed, mint: freshLocalThreadId });
        remember = !mapped;
      }
      if (prev && n.direction === 'inbound' && (prev.body !== n.body || prev.thread_id !== threadId || prev.sent_at !== n.sent_at)) return 'kept';
      const note = threadId === n.thread_id ? n : { ...n, thread_id: threadId };
      if (i === -1) this.data.notes.push(note);
      else this.data.notes[i] = note;
      const built = threadFor(this.data.threads.find((x) => x.thread_id === threadId));
      const t = built.thread_id === threadId ? built : { ...built, thread_id: threadId };
      const j = this.data.threads.findIndex((x) => x.thread_id === t.thread_id);
      if (j === -1) this.data.threads.push(t);
      else this.data.threads[j] = t;
      if (remember && senderFp) {
        const rows = this.data.thread_aliases ?? [];
        const k = rows.findIndex((r) => r.fp === senderFp);
        const next = withAlias(k === -1 ? null : rows[k], senderFp, claimed, threadId);
        if (next) this.data.thread_aliases = k === -1 ? [...rows, next] : rows.map((r, idx) => (idx === k ? next : r));
      }
      return i === -1 ? 'created' : 'stored';
    });
    return r === false ? 'not-admitted' : r;
  }
  /** Layer 1: OUR outbound note with this id (sent by `ownerFp`), or null. An inbound note that shares the id never matches. */
  findOutboundNote(ownerFp: string, noteId: string): NoteRecord | null {
    return this.data.notes.find((x) => x.direction === 'outbound' && x.note_id === noteId && x.from_fingerprint === ownerFp) ?? null;
  }

  /**
   * Layer 1 S2: a VERIFIED receipt marks our outbound note delivered and drops its receipt key, as ONE change (inside a #712 chunk it rides
   * the chunk's single write, Flint C1). Re-applied at the commit onto a fresh read: idempotent (a row already confirmed, or gone, is left
   * as it is). Never refuses (the op returns no false), so commitChunk never reports it as a refused note.
   */
  markDelivered(ownerFp: string, noteId: string): void {
    this.mutate(() => {
      const i = this.data.notes.findIndex((x) => x.direction === 'outbound' && x.note_id === noteId && x.from_fingerprint === ownerFp);
      if (i === -1) return;
      const { receipt_key: _spent, ...rest } = this.data.notes[i];
      void _spent;
      this.data.notes[i] = { ...rest, delivered: true };
    });
  }

  listThreads(): NoteThread[] {
    return [...this.data.threads];
  }

  /**
   * The ContactStore seam consumeInboundContactUpdates needs for the contact-update path. lookup returns
   * the verify-seam identity + the record to apply onto; persist writes an applied contact-update back.
   */
  asContactStore(): ContactStore {
    return {
      lookup: async (fingerprint: string): Promise<KnownContact | null> => {
        const rec = this.getContactByFingerprint(fingerprint);
        if (!rec) return null; // whitelist-on-fetch (I-2): not in book → dropped unread
        return { known: toKnownContact(rec), current: rec as unknown as StoredContact };
      },
      persist: async (id: string, next: StoredContact): Promise<{ applied: boolean }> => {
        const held = this.data.contacts.find((x) => x.id === id);
        if (held && !admitContact(held)) return { applied: false }; // blocked since the lookup: not written
        if (held && !(await admitsPersonOfRow(this.data.contacts, held))) return { applied: false }; // a twin row of theirs is blocked
        this.updateContact(id, next as Partial<HeadlessContact>);
        return { applied: true };
      },
      admitsPerson: async (current: StoredContact) => admitsPersonOfRow(this.data.contacts, current),
    };
  }
}

/** Project a headless contact onto the verify seam's KnownContactIdentity (pure — mirrors recordToKnownContact). */
export function toKnownContact(rec: HeadlessContact): KnownContactIdentity {
  return {
    fingerprint: rec.fingerprint,
    epoch: rec.epoch ?? 0,
    version: rec.version ?? 0,
    classicalPublicKeyArmored: rec.public_key,
  };
}
