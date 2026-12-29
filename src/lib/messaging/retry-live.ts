// src/lib/messaging/retry-live.ts
// Live wiring for the relay-429 waiting queue. Everything sensitive stays inside the encrypted note row;
// this module only calls the existing identity/contact/seal/store functions.

import { getAllContacts, getContactByFingerprint, loadIdentity, loadKey } from '@/lib/identity/client-store';
import { recipientGateFromBook } from '@/lib/sync/contact-update-gate';
import { loadOwnerRatchetIdentity, peerRatchetFromCard } from './ratchet-keys';
import {
  getNote,
  isNotesStoreUnlocked,
  listWaitingStoredNotes,
  notesStoreGeneration,
  notesStoreOwner,
  putNoteIfUnchangedSinceRead,
  readRatchetSession,
} from './store';
import { sealStoredNoteForRetry } from './transport';
import {
  DEFAULT_RELAY_BASE,
  POST_TIMEOUT_MS,
  RetryPacer,
  runWaitingRetryOnce,
  type RetryContactKeys,
  type WaitingRetryPorts,
} from './retry-queue';

interface LiveOwnerKeys {
  fingerprint: string;
  publicKeyArmored: string;
  privateKeyArmored: string;
  passphrase: string;
  pqKemPublicKey?: string;
  pqSigPublicKey?: string;
}

function identityPublics(identity: unknown): { fingerprint?: string; publicKeyArmored?: string; pqKemPublicKey?: string; pqSigPublicKey?: string } {
  const root = identity && typeof identity === 'object' ? identity as Record<string, unknown> : {};
  const id = root.identity && typeof root.identity === 'object' ? root.identity as Record<string, unknown> : {};
  const pq = root.post_quantum && typeof root.post_quantum === 'object' ? root.post_quantum as Record<string, unknown> : {};
  return {
    fingerprint: typeof id.fingerprint === 'string' ? id.fingerprint : typeof root.fingerprint === 'string' ? root.fingerprint as string : undefined,
    publicKeyArmored: typeof id.public_key === 'string' ? id.public_key : typeof root.public_key === 'string' ? root.public_key as string : undefined,
    pqKemPublicKey: typeof pq.kem_public_key === 'string' ? pq.kem_public_key : undefined,
    pqSigPublicKey: typeof pq.sig_public_key === 'string' ? pq.sig_public_key : undefined,
  };
}

async function loadLiveOwner(ownerFingerprint: string): Promise<LiveOwnerKeys | null> {
  const [identity, key] = await Promise.all([loadIdentity(ownerFingerprint), loadKey(ownerFingerprint)]);
  const pubs = identityPublics(identity);
  if (!key?.privateKey || !pubs.publicKeyArmored) return null;
  return {
    fingerprint: ownerFingerprint,
    publicKeyArmored: pubs.publicKeyArmored,
    privateKeyArmored: key.privateKey,
    passphrase: key.passphrase,
    pqKemPublicKey: pubs.pqKemPublicKey,
    pqSigPublicKey: pubs.pqSigPublicKey,
  };
}

function contactKeys(row: unknown): RetryContactKeys | null {
  if (!row || typeof row !== 'object') return null;
  const r = row as Record<string, unknown>;
  const str = (v: unknown) => typeof v === 'string' && v.trim() ? v : undefined;
  return {
    publicKeyArmored: str(r.public_key) ?? str(r.peer_public_key),
    pqKemPublicKey: str(r.pq_kem_public_key) ?? str(r.peer_pq_kem_public_key),
    pqSigPublicKey: str(r.pq_sig_public_key) ?? str(r.peer_pq_sig_public_key),
  };
}

async function withWebLock<T>(name: string, run: () => Promise<T>): Promise<T | undefined> {
  const locks = (globalThis.navigator as Navigator & { locks?: { request: (n: string, o: { ifAvailable: boolean }, c: (lock: unknown) => Promise<T | undefined>) => Promise<T | undefined> } } | undefined)?.locks;
  if (!locks) return undefined; // without Web Locks there is no cross-tab exclusion, so the live path does not try at all
  return locks.request(name, { ifAvailable: true }, async (lock) => lock ? await run() : undefined);
}

const livePacer = new RetryPacer();

/** Ports over the real encrypted stores. Every write carries the generation captured before the try began. */
export function liveWaitingRetryPorts(ownerFingerprint: string, fetchImpl?: typeof fetch): WaitingRetryPorts {
  // Captured before ANY try in this sweep. An answer that returns after a lock+unlock of even the same owner
  // belongs to the old session and must fail the store's generation check, not write into the new one.
  const generation = notesStoreGeneration();
  return {
    now: Date.now,
    listNotes: async () => {
      if (notesStoreOwner() !== ownerFingerprint) return [];
      return (await listWaitingStoredNotes()).filter((n) => n.direction !== 'outbound' || n.from_fingerprint === ownerFingerprint);
    },
    writeNote: async (note, expected) => {
      if (note.from_fingerprint !== ownerFingerprint || notesStoreOwner() !== ownerFingerprint || !expected) return false;
      // The row is compared with the exact encrypted read this decision came from, inside the store transaction.
      return putNoteIfUnchangedSinceRead(note, expected, ownerFingerprint, generation);
    },
    readNote: async (noteId) => {
      if (notesStoreOwner() !== ownerFingerprint) return null;
      return getNote(noteId);
    },
    loadRecipientGate: async () => recipientGateFromBook(await getAllContacts(ownerFingerprint)),
    readContact: async (peerFingerprint) => contactKeys(await getContactByFingerprint(ownerFingerprint, peerFingerprint)),
    readSession: async (peerFingerprint) => {
      if (notesStoreOwner() !== ownerFingerprint) throw new Error('notes owner changed');
      const row = await readRatchetSession(peerFingerprint);
      if (notesStoreOwner() !== ownerFingerprint) throw new Error('notes owner changed');
      if (row.state === 'unreadable') throw new Error('ratchet session unreadable');
      if (row.state !== 'ok') return null;
      return {
        ...(row.snapshot.myDhPk ? { dhPublicKey: row.snapshot.myDhPk } : {}),
        ...(row.snapshot.myKemPk ? { kemPublicKey: row.snapshot.myKemPk } : {}),
      };
    },
    seal: async (note, contact) => {
      const owner = await loadLiveOwner(ownerFingerprint);
      if (!owner) throw new Error('sender keys are unavailable');
      const identity = await loadIdentity(ownerFingerprint);
      const [ownerRatchet, peerRatchet] = await Promise.all([
        loadOwnerRatchetIdentity(ownerFingerprint, identity),
        peerRatchetFromCard({
          publicKeyArmored: contact.publicKeyArmored ?? '',
          pqKemPublicKey: contact.pqKemPublicKey,
          pqSigPublicKey: contact.pqSigPublicKey,
        }),
      ]);
      return sealStoredNoteForRetry({
        note,
        senderPublicKeyArmored: owner.publicKeyArmored,
        senderPrivateKeyArmored: owner.privateKeyArmored,
        passphrase: owner.passphrase,
        senderPqKemPublicKey: owner.pqKemPublicKey,
        senderPqSigPublicKey: owner.pqSigPublicKey,
        peerFingerprint: note.to_fingerprints[0],
        peerPublicKeyArmored: contact.publicKeyArmored ?? '',
        peerPqKemPublicKey: contact.pqKemPublicKey,
        ownerRatchet: ownerRatchet ?? undefined,
        peerRatchet: peerRatchet ?? undefined,
      });
    },
    postTimeoutMs: POST_TIMEOUT_MS,
    post: async (mailboxId, blob) => {
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), POST_TIMEOUT_MS);
      try {
        const res = await (fetchImpl ?? fetch)(`${DEFAULT_RELAY_BASE}/envelope`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mailbox_id: mailboxId, blob }),
          signal: abort.signal,
        });
        return res.status;
      } finally {
        clearTimeout(timer);
      }
    },
    withLock: withWebLock,
    pacer: livePacer,
  };
}

let loopOwner: string | null = null;
let loopTimer: ReturnType<typeof setTimeout> | null = null;
let ticking = false;

async function tick(ownerFingerprint: string): Promise<void> {
  if (ticking || !isNotesStoreUnlocked() || notesStoreOwner() !== ownerFingerprint) return;
  ticking = true;
  try {
    await runWaitingRetryOnce(liveWaitingRetryPorts(ownerFingerprint));
  } catch {
    // Best effort only. Nothing here may carry a name, id, value or message text into a log.
  } finally {
    ticking = false;
  }
}

/** Start the app-open retry loop for this unlocked notes owner. It is cheap when no rows wait, and the store lock is the real gate. */
export function startWaitingRetryLoop(ownerFingerprint: string): void {
  loopOwner = ownerFingerprint;
  if (loopTimer) clearTimeout(loopTimer);
  const schedule = (ms: number) => {
    loopTimer = setTimeout(() => {
      const owner = loopOwner;
      if (owner) void tick(owner);
      schedule(15_000);
    }, ms);
    (loopTimer as unknown as { unref?: () => void }).unref?.();
  };
  void tick(ownerFingerprint);
  schedule(15_000);
}

/** Test hook: run one live sweep now. */
export async function runLiveWaitingRetryOnce(ownerFingerprint: string, fetchImpl?: typeof fetch): Promise<void> {
  await runWaitingRetryOnce(liveWaitingRetryPorts(ownerFingerprint, fetchImpl));
}
