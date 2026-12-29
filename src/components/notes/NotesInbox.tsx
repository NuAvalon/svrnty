'use client';

/**
 * Thread Field — Chat window. People rail + ember conversation.
 * Calls fleet sendNoteToPeer / listThreads / listNotesForThread. Does not reimplement crypto.
 * Receive persist is already in the app-shell live-book poll; this glass re-reads the store.
 */

import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type CSSProperties,
  type KeyboardEvent,
} from 'react';
import { dismissJoinerNotices, getAllContacts, isSessionUnlocked, readJoinerNotices, type JoinerNoticeSeen } from '@/lib/identity/client-store';
import { normalizeFingerprintHex } from '@/lib/identity/fingerprint';
import { subscribeContactChanges } from '@/lib/contacts/contact-events';
import {
  initNotesStore,
  isNotesStoreUnlocked,
  listNotesForThread,
  listThreads,
  type NoteRecord,
  type NoteThread,
} from '@/lib/messaging';
import { peerRatchetStatus, type PeerRatchetStatus } from '@/lib/messaging';
import { peerRatchetFromCard } from '@/lib/messaging/ratchet-keys';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { FirstVisitHint } from '@/components/ui/FirstVisitHint';
import { IdentitySeal } from '@/components/identity/IdentitySeal';
import { emitNoteArrival, subscribeNoteArrivals } from '@/lib/notes/note-events';
import { getHeldReport, subscribeHeld, type HeldReport } from '@/lib/notes/held-events';
import { formatRelayDeadline, heldNotices } from './held-notice';
import { RatchetRows } from './RatchetRows';
import { SentAgainLine } from './SentAgainLine';
import { peerIsAgent } from './ratchet-rows-view';
import { getPollRefusedReport, subscribePollRefused, type PollRefusedReport } from '@/lib/notes/poll-status-events';
import { pollRefusedNotice } from './poll-refused-notice';
import { cantOpenNotices } from './cant-open-notice';
import { composeJoinerReplyNotices, formatNoticeDay } from './joiner-reply-notice';
import { getNote, listWaitingStoredNotes, notesStoreGeneration, notesStoreOwner, putNoteIfUnchangedSinceRead } from '@/lib/messaging/store';
import { sendNotDeliveredAgainOnce, type SendAgainOutcome } from './send-again-once';
import { answerRetryFloorAsk, dropWaitingNote, retryFloorAskVisible } from '@/lib/messaging/retry-queue';
import { readIfStillOwner } from './read-if-still-owner';
import { getCantOpenSDismissedAt, listDeadLetters, setCantOpenSDismissedAt } from '@/lib/messaging/dead-letter-store';
import type { DeadLetterRow } from '@/lib/sync/dead-letter';
import { sealSourceOf } from '@/lib/trust/trust-recipe';
import { toNoteableContacts, type ContactRow } from './notes-contacts';
import { NOTES_BOUNDS, NOTES_COPY, notSentMessage, ratchetOffMessage, senderLoadProblem } from './notes-copy';
import {
  displayNameFor,
  filterFieldPeople,
  formatNoteClock,
  formatNoteDay,
  formatNoteListWhen,
  mergeFieldPeople,
  previewLine,
  sortFieldPeople,
  type FieldName,
} from './notes-field';
import { loadOwnerNoteSender, type OwnerNoteSender } from './notes-keys';
import { sendAgainOutcome, sendNoteFromInbox, type SendNoteResult } from './notes-send';
import { allKept, forgetText, keepText, keptEpoch, lineBesideText, subscribeKept, takeForBox } from './kept-text';
import './kept-text-lock';
import { recipientGateFromBook } from '@/lib/sync/contact-update-gate';
import { MessageStatus, SendLine } from './MessageStatus';
import { storedNoteStatus, sendAgainNotSentLine, peerSendsReceipts, showAwaitingHint, showRatchetOffLine } from './notes-status';
import { boundDisplayText, formatFingerprintShort } from './notes-text';
import { noteBodyCap, noteBodyBytes, noteFits } from '@/lib/messaging/note-size';

type Props = {
  identity: {
    identity?: { fingerprint?: string; name?: string; public_key?: string };
    post_quantum?: { kem_public_key?: string; sig_public_key?: string };
  } | null;
  /** Galaxy star hop — open this peer's conversation. */
  focusFingerprint?: string;
  /** Display name from the star sheet (book may not have a key-bound fingerprint). */
  focusName?: string;
  /** Thread name hop — parent switches to Galaxy and focuses this star. */
  onOpenGalaxy?: (peer: { fingerprint: string; name: string }) => void;
};

const fieldStyle: CSSProperties = {
  width: '100%',
  fontFamily: E.fontSans,
  fontSize: 14,
  color: E.text,
  background: E.inputBg,
  border: `1px solid ${E.border}`,
  borderRadius: 10,
  padding: '10px 12px',
};

const areaStyle: CSSProperties = {
  ...fieldStyle,
  minHeight: 56,
  maxHeight: 160,
  resize: 'vertical',
  lineHeight: 1.5,
};

const primaryBtn: CSSProperties = {
  fontFamily: E.fontSans,
  fontSize: 13,
  letterSpacing: '0.08em',
  textTransform: 'uppercase',
  color: E.bg,
  background: E.accent,
  border: 'none',
  borderRadius: 999,
  padding: '10px 18px',
  cursor: 'pointer',
};

const STORE_REREAD_MS = 1_500;
// #731: the dead-letter rows change only when a poll records one, so they are re-read less often than notes.
const DEAD_LETTER_REREAD_MS = 15_000;

function bookNames(records: ContactRow[]): FieldName[] {
  const out: FieldName[] = [];
  const seen = new Set<string>();
  for (const row of records) {
    const fingerprint = normalizeFingerprintHex(
      String(row.fingerprint || row.peer_fingerprint || ''),
    );
    if (fingerprint.length < 16 || seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    out.push({
      fingerprint,
      name: boundDisplayText(row.name || row.peer_name) || formatFingerprintShort(fingerprint),
    });
  }
  return out;
}

export function NotesInbox({ identity, focusFingerprint, focusName, onOpenGalaxy }: Props) {
  const fp = identity?.identity?.fingerprint || '';
  const [book, setBook] = useState<ContactRow[]>([]);
  const [threads, setThreads] = useState<NoteThread[]>([]);
  const [notes, setNotes] = useState<NoteRecord[]>([]);
  const [previews, setPreviews] = useState<Record<string, string>>({});
  const [selectedFp, setSelectedFp] = useState('');
  const [activeThreadId, setActiveThreadId] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [status, setStatus] = useState<{ taken: boolean; text: string } | null>(null); // the line under Send; `taken` = the relay took it
  const [error, setError] = useState<string | null>(null);
  // Texts that sends left behind, for the person each was written to. Only that person's chat shows them.
  const kept = useSyncExternalStore(subscribeKept, allKept, allKept);
  const keptHere = kept.filter((k) => k.owner === fp && k.peer === selectedFp);
  const keptPeers = new Set(kept.filter((k) => k.owner === fp).map((k) => k.peer));
  // One visit = this chat open on this screen, for this identity, without a break. A send that ends in another visit touches nothing here.
  const visitRef = useRef(0);
  const draftRef = useRef('');
  const openRef = useRef({ owner: '', peer: '' });
  const [busy, setBusy] = useState(false);
  // The message this tab is sending right now, in memory only. It goes the moment the send has an answer: the stored note, or the sentence at the box, says the rest.
  const [sending, setSending] = useState<{ owner: string; peer: string; body: string } | null>(null);
  const sendingHere = sending && sending.owner === fp && sending.peer === selectedFp ? sending : null;
  const [storeReady, setStoreReady] = useState(false);
  // #720: blobs this device cannot open YET, kept on the relay (reported by the shared mailbox poll; in memory, never stored at rest).
  const [heldReport, setHeldReport] = useState<HeldReport>(getHeldReport);
  useEffect(() => {
    setHeldReport(getHeldReport());
    return subscribeHeld(setHeldReport);
  }, []);
  const heldNotice = useMemo(
    () => heldNotices([{ reason: 'missing_key', count: heldReport.count, kept: 'relay', expiresAt: heldReport.expiresAt, atLeast: heldReport.atLeast }], Date.now(), (ms) => formatRelayDeadline(ms))[0] ?? null,
    [heldReport],
  );
  // copy v3 §B: the shared poll has failed 3 times in a row (refused, or a reply it couldn't read) (in memory; cleared on lock and on the first answered poll).
  const [pollRefused, setPollRefused] = useState<PollRefusedReport>(getPollRefusedReport);
  useEffect(() => {
    setPollRefused(getPollRefusedReport());
    return subscribePollRefused(setPollRefused);
  }, []);
  const refusedNotice = useMemo(() => pollRefusedNotice(pollRefused, (ms) => formatRelayDeadline(ms)), [pollRefused]);
  // #731: messages that reached this device but couldn't be opened (local metadata-only rows), and when the S line was last dismissed.
  const [deadRows, setDeadRows] = useState<DeadLetterRow[]>([]);
  const [sDismissedAt, setSDismissedAt] = useState<string | null>(null);
  // The failed-check notice about the owner's links (composed lines; the state lives on the issued-code row, so a dismissal survives a restart).
  const ownerFp = identity?.identity?.fingerprint ?? '';
  const [joinerNotice, setJoinerNotice] = useState<string[]>([]);
  const joinerSeenRef = useRef<JoinerNoticeSeen | null>(null); // what the last read put on screen, for Dismiss; never opened here
  // The identity on screen. A read started for another one is dropped when it lands, and nothing of the old identity stays on screen while the new one's first read is out (a layout effect: it runs before the next paint).
  const ownerNowRef = useRef(ownerFp);
  useLayoutEffect(() => {
    ownerNowRef.current = ownerFp;
    setJoinerNotice([]);
    setDeadRows([]);
    joinerSeenRef.current = null;
  }, [ownerFp]);
  const [sender, setSender] = useState<OwnerNoteSender | null>(null);
  const [senderProblem, setSenderProblem] = useState<{ send: string; notice: string } | null>(null); // why the keys didn't load (refused, or the session is locked); Send and the notice say it instead of "missing keys"
  const [mobilePane, setMobilePane] = useState<'people' | 'thread'>('people');
  const [query, setQuery] = useState('');
  const [sendAgainWriteFailed, setSendAgainWriteFailed] = useState<Record<string, true>>({});
  const timelineRef = useRef<HTMLDivElement | null>(null);
  const previewSig = useRef('');

  const rows = useMemo(() => toNoteableContacts(book), [book]);
  const sealSources = useMemo(() => new Map(book.map((entry) => [
    normalizeFingerprintHex(String(entry.fingerprint || entry.peer_fingerprint || '')), entry,
  ])), [book]);
  const names = useMemo(() => bookNames(book), [book]);
  const cantOpen = useMemo(() => {
    const byFp = new Map(names.map((n) => [n.fingerprint, n.name]));
    // An agent contact is never told to reset its session (the same peerIsAgent the Reset button reads, #318).
    return cantOpenNotices(deadRows, (f) => byFp.get(normalizeFingerprintHex(f)) ?? null, sDismissedAt, (f) => peerIsAgent(threads, notes, f));
  }, [deadRows, names, sDismissedAt, threads, notes]);
  const sendable = useMemo(() => new Set(rows.map((r) => r.fingerprint)), [rows]);
  const wantFocus = normalizeFingerprintHex(focusFingerprint || '');

  const loadBook = useCallback(async () => {
    if (!fp) return;
    try {
      const records = await getAllContacts(fp);
      setBook(records as ContactRow[]);
    } catch {
      setBook([]);
    }
  }, [fp]);

  const loadThreads = useCallback(async () => {
    if (!isNotesStoreUnlocked()) return;
    try {
      setThreads(await listThreads());
    } catch {
      setThreads([]);
    }
  }, []);

  const loadNotes = useCallback(async (threadId: string | null) => {
    if (!threadId || !isNotesStoreUnlocked()) {
      setNotes([]);
      return;
    }
    try {
      setNotes(await listNotesForThread(threadId));
    } catch {
      setNotes([]);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      if (!fp) return;
      let owner: OwnerNoteSender | null = null;
      try {
        owner = await loadOwnerNoteSender(fp, identity);
        if (!cancelled) setSenderProblem(null);
      } catch (e) {
        if (!cancelled) setSenderProblem(senderLoadProblem(e, isSessionUnlocked()));
      }
      if (cancelled) return;
      setSender(owner);
      if (!owner) return;
      try {
        if (!isNotesStoreUnlocked()) await initNotesStore(owner.passphrase, fp); // owner-scope: per-identity notes DB (P1#1)
        if (!cancelled) setStoreReady(true);
      } catch {
        if (!cancelled) setStoreReady(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [fp, identity]);

  useEffect(() => {
    void loadBook();
  }, [loadBook]);

  useEffect(() => {
    return subscribeContactChanges(() => {
      void loadBook();
    });
  }, [loadBook]);

  useEffect(() => {
    if (!storeReady) return;
    void loadThreads();
  }, [storeReady, loadThreads]);

  // A read that lands after the identity switched or the store locked is dropped (readIfStillOwner): the inbox stays mounted across a switch, and nothing of the old identity may reach this screen.
  const loadDeadLetters = useCallback(async () => {
    try {
      const got = await readIfStillOwner(ownerFp, async () => Promise.all([listDeadLetters(), getCantOpenSDismissedAt()]), notesStoreOwner);
      if (ownerNowRef.current !== ownerFp) return; // the identity on screen changed while this read was out: it is nobody's now
      if (got === null) {
        setDeadRows([]); // locked, switched or no owner: nothing, and nothing left over from before
        return;
      }
      setDeadRows(got[0]);
      setSDismissedAt(got[1]);
    } catch {
      if (ownerNowRef.current === ownerFp) setDeadRows([]); // locked mid-read: show nothing rather than a stale count
    }
  }, [ownerFp]);

  const loadJoinerNotice = useCallback(async () => {
    try {
      const got = await readIfStillOwner(ownerFp, () => readJoinerNotices(ownerFp), notesStoreOwner);
      if (ownerNowRef.current !== ownerFp) return; // the identity on screen changed while this read was out: it is nobody's now
      joinerSeenRef.current = got ? got.seen : null; // what Dismiss will cover: exactly what this read puts on screen
      setJoinerNotice(got ? composeJoinerReplyNotices(got.pending, got.expired, formatNoticeDay, Date.now(), got.expiredSpent) : []);
    } catch {
      if (ownerNowRef.current !== ownerFp) return;
      joinerSeenRef.current = null;
      setJoinerNotice([]); // an unreadable store shows nothing rather than a stale line
    }
  }, [ownerFp]);

  useEffect(() => {
    if (!storeReady) return;
    void loadDeadLetters();
    void loadJoinerNotice();
    const id = window.setInterval(() => {
      void loadDeadLetters();
      void loadJoinerNotice();
    }, DEAD_LETTER_REREAD_MS);
    const unsub = subscribeNoteArrivals(() => {
      void loadDeadLetters();
      void loadJoinerNotice();
    });
    return () => {
      window.clearInterval(id);
      unsub();
    };
  }, [storeReady, loadDeadLetters, loadJoinerNotice]);

  const dismissJoinerNoticeLines = async () => {
    const seen = joinerSeenRef.current;
    joinerSeenRef.current = null;
    setJoinerNotice([]);
    if (!seen) return;
    try {
      await dismissJoinerNotices(ownerFp, seen);
    } catch {
      /* not saved: the line comes back at the next read, which is the safe direction */
    }
  };

  const dismissCantOpenS = async () => {
    if (notesStoreOwner() !== ownerFp || ownerNowRef.current !== ownerFp) return; // the dismissal is written into whatever notes store is open: only this identity's, and only while it is the one on screen
    const now = new Date().toISOString();
    setSDismissedAt(now);
    try {
      await setCantOpenSDismissedAt(now);
    } catch {
      /* not saved: the line comes back next time the inbox loads, which is the safe direction */
    }
  };

  useEffect(() => {
    if (!storeReady) return;
    return subscribeNoteArrivals(() => {
      void loadThreads();
      void loadNotes(activeThreadId);
    });
  }, [storeReady, activeThreadId, loadThreads, loadNotes]);

  useEffect(() => {
    if (!storeReady) return;
    const tick = () => {
      void loadThreads();
      void loadNotes(activeThreadId);
    };
    const id = window.setInterval(tick, STORE_REREAD_MS);
    const onVis = () => {
      if (document.visibilityState === 'visible') tick();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      window.clearInterval(id);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [storeReady, activeThreadId, loadThreads, loadNotes]);

  const selected = useMemo(
    () => rows.find((c) => c.fingerprint === selectedFp) ?? null,
    [rows, selectedFp],
  );

  useEffect(() => {
    if (!selectedFp) return;
    const existing = threads.find(
      (t) => t.kind === 'direct' && t.participants.some((p) => p.fingerprint === selectedFp),
    );
    const nextId = existing?.thread_id ?? null;
    setActiveThreadId(nextId);
    void loadNotes(nextId);
  }, [selectedFp, threads, loadNotes]);

  useEffect(() => {
    if (wantFocus.length < 16) return;
    setSelectedFp(wantFocus);
    setMobilePane('thread');
    setStatus(null);
    setError(null);
  }, [wantFocus]);

  useEffect(() => {
    if (!storeReady || threads.length === 0) {
      if (threads.length === 0) setPreviews({});
      return;
    }
    const sig = threads.map((t) => `${t.thread_id}:${t.last_activity_at}`).join('|');
    if (sig === previewSig.current) return;
    previewSig.current = sig;
    let cancelled = false;
    void (async () => {
      const next: Record<string, string> = {};
      for (const thread of threads) {
        try {
          const list = await listNotesForThread(thread.thread_id);
          const last = list[list.length - 1];
          if (last) next[thread.thread_id] = previewLine(last.body);
        } catch {
          /* skip unread-less preview */
        }
      }
      if (!cancelled) setPreviews(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [storeReady, threads]);

  useLayoutEffect(() => {
    const el = timelineRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
  }, [notes, activeThreadId, sending]);

  const people = useMemo(
    () =>
      mergeFieldPeople({
        ownerFp: fp,
        threads,
        names,
        sendable,
        previews,
        extraFp: selectedFp || wantFocus || undefined,
        extraName: focusName,
      }),
    [fp, threads, names, sendable, previews, selectedFp, wantFocus, focusName],
  );

  const selectedSource = sealSources.get(selectedFp) ?? { fingerprint: selectedFp };
  const peerName = displayNameFor(selectedFp, names, focusName);

  // D2: is the triple ratchet running with this peer? READ-ONLY look at the session (no lock, no advance). Re-read when the thread
  // changes (a frame from them arrives as a note), so the line disappears once their app has sent us one. Unknown shows nothing.
  const [ratchetStatus, setRatchetStatus] = useState<PeerRatchetStatus>('unknown');
  const [peerHasRatchetKeys, setPeerHasRatchetKeys] = useState(false);
  const selPub = selected?.publicKeyArmored;
  const selKem = selected?.pqKemPublicKey;
  const selSig = selected?.pqSigPublicKey;
  useEffect(() => {
    if (!storeReady || !fp || !selectedFp || !selPub) {
      setRatchetStatus('unknown');
      setPeerHasRatchetKeys(false);
      return;
    }
    let cancelled = false;
    void (async () => {
      const [status, peer] = await Promise.all([
        peerRatchetStatus(fp, selectedFp),
        peerRatchetFromCard({ publicKeyArmored: selPub, pqKemPublicKey: selKem, pqSigPublicKey: selSig }),
      ]);
      if (cancelled) return;
      setRatchetStatus(status);
      setPeerHasRatchetKeys(peer !== null);
    })();
    return () => {
      cancelled = true;
    };
  }, [storeReady, fp, selectedFp, selPub, selKem, selSig, notes.length]);
  const visiblePeople = useMemo(
    () => filterFieldPeople(sortFieldPeople(people), query),
    [people, query],
  );

  useLayoutEffect(() => {
    draftRef.current = draft;
  }, [draft]);

  const bringBack = useCallback((owner: string, peer: string) => {
    if (!owner || !peer || draftRef.current !== '') return; // never over something newer
    const back = takeForBox(owner, peer);
    if (!back) return;
    draftRef.current = back.text;
    setDraft(back.text);
    setError(back.line);
  }, []);

  // Declared after draftRef's own effect: on a switch the box is already empty here.
  useLayoutEffect(() => {
    openRef.current = { owner: fp, peer: selectedFp };
    bringBack(fp, selectedFp);
    return () => { visitRef.current += 1; openRef.current = { owner: '', peer: '' }; };
  }, [fp, selectedFp, bringBack]);

  const onPickContact = (nextFp: string) => {
    if (nextFp === selectedFp) visitRef.current += 1; // the same person tapped again empties the box too
    setSelectedFp(nextFp);
    setMobilePane(nextFp ? 'thread' : 'people');
    setStatus(null);
    setError(null);
    setDraft('');
  };

  const sendBody = async (input: string, opts: { clearDraft: boolean; threadId?: string; again?: import('@/lib/messaging/types').NoteRecord; captureResult?: (result: Extract<SendNoteResult, { ok: true }>) => void }): Promise<SendAgainOutcome> => {
    setError(null);
    setStatus(null);
    const body = boundDisplayText(input, NOTES_BOUNDS.body);
    if (!body) {
      setError(NOTES_COPY.emptyBody);
      return 'definite-no';
    }
    if (!noteFits(body)) return 'definite-no';
    if (!selected) {
      setError(rows.length === 0 ? NOTES_COPY.noSendableContacts : NOTES_COPY.noContactSelected);
      return 'definite-no';
    }
    if (senderProblem) {
      setError(senderProblem.send);
      return 'definite-no';
    }
    if (!sender) {
      setError(NOTES_COPY.identityKeysMissing);
      return 'definite-no';
    }
    if (!sender.canonical) {
      setError(NOTES_COPY.needCanonical);
      return 'definite-no';
    }
    setBusy(true);
    setSending({ owner: fp, peer: selected.fingerprint, body });
    const visit = visitRef.current;
    const epoch = keptEpoch();
    const to = { owner: fp, peer: selected.fingerprint };
    try {
      const existing = threads.find(
        (t) => t.kind === 'direct' && t.participants.some((p) => p.fingerprint === selected.fingerprint),
      );
      const result = await sendNoteFromInbox({
        sender,
        ownerIdentity: identity,
        peerFingerprint: selected.fingerprint,
        peerPublicKeyArmored: selected.publicKeyArmored,
        peerPqKemPublicKey: selected.pqKemPublicKey, // HNDL: present ⇒ hybrid seal; absent ⇒ fail-closed skip
        peerPqSigPublicKey: selected.pqSigPublicKey,
        loadRecipientGate: async () => recipientGateFromBook(await getAllContacts(fp)),
        body,
        threadId: opts.threadId ?? existing?.thread_id,
        again: opts.again,
      });
      if (result.ok) opts.captureResult?.(result);
      setSending(null);
      if (!result.ok) {
        const outcome: SendAgainOutcome = sendAgainOutcome(result);
        if (result.kind === 'sent-not-saved') {
          if (!opts.again) {
            // Sent, not saved: do NOT keep it in the compose box (a second Send would deliver a duplicate); show it read-only instead.
            keepText(epoch, { ...to, text: body, line: NOTES_COPY.sentNotSaved, relayMayHaveIt: true });
            if (opts.clearDraft && visitRef.current === visit) setDraft('');
            return outcome;
          }
          return outcome;
        }
        if (opts.again) {
          // The note already has its own row, so a failed fresh try never parks the text as though it were still a draft.
          if (visitRef.current === visit) setError(outcome === 'unclear' ? NOTES_COPY.sendUnconfirmed : sendAgainNotSentLine(opts.again));
          return outcome;
        }
        // 'not-sent' (nothing left this device) and 'unconfirmed' (the relay may have it) both keep the draft in the box.
        if (visitRef.current === visit) {
          setError(result.error);
          return outcome;
        }
        // Another chat was opened meanwhile, so the box was emptied: the text waits for the person it was written to. After an unclear end it waits under the box.
        keepText(epoch, { ...to, text: body, line: result.error, relayMayHaveIt: result.kind === 'unconfirmed' });
        if (openRef.current.owner === to.owner && openRef.current.peer === to.peer) bringBack(to.owner, to.peer);
        return outcome;
      }
      const outcome: SendAgainOutcome = sendAgainOutcome(result);
      if (visitRef.current !== visit) {
        // The saved message says how it ended, in its own chat. Nothing on this screen is touched.
        emitNoteArrival({ note_id: result.note_id, thread_id: result.thread_id });
        return outcome;
      }
      if (!result.deposited) {
        if (opts.again) {
          setError(sendAgainNotSentLine(opts.again));
        } else if (result.waiting) {
          setStatus({ taken: result.deposited, text: NOTES_COPY.waiting });
          if (opts.clearDraft) setDraft('');
        } else if (result.refusedStatus === 413) {
          setStatus({ taken: result.deposited, text: NOTES_COPY.notSentTooLong });
        } else {
          // deposited:false without waiting = a final refusal (400/413) or the recipient was skipped (S14, no verified PQ KEM key).
          setStatus({ taken: result.deposited, text: notSentMessage(selected) });
          if (opts.clearDraft) setDraft('');
        }
      } else {
        if (opts.clearDraft) setDraft('');
        setStatus({ taken: result.deposited, text: NOTES_COPY.sentToRelay });
      }
      setActiveThreadId(result.thread_id);
      emitNoteArrival({ note_id: result.note_id, thread_id: result.thread_id });
      await loadThreads();
      if (visitRef.current === visit) await loadNotes(result.thread_id);
      return outcome;
    } finally {
      setSending(null);
      setBusy(false);
    }
  };

  const sendAgainOnce = async (n: import('@/lib/messaging/types').NoteRecord) => {
    if (!fp) return;
    let result: Awaited<ReturnType<typeof sendNotDeliveredAgainOnce>>;
    try {
      result = await sendNotDeliveredAgainOnce(n, {
        writeIfUnchanged: (next, expected) => putNoteIfUnchangedSinceRead(next, expected, fp, notesStoreGeneration()),
        reload: (threadId) => loadNotes(threadId),
        readNote: () => getNote(n.note_id),
        sendAgain: async (original) => {
          let sendAgainSealed: import('@/lib/messaging/types').NoteRecord['send_again_sealed'] | undefined;
          const outcome = await sendBody(original.body, {
            clearDraft: false,
            threadId: original.thread_id,
            again: original,
            captureResult: (sent) => { sendAgainSealed = sent.sendAgainSealed; },
          });
          return { outcome, ...(sendAgainSealed ? { sendAgainSealed } : {}) };
        },
      });
    } catch {
      result = 'write-failed';
    }
    if (result === 'offline') setError(sendAgainNotSentLine(n));
    if (result === 'write-failed') setSendAgainWriteFailed((rows) => ({ ...rows, [n.note_id]: true }));
  };

  const writeNoteRow = (next: NoteRecord, expected?: NoteRecord) => expected ? putNoteIfUnchangedSinceRead(next, expected, fp, notesStoreGeneration()) : Promise.resolve(false);

  const answerRetryAsk = async (n: NoteRecord, choice: 'keep' | 'remind') => {
    try {
      await writeNoteRow(answerRetryFloorAsk(n, choice, Date.now()), n);
    } finally {
      await loadNotes(n.thread_id);
    }
  };

  const dropWaitingOnce = async (n: NoteRecord) => {
    try {
      await dropWaitingNote(n, {
        listNotes: listWaitingStoredNotes,
        writeNote: writeNoteRow,
      });
    } finally {
      await loadNotes(n.thread_id);
    }
  };

  const onSend = async () => sendBody(draft, { clearDraft: true });

  const onComposeKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key !== 'Enter' || e.shiftKey) return;
    e.preventDefault();
    if (!busy) void onSend();
  };

  const cap = noteBodyCap();
  const draftBytes = noteBodyBytes(draft);
  const composeSizeLine = !noteFits(draft) ? NOTES_COPY.sizeOver(draftBytes - cap)
    : draftBytes >= cap * 0.8
      ? NOTES_COPY.sizeLeft(cap - draftBytes)
      : null;
  const sendDisabled = busy || !sender?.canonical || rows.length === 0 || !selected || !noteFits(draft);
  // Has THIS conversation's peer already sent us a verified receipt? Gates the "Awaiting delivery confirmation" promise (Hypatia #745).
  const peerReceipts = peerSendsReceipts(notes);

  const statusView = { nowMs: Date.now(), agentContact: !!selectedFp && peerIsAgent(threads, notes, selectedFp) };
  return (
    <section data-testid="notes-inbox" className="notes-field-shell" aria-label={NOTES_COPY.tabLabel}>
      <h2 className="sr-only">{NOTES_COPY.heading}</h2>

      {!sender && fp ? (
        <p role="alert" style={{ color: E.danger, fontSize: 13, margin: '0 0 12px' }}>
          {senderProblem?.notice ?? NOTES_COPY.identityKeysMissing}
        </p>
      ) : null}

      {sender && !sender.canonical ? (
        <p data-testid="notes-need-canonical" role="alert" style={{ color: E.danger, fontSize: 13, margin: '0 0 12px' }}>
          {NOTES_COPY.needCanonical}
        </p>
      ) : null}

      <div className="notes-field" data-testid="notes-field" data-pane={mobilePane}>
        <aside className="notes-field-people">
          <p
            style={{
              margin: 0,
              fontSize: 11,
              letterSpacing: '0.1em',
              textTransform: 'uppercase',
              color: E.muted,
            }}
          >
            {NOTES_COPY.fieldPeople}
          </p>

          {heldNotice ? (
            <div
              role="status"
              data-testid="notes-held-notice"
              style={{ border: `1px solid ${E.muted}`, borderRadius: 10, padding: '10px 12px', fontSize: 13, lineHeight: 1.45, color: E.text }}
            >
              <p data-testid="notes-held-text" style={{ margin: 0 }}>
                {heldNotice.text}
                {heldNotice.kept ? ` ${heldNotice.kept}` : ''}
              </p>
              {heldNotice.hint ? (
                <p data-testid="notes-held-hint" style={{ margin: '6px 0 0', color: E.muted }}>
                  {heldNotice.hint}
                </p>
              ) : null}
            </div>
          ) : null}

          {refusedNotice ? (
            <div
              role="status"
              data-testid="notes-poll-refused-notice"
              style={{ border: `1px solid ${E.muted}`, borderRadius: 10, padding: '10px 12px', fontSize: 13, lineHeight: 1.45, color: E.text }}
            >
              <p data-testid="notes-poll-refused-text" style={{ margin: 0 }}>
                {refusedNotice.text}
              </p>
              {refusedNotice.hint ? (
                <p data-testid="notes-poll-refused-hint" style={{ margin: '6px 0 0', color: E.muted }}>
                  {refusedNotice.hint}
                </p>
              ) : null}
            </div>
          ) : null}

          {joinerNotice.length > 0 ? (
            <div
              role="status"
              data-testid="notes-joiner-notice"
              style={{ border: `1px solid ${E.muted}`, borderRadius: 10, padding: '10px 12px', fontSize: 13, lineHeight: 1.45, color: E.text }}
            >
              {joinerNotice.map((line, i) => (
                <p key={i} style={{ margin: 0 }}>
                  {line}
                </p>
              ))}
              <button
                type="button"
                data-testid="notes-joiner-notice-dismiss"
                aria-label={NOTES_COPY.dismissJoinerNotice}
                onClick={() => void dismissJoinerNoticeLines()}
                style={{ marginTop: 4, background: 'none', border: 'none', padding: 0, color: E.muted, cursor: 'pointer', fontSize: 13 }}
              >
                {NOTES_COPY.dismiss}
              </button>
            </div>
          ) : null}

          {cantOpen.length > 0 ? (
            <div
              role="status"
              data-testid="notes-cant-open"
              style={{ border: `1px solid ${E.muted}`, borderRadius: 10, padding: '10px 12px', fontSize: 13, lineHeight: 1.45, color: E.text }}
            >
              {cantOpen.map((n) => (
                <div key={n.fingerprint ?? n.group} data-testid={`notes-cant-open-${n.group}`} style={{ margin: '0 0 6px' }}>
                  <p style={{ margin: 0 }}>{n.text}</p>
                  {n.group === 'R' && n.fingerprint && sendable.has(normalizeFingerprintHex(n.fingerprint)) ? (
                    <button
                      type="button"
                      data-testid="notes-cant-open-ask"
                      onClick={() => onPickContact(normalizeFingerprintHex(n.fingerprint ?? ''))}
                      style={{ marginTop: 4, background: 'none', border: 'none', padding: 0, color: E.accent, cursor: 'pointer', fontSize: 13 }}
                    >
                      {NOTES_COPY.cantOpenAsk}
                    </button>
                  ) : null}
                  {n.group === 'S' ? (
                    <button
                      type="button"
                      data-testid="notes-cant-open-dismiss"
                      onClick={() => void dismissCantOpenS()}
                      style={{ marginTop: 4, background: 'none', border: 'none', padding: 0, color: E.muted, cursor: 'pointer', fontSize: 13 }}
                    >
                      {NOTES_COPY.dismiss}
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}

          <label
            style={{
              display: 'block',
              fontSize: 11,
              letterSpacing: '0.08em',
              textTransform: 'uppercase',
              color: E.muted,
            }}
          >
            {NOTES_COPY.searchLabel}
            <input
              data-testid="notes-search"
              type="search"
              value={query}
              maxLength={NOTES_BOUNDS.name}
              placeholder={NOTES_COPY.searchPlaceholder}
              onChange={(e) => setQuery(e.target.value)}
              style={{ ...fieldStyle, marginTop: 8 }}
            />
          </label>

          {threads.length === 0 && people.length === 0 ? (
            <p data-testid="notes-inbox-empty" style={{ color: E.muted, fontSize: 13, margin: 0 }}>
              {NOTES_COPY.inboxEmpty}
            </p>
          ) : visiblePeople.length === 0 ? (
            <p data-testid="notes-search-empty" style={{ color: E.muted, fontSize: 13, margin: 0 }}>
              {NOTES_COPY.searchEmpty}
            </p>
          ) : (
            <ul data-testid="notes-thread-list" className="notes-chat-list">
              {visiblePeople.map((person) => {
                const active = person.fingerprint === selectedFp;
                const source = sealSources.get(person.fingerprint) ?? person;
                return (
                  <li key={person.fingerprint}>
                    <button
                      type="button"
                      className="notes-person"
                      data-active={active ? 'true' : 'false'}
                      data-testid={person.threadId ? `notes-thread-${person.threadId}` : `notes-person-${person.fingerprint}`}
                      onClick={() => onPickContact(person.fingerprint)}
                    >
                      <span className="notes-hex" aria-hidden="true">
                        {sealSourceOf(source) && <IdentitySeal fingerprint={sealSourceOf(source)} size={26} />}
                      </span>
                      <span style={{ minWidth: 0, flex: 1 }}>
                        <span style={{ display: 'block', fontSize: 15, fontWeight: 600, color: E.text }}>
                          {person.name}
                        </span>
                        <span style={{ display: 'block', fontSize: 13, color: E.dim, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {person.preview || NOTES_COPY.fieldPreviewEmpty}
                        </span>
                        {!active && keptPeers.has(person.fingerprint) ? (
                          <span data-testid="notes-kept-on-row" style={{ display: 'block', fontSize: 12, color: E.muted }}>
                            {NOTES_COPY.keptOnRow}
                          </span>
                        ) : null}
                      </span>
                      {person.lastAt ? (
                        <span data-testid="notes-list-when" style={{ fontSize: 11, color: E.dim, flexShrink: 0 }}>
                          {formatNoteListWhen(person.lastAt)}
                        </span>
                      ) : null}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}

          <label
            style={{
              display: 'block',
              fontSize: 11,
              letterSpacing: '0.08em',
              textTransform: 'uppercase',
              color: E.muted,
            }}
          >
            {NOTES_COPY.pickerLabel}
            <select
              data-testid="notes-contact-picker"
              value={selected && sendable.has(selected.fingerprint) ? selected.fingerprint : ''}
              onChange={(e) => onPickContact(e.target.value)}
              disabled={rows.length === 0}
              style={{ ...fieldStyle, marginTop: 8, color: E.text }}
            >
              <option value="">
                {rows.length === 0 ? NOTES_COPY.noSendableContacts : NOTES_COPY.pickerPlaceholder}
              </option>
              {rows.map((c) => (
                <option key={c.fingerprint} value={c.fingerprint}>
                  {c.name} · {formatFingerprintShort(c.fingerprint)}
                </option>
              ))}
            </select>
          </label>

          {rows.length === 0 ? (
            <p data-testid="notes-empty-book" style={{ color: E.danger, fontSize: 13, margin: 0 }}>
              {NOTES_COPY.noSendableContacts}
            </p>
          ) : null}
        </aside>

        <div className="notes-field-thread">
          <div className="notes-field-thread-head">
            <button
              type="button"
              data-testid="notes-field-back"
              className="ember-act notes-field-back"
              onClick={() => setMobilePane('people')}
              style={{
                fontFamily: E.fontSans,
                fontSize: 12,
                letterSpacing: '0.06em',
                textTransform: 'uppercase',
                color: E.accent,
                background: 'transparent',
                border: `1px solid ${E.border}`,
                borderRadius: 999,
                padding: '6px 10px',
                cursor: 'pointer',
              }}
            >
              {NOTES_COPY.fieldBack}
            </button>
            {selectedFp ? (
              <button
                type="button"
                className="notes-field-peer-hop"
                data-testid="notes-field-peer"
                aria-label={`Show ${peerName} in Galaxy`}
                onClick={() => onOpenGalaxy?.({ fingerprint: selectedFp, name: peerName })}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 12,
                  minWidth: 0,
                  flex: 1,
                  margin: 0,
                  padding: 0,
                  border: 'none',
                  background: 'transparent',
                  cursor: onOpenGalaxy ? 'pointer' : 'default',
                  textAlign: 'left',
                  font: 'inherit',
                  color: E.text,
                }}
              >
                <span className="notes-hex" aria-hidden="true">
                  {sealSourceOf(selectedSource) && <IdentitySeal fingerprint={sealSourceOf(selectedSource)} size={32} />}
                </span>
                <span style={{ minWidth: 0 }}>
                  <span style={{ display: 'block', fontSize: 16, fontWeight: 600, color: 'inherit' }}>
                    {peerName}
                  </span>
                  <span style={{ display: 'block', marginTop: 3, fontSize: 11, color: E.dim, fontFamily: E.fontMono }}>
                    {formatFingerprintShort(selectedFp)}
                  </span>
                </span>
              </button>
            ) : (
              <p data-testid="notes-field-peer" style={{ margin: 0, fontSize: 14, color: E.muted }}>
                {NOTES_COPY.fieldPick}
              </p>
            )}
          </div>

          {selected &&
          showRatchetOffLine({ canSend: !!selected.pqKemPublicKey, hasRatchetKeys: peerHasRatchetKeys, status: ratchetStatus }) ? (
            <p data-testid="notes-ratchet-off" style={{ margin: '6px 0 0', fontSize: 12, color: E.dim }}>
              {ratchetOffMessage(peerName)}
            </p>
          ) : null}

          {selectedFp && fp ? (
            <RatchetRows ownerFingerprint={fp} peerFingerprint={selectedFp} peerName={peerName} storeReady={storeReady} agentContact={peerIsAgent(threads, notes, selectedFp)} />
          ) : null}

          <div
            ref={timelineRef}
            data-testid="notes-timeline"
            className="notes-field-timeline"
          >
            {notes.map((n, i) => {
              const outbound = n.direction === 'outbound';
              const status = storedNoteStatus(n, statusView); // from the row and the clock: the same after a reload
              // Secondary hint under a deposited-but-unconfirmed outbound note. It PROMISES a receipt may come, so it is
              // gated twice: (1) PER-NOTE, only a note sent through the live flow (it carries receipt_nonce; Hypatia #172241 +
              // Flint #172222), and (2) PER-PEER, only a peer who has ALREADY sent us a verified receipt (Hypatia #745): our
              // agents never send receipts and a classical contact cannot, so for them the note keeps the bare floor
              // "Sent to the relay" and nothing implies a confirmation is coming. The hint disappears at graduation.
              const awaitingDelivery = showAwaitingHint({
                outbound,
                status,
                hasReceiptNonce: !!n.receipt_nonce,
                peerSendsReceipts: peerReceipts,
              });
              const day = formatNoteDay(n.sent_at);
              const prevDay = i > 0 ? formatNoteDay(notes[i - 1].sent_at) : '';
              return (
                <div key={n.note_id} style={{ display: 'contents' }}>
                  {day && day !== prevDay ? (
                    <p className="notes-day">{day}</p>
                  ) : null}
                  <article
                    className="notes-bubble"
                    data-testid={`notes-bubble-${n.note_id}`}
                    data-direction={n.direction}
                  >
                    <p className="notes-bubble-body" style={{ margin: '0 0 6px', whiteSpace: 'pre-wrap', fontSize: 14 }}>
                      {boundDisplayText(n.body, NOTES_BOUNDS.body)}
                    </p>
                    <MessageStatus status={status} time={formatNoteClock(n.sent_at)} sendAgainUsed={n.send_again_used === true} sendAgainLast={n.send_again_last} sendAgainWriteFailed={sendAgainWriteFailed[n.note_id] === true} onSendAgain={(status === 'not-delivered' || (status === 'not-sent' && n.dropped_waiting === true)) && n.send_again_used !== true && sendAgainWriteFailed[n.note_id] !== true ? () => void sendAgainOnce(n) : undefined} floorAsk={retryFloorAskVisible(n, statusView.nowMs)} onRetryKeep={() => void answerRetryAsk(n, 'keep')} onRetryRemind={() => void answerRetryAsk(n, 'remind')} onRetryDrop={() => void dropWaitingOnce(n)} maybeTaken={n.maybe_taken === true} />
                    {awaitingDelivery ? (
                      <p
                        data-testid="notes-awaiting-delivery"
                        style={{ margin: '2px 0 0', fontSize: 10, color: E.dim, opacity: 0.7, textAlign: 'right' }}
                      >
                        {NOTES_COPY.awaitingDelivery}
                      </p>
                    ) : null}
                  </article>
                </div>
              );
            })}
            {sendingHere ? (
              <article className="notes-bubble" data-testid="notes-sending" data-direction="outbound">
                <p className="notes-bubble-body" style={{ margin: '0 0 6px', whiteSpace: 'pre-wrap', fontSize: 14 }}>
                  {sendingHere.body}
                </p>
                <MessageStatus status="sending" time="" />
              </article>
            ) : null}
            {selectedFp && ownerFp ? <SentAgainLine key={`${ownerFp}|${selectedFp}`} ownerFingerprint={ownerFp} peerFingerprint={selectedFp} peerName={peerName} storeReady={storeReady} /> : null}
            {activeThreadId && notes.length === 0 && !sendingHere ? (
              <p data-testid="notes-thread-empty" style={{ color: E.muted, fontSize: 13 }}>
                {NOTES_COPY.threadEmpty}
              </p>
            ) : null}
            {!selectedFp ? (
              <p style={{ color: E.dim, fontSize: 13, margin: 'auto 0', textAlign: 'center' }}>
                {NOTES_COPY.fieldPick}
              </p>
            ) : null}
          </div>

          <div className="notes-field-compose">
            <label
              style={{
                display: 'block',
                fontSize: 11,
                letterSpacing: '0.08em',
                textTransform: 'uppercase',
                color: E.muted,
              }}
            >
              {NOTES_COPY.composeLabel}
              <textarea
                data-testid="notes-compose"
                value={draft}
                maxLength={NOTES_BOUNDS.body}
                placeholder={NOTES_COPY.composePlaceholder}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={onComposeKey}
                style={{ ...areaStyle, marginTop: 8 }}
              />
            </label>
            {composeSizeLine ? (
              <p
                data-testid="notes-size-status"
                role={!noteFits(draft) ? 'alert' : undefined}
                style={{ color: !noteFits(draft) ? E.danger : E.muted, fontSize: 12, margin: '6px 0 0' }}
              >
                {composeSizeLine}
              </p>
            ) : null}
            <div style={{ margin: '6px 0 8px' }}>
              <FirstVisitHint id="chat-compose" label="Send keys">
                {NOTES_COPY.composeHint}
              </FirstVisitHint>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
              <button
                type="button"
                className="ember-act"
                data-flash={busy ? 'busy' : undefined}
                data-testid="notes-send-btn"
                onClick={() => void onSend()}
                disabled={sendDisabled}
                style={{ ...primaryBtn, opacity: sendDisabled ? 0.6 : 1 }}
              >
                {busy ? NOTES_COPY.sendingAction : NOTES_COPY.sendAction}
              </button>
              {selectedFp && !selected ? (
                <p style={{ margin: 0, fontSize: 12, color: E.muted }}>
                  {NOTES_COPY.contactNotSendable}
                </p>
              ) : null}
            </div>
            {keptHere.map((k) => (
              <div key={k.id} data-testid="notes-unsaved" role="alert" style={{ margin: '10px 0 0' }}>
                <p style={{ color: E.danger, fontSize: 13, margin: '0 0 6px' }}>{lineBesideText(k.line)}</p>
                <textarea
                  readOnly
                  data-testid="notes-unsaved-text"
                  aria-label={NOTES_COPY.unsavedTextLabel}
                  value={k.text}
                  onFocus={(e) => e.currentTarget.select()}
                  rows={3}
                  style={{ width: '100%', boxSizing: 'border-box', fontSize: 13 }}
                />
                <button type="button" data-testid="notes-unsaved-dismiss" onClick={() => forgetText(k.id)} style={{ marginTop: 6 }}>
                  {NOTES_COPY.dismiss}
                </button>
              </div>
            ))}
            {error ? (
              <p data-testid="notes-error" role="alert" style={{ color: E.danger, fontSize: 13, margin: '10px 0 0' }}>
                {error}
              </p>
            ) : null}
            {status ? <SendLine taken={status.taken} text={status.text} /> : null}
          </div>
        </div>
      </div>
    </section>
  );
}
