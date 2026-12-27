'use client';

/**
 * CUR-1 — revise a contact method + pick shared-with recipients + Send update.
 * Solar Ember UI only. Wire broadcast is the seam (see contact-method-send.ts).
 */

import { useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import type { MethodKind } from './SovereignIdentityCard';
import {
  methodKindLabel,
  sendContactMethodUpdate,
  type ContactMethodSendFn,
  type ContactMethodSendResult,
} from './contact-method-send';
import { historyForSend, recordMethodRevision, METHOD_HISTORY_ROW } from './method-history';
import { LOCAL_METHODS_ROW } from './local-methods';
import { OWNER_DATA_COPY, refusedDraftLine, refusedSaveLine } from './owner-data-copy';
import { StartOverNotice } from './StartOverNotice';
import { readOwnerRow, whenOwnerRowWritten } from '@/lib/identity/owner-data';
import { methodSaveFailureMessage, methodSendFailureMessage } from './method-revise-copy';
import { METHOD_SAVE_FAILED } from './method-revise-copy'; // a sealed draft write that did not commit: the same save sentence, with no error to classify
import { METHOD_VALUE_TOO_LONG } from './method-revise-copy';
import { cleanMethodValue, methodValueProblem } from '@/lib/contacts/method-send-delta';
import { solarEmber as E } from '../recovery/solar-ember';

export type AudienceContact = {
  fingerprint: string;
  name: string;
  /** Prefer contacts with a pubkey (encrypt targets when send is wired). */
  public_key?: string;
  trusted?: boolean;
  /** Owner-local group labels (never on the wire). */
  tags?: string[];
};

export type ContactMethodReviseDialogProps = {
  open: boolean;
  kind: MethodKind;
  initialValue?: string;
  contacts: AudienceContact[];
  /** Owner fingerprint — used to append CUR-2 local method-history drafts. */
  ownerFingerprint?: string;
  /** Pre-select these fingerprints (e.g. focused Trust Map peer). */
  preselectedFingerprints?: string[];
  onClose: () => void;
  /** Persist draft locally (email → identity; signal/site → local_methods bag). */
  onLocalSave: (kind: MethodKind, value: string) => void | Promise<void>;
  /** Fired after a local history row is appended (CUR-2 panel refresh). */
  onHistoryChange?: () => void;
  sendFn?: ContactMethodSendFn;
};

export function ContactMethodReviseDialog({
  open,
  kind,
  initialValue = '',
  contacts,
  ownerFingerprint,
  preselectedFingerprints,
  onClose,
  onLocalSave,
  onHistoryChange,
  sendFn = sendContactMethodUpdate,
}: ContactMethodReviseDialogProps) {
  const [value, setValue] = useState(initialValue);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<ContactMethodSendResult | null>(null);
  const [localNote, setLocalNote] = useState<string | null>(null);
  const [notInHistory, setNotInHistory] = useState(false); // the save just done has no history entry
  const saveCount = useRef(0);
  const [noRecord, setNoRecord] = useState(false); // the send now running, or just done, has no history entry
  const sendCount = useRef(0);
  const primed = useRef(false);

  const sorted = useMemo(() => {
    return [...contacts]
      .map((c) => ({
        ...c,
        fingerprint: (c.fingerprint || '').trim(),
        name: c.name || 'Unnamed',
      }))
      .filter((c) => c.fingerprint.length > 0)
      .sort((a, b) => {
        const ta = a.trusted ? 0 : 1;
        const tb = b.trusted ? 0 : 1;
        if (ta !== tb) return ta - tb;
        return a.name.localeCompare(b.name);
      });
  }, [contacts]);

  useEffect(() => {
    if (!open) {
      primed.current = false;
      return;
    }
    // Prime once per open. A successful save updates the card, which would
    // otherwise wipe the Saved/Sent flash via initialValue/contacts changing.
    if (primed.current) return;
    primed.current = true;
    setValue(initialValue);
    setStatus(null);
    setLocalNote(null);
    const preset = new Set<string>();
    const seed = (preselectedFingerprints ?? []).filter((fp) => typeof fp === 'string' && fp.trim());
    if (seed.length > 0) {
      for (const fp of seed) preset.add(fp.trim());
    } else {
      // Default: trusted peers with a public key (honest encrypt targets later).
      for (const c of contacts) {
        const fp = (c.fingerprint || '').trim();
        if (fp && c.trusted && c.public_key) preset.add(fp);
      }
    }
    setSelected(preset);
  }, [open, initialValue, preselectedFingerprints, contacts]);

  const toggle = (fp: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(fp)) next.delete(fp);
      else next.add(fp);
      return next;
    });
  };

  const selectTrusted = () => {
    const next = new Set<string>();
    for (const c of contacts) {
      if (c.trusted) next.add(c.fingerprint);
    }
    setSelected(next);
  };

  const clearAll = () => setSelected(new Set());

  const knownGroups = useMemo(() => {
    const set = new Set<string>();
    for (const c of contacts) {
      for (const t of c.tags || []) {
        const v = t.trim();
        if (v) set.add(v);
      }
    }
    return [...set].sort((a, b) => a.localeCompare(b));
  }, [contacts]);

  const selectGroup = (tag: string) => {
    const next = new Set<string>();
    for (const c of contacts) {
      if ((c.tags || []).includes(tag)) next.add(c.fingerprint);
    }
    setSelected(next);
  };

  // Resolves to false only when there was something to record and the log does not keep it. Nothing to record counts as kept.
  const recordHistory = (recipients: string[], next: string): Promise<boolean> => {
    if (!ownerFingerprint) return Promise.resolve(true);
    const prev = (initialValue || '').trim();
    if (!next || next === prev) return Promise.resolve(true);
    const kept = recordMethodRevision(ownerFingerprint, {
      kind: kind as 'email' | 'signal' | 'site',
      value: next,
      previousValue: prev || undefined,
      recipientFingerprints: recipients,
      note: recipients.length ? 'Sent update to selected contacts' : 'Saved locally',
    });
    onHistoryChange?.();
    return kept;
  };

  // The history (and the signal / site drafts) are sealed and open only once loaded after unlock. Until then nothing is saved AND nothing is sent:
  // a send whose record of who was told could not be kept would be a half-done action.
  // One exception: a history that can't be opened here may never open again, and the owner must still be able to save a new number and tell people about it. Then the save or the
  // send goes on, nothing is written over the history, and the line after it says what it doesn't hold.
  // Returns the refusal line of the first row that is not open, or null when every row this save writes is open. The typed text is never cleared by a refusal.
  const ownerDataBlock = (): string | null => {
    if (!ownerFingerprint) return null; // no owner: no history is recorded (recordHistory returns early)
    const history = readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).state;
    if (historyForSend(history) === 'wait') return refusedSaveLine(history);
    if (kind === 'signal' || kind === 'site') {
      const drafts = readOwnerRow(LOCAL_METHODS_ROW, ownerFingerprint).state;
      if (drafts !== 'ok') return refusedDraftLine(drafts);
    }
    return null;
  };

  const handleSaveLocal = async () => {
    setNotInHistory(false);
    const blocked = ownerDataBlock();
    if (blocked !== null) {
      setLocalNote(blocked);
      return;
    }
    const thisSave = ++saveCount.current;
    setBusy(true);
    setLocalNote(null);
    const cleaned = cleanMethodValue(kind, value); // what is saved is exactly what a later send would sign
    if (!cleaned) { setBusy(false); return; } // only invisible marks: nothing to save, and never a clear
    if (methodValueProblem(kind, cleaned)) {
      setLocalNote(METHOD_VALUE_TOO_LONG);
      setBusy(false);
      return;
    }
    try {
      await onLocalSave(kind, cleaned);
      const kept = recordHistory([], cleaned);
      let landed = true;
      if (kind === 'signal' || kind === 'site') {
        // Signal / site drafts are sealed: "locked" is said only once that sealed write has COMMITTED, never before.
        const sealed = ownerFingerprint ? await whenOwnerRowWritten(LOCAL_METHODS_ROW, ownerFingerprint) : false;
        landed = sealed;
        setLocalNote(sealed ? OWNER_DATA_COPY.savedLocked : METHOD_SAVE_FAILED);
      } else {
        // The email lives on the identity record, which is not sealed: it keeps the plain line.
        setLocalNote('Saved on this device.');
      }
      setBusy(false);
      if (!(await kept) && landed && thisSave === saveCount.current) setNotInHistory(true); // the save landed; only its entry didn't
    } catch (e) {
      setLocalNote(methodSaveFailureMessage(e));
      setBusy(false);
    }
  };

  const handleSend = async () => {
    setNotInHistory(false);
    setStatus(null); // the result of an earlier send must not stand over a refusal
    const history = ownerFingerprint ? historyForSend(readOwnerRow(METHOD_HISTORY_ROW, ownerFingerprint).state) : 'record';
    if (history === 'wait') {
      setLocalNote(OWNER_DATA_COPY.sendNotOpen);
      return;
    }
    const blocked = ownerDataBlock();
    if (blocked !== null) {
      setLocalNote(blocked);
      return;
    }
    const skipRecord = history === 'skip';
    setNoRecord(skipRecord);
    const thisSend = ++sendCount.current;
    setBusy(true);
    setStatus(null);
    const cleaned = cleanMethodValue(kind, value); // the card, the history and the wire all carry this one value
    if (!cleaned) { setBusy(false); return; } // only invisible marks: nothing to send, and never a clear to everyone
    if (methodValueProblem(kind, cleaned)) {
      setStatus({ ok: false, reason: 'error', message: METHOD_VALUE_TOO_LONG }); // refused here, never at every recipient
      setBusy(false);
      return;
    }
    try {
      // Always persist draft first so the card reflects the revise.
      await onLocalSave(kind, cleaned);
      const recipients = [...selected];
      const kept = skipRecord ? Promise.resolve(true) : recordHistory(recipients, cleaned);
      const result = await sendFn({
        kind,
        value: cleaned,
        recipientFingerprints: recipients,
      });
      if (result.ok) {
        setStatus(result); // the result never waits for the disk
        setBusy(false);
        if (!(await kept) && thisSend === sendCount.current) setNoRecord(true); // a late answer never marks a newer send
        return;
      }
      setStatus(result);
      setBusy(false);
    } catch (e) {
      setStatus({ ok: false, reason: 'error', message: methodSendFailureMessage(e) });
      setBusy(false);
    }
  };

  const nothingToSave = !cleanMethodValue(kind, value); // a field of only invisible marks looks empty, so it is treated as empty
  const label = methodKindLabel(kind);
  const wireNote =
    'The contacts you pick get an encrypted, signed update — they see the change without you resharing your card.';

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        // Controlled: only close when Radix requests it — never unmount on open.
        if (!next) onClose();
      }}
    >
      <DialogContent
        className="max-w-md border-[var(--se-border)] bg-[var(--se-surface-solid)] text-[var(--se-text)] sm:rounded-2xl"
        style={{ fontFamily: E.fontSans }}
      >
        <DialogHeader>
          <DialogTitle style={{ color: E.text, fontFamily: E.fontSans }}>
            Revise {label}
          </DialogTitle>
          <DialogDescription style={{ color: E.muted, fontSize: 13, lineHeight: 1.5 }}>
            Update your living contact method, then choose who to notify. This is your send list for
            this update — not a claim about who already holds your card.
          </DialogDescription>
        </DialogHeader>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            <span
              style={{
                fontSize: 10,
                letterSpacing: '0.14em',
                textTransform: 'uppercase',
                color: E.dim,
              }}
            >
              {label}
            </span>
            <input
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={
                kind === 'email'
                  ? 'you@example.com'
                  : kind === 'signal'
                    ? '+1… or Signal username'
                    : 'https://…'
              }
              spellCheck={false}
              style={{
                background: E.inputBg,
                border: `1px solid ${E.border}`,
                borderRadius: 10,
                padding: '10px 12px',
                color: E.text,
                fontFamily: kind === 'site' || kind === 'signal' ? E.fontMono : E.fontSans,
                fontSize: 14,
                outline: 'none',
              }}
            />
            <span style={{ fontSize: 11, color: E.dim, lineHeight: 1.4 }}>{wireNote}</span>
          </label>

          <div>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 8,
                marginBottom: 8,
              }}
            >
              <span
                style={{
                  fontSize: 10,
                  letterSpacing: '0.14em',
                  textTransform: 'uppercase',
                  color: E.dim,
                }}
              >
                Shared with · notify
              </span>
              <span style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  onClick={selectTrusted}
                  style={ghostBtn}
                >
                  Trusted
                </button>
                <button type="button" onClick={clearAll} style={ghostBtn}>
                  Clear
                </button>
              </span>
            </div>

            {knownGroups.length > 0 ? (
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: 6,
                  marginBottom: 8,
                  alignItems: 'center',
                }}
              >
                <span style={{ fontSize: 10, color: E.dim, fontFamily: E.fontSans }}>Groups:</span>
                {knownGroups.map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    onClick={() => selectGroup(tag)}
                    title={`Notify everyone tagged “${tag}” (local group)`}
                    style={{
                      ...ghostBtn,
                      padding: '3px 8px',
                      fontSize: 11,
                      color: E.muted,
                    }}
                  >
                    {tag}
                  </button>
                ))}
              </div>
            ) : null}

            <div
              style={{
                maxHeight: 200,
                overflowY: 'auto',
                borderRadius: 12,
                border: `1px solid ${E.border}`,
                background: E.inputBg,
              }}
            >
              {sorted.length === 0 ? (
                <p style={{ margin: 0, padding: 14, fontSize: 12, color: E.muted }}>
                  No contacts yet. Share your card first — then you can notify people who hold it.
                </p>
              ) : (
                sorted.map((c) => {
                  const checked = selected.has(c.fingerprint);
                  return (
                    <label
                      key={c.fingerprint}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 10,
                        padding: '10px 12px',
                        borderBottom: `1px solid ${E.border}`,
                        cursor: 'pointer',
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggle(c.fingerprint)}
                        style={{ accentColor: 'var(--se-accent)' }}
                      />
                      <span style={{ flex: 1, minWidth: 0 }}>
                        <span
                          style={{
                            display: 'block',
                            fontSize: 13,
                            color: E.text,
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          {c.name || 'Unnamed'}
                          {c.trusted ? (
                            <span style={{ color: E.accent, marginLeft: 6, fontSize: 10 }}>
                              trusted
                            </span>
                          ) : null}
                        </span>
                        <span
                          style={{
                            display: 'block',
                            fontSize: 10,
                            color: E.dim,
                            fontFamily: E.fontMono,
                          }}
                        >
                          {c.fingerprint.slice(0, 12)}…
                          {!c.public_key ? ' · no pubkey yet' : ''}
                        </span>
                      </span>
                    </label>
                  );
                })
              )}
            </div>
            <p style={{ margin: '8px 0 0', fontSize: 11, color: E.dim }}>
              {selected.size} selected
            </p>
          </div>

          {(status || localNote) && (
            <p
              style={{
                margin: 0,
                fontSize: 12,
                lineHeight: 1.5,
                color: status && !status.ok ? E.danger : E.muted,
              }}
            >
              {status ? status.message : localNote}
              {!status && notInHistory ? (
                <span data-testid="change-not-recorded" style={{ display: 'block', marginTop: 4 }}>
                  {OWNER_DATA_COPY.changeNotRecorded}
                </span>
              ) : null}
              {noRecord && status?.ok && status.status === 'sent' ? (
                <span data-testid="record-not-kept" style={{ display: 'block', marginTop: 4 }}>
                  {OWNER_DATA_COPY.recordNotKept}
                </span>
              ) : null}
            </p>
          )}
          {open && ownerFingerprint && (kind === 'signal' || kind === 'site') ? <StartOverNotice key={`drafts:${ownerFingerprint}`} row="local-methods" ownerFingerprint={ownerFingerprint} /> : null}
          {open && ownerFingerprint ? <StartOverNotice key={`history:${ownerFingerprint}`} row="method-history" ownerFingerprint={ownerFingerprint} /> : null}
        </div>

        <DialogFooter className="gap-2 sm:gap-2">
          <button type="button" className="ember-act" onClick={onClose} disabled={busy} style={ghostBtnWide}>
            Close
          </button>
          <button
            type="button"
            className="ember-act"
            data-flash={busy ? 'busy' : status?.ok ? 'ok' : undefined}
            onClick={() => void handleSend()}
            disabled={busy || selected.size === 0 || nothingToSave}
            title={
              selected.size === 0
                ? 'Pick someone to notify, or Save locally'
                : 'Send an encrypted, signed update to the selected contacts'
            }
            style={{
              ...ghostBtnWide,
              opacity: busy || selected.size === 0 || nothingToSave ? 0.45 : 1,
            }}
          >
            {busy ? 'Sending…' : status?.ok ? 'Sent' : 'Send update'}
          </button>
          <button
            type="button"
            className="ember-act"
            data-flash={busy ? 'busy' : localNote ? 'ok' : undefined}
            onClick={() => void handleSaveLocal()}
            disabled={busy || nothingToSave}
            style={{
              ...primaryBtn,
              opacity: busy || nothingToSave ? 0.6 : 1,
            }}
          >
            {busy ? 'Saving…' : localNote ? 'Saved' : 'Save locally'}
          </button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

const ghostBtn: CSSProperties = {
  background: 'transparent',
  border: `1px solid ${E.border}`,
  color: E.muted,
  borderRadius: 8,
  padding: '4px 8px',
  fontSize: 11,
  cursor: 'pointer',
  fontFamily: E.fontSans,
};

const ghostBtnWide: CSSProperties = {
  ...ghostBtn,
  padding: '8px 12px',
  fontSize: 12,
};

const primaryBtn: CSSProperties = {
  background: 'color-mix(in srgb, var(--se-accent) 18%, transparent)',
  border: `1px solid ${E.borderLit}`,
  color: E.accent,
  borderRadius: 8,
  padding: '8px 14px',
  fontSize: 12,
  cursor: 'pointer',
  fontFamily: E.fontSans,
  fontWeight: 600,
};
