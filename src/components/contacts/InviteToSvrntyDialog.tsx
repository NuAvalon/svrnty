'use client';

/**
 * Invite to SVRNTY — asks how to send (link vs QR).
 *
 * When they join FROM THIS invite, this classical row
 * should become their living SVRNTY contact (same person, now keyed).
 * Glass only sends the owner's signed share short-link today — we do not
 * bind the join back onto this row. Fleet owns invite→join correlation
 * (pending joiner, reach ACL). Until that wire exists, use Link to SVRNTY
 * once you have their fingerprint + public key.
 */

import { useEffect, useRef, useState, type CSSProperties } from 'react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { SimpleQRCode } from '@/components/SimpleQRCode';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { hasNativeContacts, pickContact, type PickedContact } from '@/lib/android/contacts';
import { buildInviteDeepLinks } from '@/lib/android/local-radio-prefs';
import { shouldPrepareInviteOnOpenTransition } from './invite-prepare';

export type InviteSendChannel = 'link' | 'qr';

export type InviteToSvrntyDialogProps = {
  open: boolean;
  contactName: string;
  inviteUrl: string | null;
  loading?: boolean;
  error?: string | null;
  onClose: () => void;
  onPrepare?: () => void | Promise<void>;
};

const btn: CSSProperties = {
  fontFamily: E.fontSans,
  fontSize: 13,
  padding: '8px 14px',
  borderRadius: 10,
  cursor: 'pointer',
  border: `1px solid ${E.border}`,
  background: 'transparent',
  color: E.text,
};

export function InviteToSvrntyDialog({
  open,
  contactName,
  inviteUrl,
  loading,
  error,
  onClose,
  onPrepare,
}: InviteToSvrntyDialogProps) {
  const [channel, setChannel] = useState<InviteSendChannel | null>(null);
  const [copied, setCopied] = useState(false);
  const [pickedPhonebook, setPickedPhonebook] = useState<PickedContact | null>(null);
  const [phonebookBusy, setPhonebookBusy] = useState(false);

  const prevOpenRef = useRef(false);
  useEffect(() => {
    const prepare = shouldPrepareInviteOnOpenTransition(prevOpenRef.current, open);
    prevOpenRef.current = open;
    if (!open) {
      setChannel(null);
      setCopied(false);
      setPickedPhonebook(null);
      setPhonebookBusy(false);
      return;
    }
    if (prepare) void onPrepare?.();
  }, [open, onPrepare]);

  const pickPhonebook = async () => {
    setPhonebookBusy(true);
    try {
      const picked = await pickContact();
      if (picked && !picked.cancelled) setPickedPhonebook(picked);
    } finally {
      setPhonebookBusy(false);
    }
  };

  const inviteDeepLinks = pickedPhonebook && inviteUrl
    ? buildInviteDeepLinks(pickedPhonebook, inviteUrl)
    : [];

  const copyLink = async () => {
    if (!inviteUrl) return;
    try {
      await navigator.clipboard.writeText(inviteUrl);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) onClose(); }}>
      <DialogContent
        className="sm:max-w-md"
        style={{ fontFamily: E.fontSans, background: E.surfaceSolid, borderColor: E.border }}
      >
        <DialogHeader>
          <DialogTitle style={{ color: E.text, fontFamily: E.fontSans }}>
            Invite {contactName || 'contact'} to SVRNTY
          </DialogTitle>
          <DialogDescription style={{ color: E.muted, fontSize: 13, lineHeight: 1.5 }}>
            This sends them your signed card (same QR/link as Share identity). Joining from
            this invite should attach to this contact — that bind is a fleet wire, not on
            the glass yet. Once you have their fingerprint and public key, use Link to SVRNTY.
          </DialogDescription>
        </DialogHeader>

        {hasNativeContacts() ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12 }}>
            <button
              type="button"
              data-testid="invite-pick-phonebook"
              style={btn}
              disabled={phonebookBusy}
              onClick={() => void pickPhonebook()}
            >
              {phonebookBusy ? 'Opening phonebook…' : 'Pick from phonebook'}
            </button>
            {pickedPhonebook ? (
              <div
                data-testid="invite-phonebook-target"
                style={{
                  padding: 10,
                  borderRadius: 10,
                  border: `1px solid ${E.border}`,
                  background: E.surface,
                }}
              >
                <p style={{ margin: '0 0 8px', fontSize: 12, color: E.text }}>
                  Invite target: {pickedPhonebook.name || 'Unnamed phonebook contact'}
                </p>
                {inviteDeepLinks.length > 0 ? (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 8 }}>
                    {inviteDeepLinks.map((link) => (
                      <a
                        key={`${link.kind}:${link.href}`}
                        data-testid={`invite-phonebook-${link.kind}`}
                        href={link.href}
                        style={{
                          fontSize: 12,
                          color: E.accent,
                          textDecoration: 'none',
                          border: `1px solid ${E.borderLit}`,
                          borderRadius: 8,
                          padding: '5px 8px',
                        }}
                      >
                        {link.label}
                      </a>
                    ))}
                  </div>
                ) : inviteUrl ? (
                  <p style={{ margin: '0 0 8px', fontSize: 12, color: E.dim }}>
                    No safe SMS or email target found in this phonebook entry.
                  </p>
                ) : (
                  <p style={{ margin: '0 0 8px', fontSize: 12, color: E.dim }}>
                    Invite links appear once the signed invite URL is ready.
                  </p>
                )}
                <p style={{ margin: 0, fontSize: 11, lineHeight: 1.45, color: E.muted }}>
                  Phonebook data is used for invite targeting only — it never creates a SVRNTY
                  contact without their verified fingerprint and public key.
                </p>
              </div>
            ) : null}
          </div>
        ) : null}

        {!channel ? (
          loading ? (
            <p style={{ color: E.muted, fontSize: 13 }}>Preparing invite…</p>
          ) : error ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <p style={{ color: E.danger, fontSize: 13, margin: 0 }}>{error}</p>
              <button
                type="button"
                data-testid="invite-retry"
                style={{ ...btn, color: E.accent, borderColor: E.borderLit }}
                disabled={loading}
                onClick={() => void onPrepare?.()}
              >
                Retry
              </button>
            </div>
          ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, padding: '8px 0' }}>
            <button
              type="button"
              style={{ ...btn, borderColor: E.borderLit, color: E.accent }}
              onClick={() => setChannel('link')}
            >
              Send as link
            </button>
            <button type="button" style={btn} onClick={() => setChannel('qr')}>
              Show QR code
            </button>
          </div>
          )
        ) : loading ? (
          <p style={{ color: E.muted, fontSize: 13 }}>Preparing invite…</p>
        ) : error ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <p style={{ color: E.danger, fontSize: 13, margin: 0 }}>{error}</p>
            <button
              type="button"
              data-testid="invite-retry"
              style={{ ...btn, color: E.accent, borderColor: E.borderLit }}
              disabled={loading}
              onClick={() => void onPrepare?.()}
            >
              Retry
            </button>
          </div>
        ) : !inviteUrl ? (
          <p style={{ color: E.muted, fontSize: 13 }}>No invite URL yet.</p>
        ) : channel === 'qr' ? (
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
            <SimpleQRCode value={inviteUrl} size={200} />
            <p style={{ margin: 0, fontSize: 11, color: E.dim, textAlign: 'center', wordBreak: 'break-all' }}>
              {inviteUrl}
            </p>
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <code
              style={{
                display: 'block',
                padding: 12,
                borderRadius: 10,
                border: `1px solid ${E.border}`,
                background: E.inputBg,
                fontSize: 11,
                color: E.text,
                wordBreak: 'break-all',
                fontFamily: E.fontMono,
              }}
            >
              {inviteUrl}
            </code>
            <button
              type="button"
              style={{ ...btn, color: E.accent, borderColor: E.borderLit }}
              onClick={() => void copyLink()}
            >
              {copied ? 'Copied' : 'Copy link'}
            </button>
          </div>
        )}

        <DialogFooter className="gap-2">
          {channel ? (
            <button type="button" style={btn} onClick={() => setChannel(null)}>
              Back
            </button>
          ) : null}
          <button type="button" style={btn} onClick={onClose}>
            Close
          </button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
