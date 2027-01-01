'use client';

// Sovereign Identity card — Solar Ember home surface.
// UI-only: renders existing identity fields. "Revise" is an L1 stub (no broadcast crypto).

import { useState, type ReactNode } from 'react';
import { IdentitySeal } from './IdentitySeal';
import { solarEmber as E, solarGlass } from '../recovery/solar-ember';
import { downloadOwnVCard } from '@/lib/contacts/own-vcard';
import { CardActionMenu, CardMenuItem } from '@/components/ui/CardActionMenu';
import { OwnerLensPicker } from '@/components/identity/OwnerLensPicker';

export type MethodKind = 'email' | 'signal' | 'site';

export type IdentityCardMethod = {
  id?: string;
  kind: string;
  label: string;
  value?: string;
};

export type IdentityCardLens = {
  id: string;
  name: string;
  isDefault?: boolean;
};

export interface SovereignIdentityCardProps {
  name: string;
  fingerprint: string;
  /** Optional local label. There is no public directory handle. */
  handle?: string;
  email?: string;
  signal?: string;
  site?: string;
  /** Short line under the name for this face. */
  note?: string;
  /** Active lens name — painted on the card chrome. */
  lensName?: string;
  /** Set when the stored card can't be opened here: said in the place of the lens picker, and no lens is shown or chosen. */
  closedLine?: string;
  /** When set, these rows replace the classic email/Signal/site trio. */
  methods?: IdentityCardMethod[];
  lenses?: IdentityCardLens[];
  selectedLensId?: string;
  onSelectLens?: (id: string) => void;
  onEditLenses?: () => void;
  hasPqKeys?: boolean;
  onRevise?: (kind: MethodKind) => void;
  /** Open Share Identity (moved from Contacts). */
  onShareIdentity?: () => void;
  /** Download this lens as a .vcf. */
  onExportVcf?: (lensId: string) => void;
  /** Extra overflow-menu rows (vault, backup). Closed via the callback. */
  extraActions?: (close: () => void) => ReactNode;
}

export function formatKeyGroups(fp: string): string {
  const hex = fingerprintCopyText(fp);
  if (!hex) return '----';
  const groups = hex.match(/.{1,4}/g) || [];
  return groups.join(' ');
}

/** What the copy action puts on the clipboard: the stored fingerprint as plain lowercase hex — every character, no separators, no cap. */
export function fingerprintCopyText(fp: string): string {
  return String(fp || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
}

function maskSignal(value: string): string {
  const digits = value.replace(/\D/g, '');
  if (digits.length >= 4) {
    return `+${digits.length > 10 ? digits[0] : '1'} ••• ••• ${digits.slice(-4)}`;
  }
  return value;
}

function MethodIcon({ kind }: { kind: string }) {
  const stroke = E.accent;
  const common = { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', stroke, strokeWidth: 1.5, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const };
  if (kind === 'email') {
    return (
      <svg {...common}>
        <rect x="3" y="5" width="18" height="14" rx="2" />
        <path d="M3 7l9 6 9-6" />
      </svg>
    );
  }
  if (kind === 'signal' || kind === 'phone' || kind === 'whatsapp' || kind === 'telegram') {
    return (
      <svg {...common}>
        <path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.13.81.36 1.6.68 2.34a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.74-1.74a2 2 0 0 1 2.11-.45c.74.32 1.53.55 2.34.68A2 2 0 0 1 22 16.92z" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
    </svg>
  );
}

function MethodRow({
  kind,
  label,
  value,
  emptyHint,
  onRevise,
}: {
  kind: string;
  label: string;
  value?: string;
  emptyHint: string;
  onRevise?: () => void;
}) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        padding: '5px 8px',
        borderRadius: 10,
        background: E.inputBg,
        border: `1px solid ${E.border}`,
      }}
    >
      <div
        style={{
          width: 22,
          height: 22,
          borderRadius: 8,
          border: `1px solid ${E.borderLit}`,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          flexShrink: 0,
          background: 'color-mix(in srgb, var(--se-accent) 8%, transparent)',
        }}
      >
        <MethodIcon kind={kind} />
      </div>
      <div style={{ flex: 1, minWidth: 0, display: 'flex', alignItems: 'baseline', gap: 8 }}>
        <span
          style={{
            fontSize: 10,
            letterSpacing: '0.14em',
            textTransform: 'uppercase',
            color: E.dim,
            fontFamily: E.fontSans,
            flexShrink: 0,
            width: 72,
          }}
        >
          {label}
        </span>
        <span
          style={{
            fontSize: 13,
            color: value ? E.text : E.dim,
            fontFamily: value ? E.fontSans : E.fontMono,
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
          }}
        >
          {value || emptyHint}
        </span>
      </div>
      {onRevise ? (
        <button
          type="button"
          className="ember-act"
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            onRevise();
          }}
          aria-label={`Revise ${label}`}
          style={{
            background: 'transparent',
            border: 'none',
            color: E.accent,
            fontSize: 11,
            fontFamily: E.fontSans,
            cursor: 'pointer',
            padding: '2px 4px',
            flexShrink: 0,
            letterSpacing: '0.04em',
          }}
        >
          Revise
        </button>
      ) : null}
    </div>
  );
}

function isClassicKind(kind: string): kind is MethodKind {
  return kind === 'email' || kind === 'signal' || kind === 'site';
}

export function SovereignIdentityCard({
  name,
  fingerprint,
  handle,
  email,
  signal,
  site,
  note,
  lensName,
  closedLine,
  methods,
  lenses,
  selectedLensId,
  onSelectLens,
  onEditLenses,
  hasPqKeys = false,
  onRevise,
  onShareIdentity,
  onExportVcf,
  extraActions,
}: SovereignIdentityCardProps) {
  const [reviseNote, setReviseNote] = useState<string | null>(null);
  const [fpCopied, setFpCopied] = useState(false);

  const handleCopyFingerprint = async () => {
    const text = fingerprintCopyText(fingerprint);
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setFpCopied(true);
      setTimeout(() => setFpCopied(false), 2000);
    } catch { /* clipboard blocked — the fingerprint is still selectable */ }
  };
  const [actionsOpen, setActionsOpen] = useState(false);
  const [saveCardOpen, setSaveCardOpen] = useState(false);
  const [saveCardLensId, setSaveCardLensId] = useState<string | undefined>(selectedLensId);
  const displayHandle = handle
    ? (handle.startsWith('@') ? handle : `@${handle}`)
    : null;
  const signalDisplay = signal ? maskSignal(signal) : undefined;

  const handleRevise = (kind: MethodKind) => {
    if (onRevise) {
      onRevise(kind);
      return;
    }
    setReviseNote(
      kind === 'email'
        ? 'Revise email — living method SEND is L1 (UI stub; team owns broadcast).'
        : kind === 'signal'
          ? 'Revise Signal — living method SEND is L1 (UI stub; team owns broadcast).'
          : 'Revise site — living method SEND is L1 (UI stub; team owns broadcast).'
    );
  };

  const handleExportVcf = (lensId: string) => {
    if (onExportVcf) {
      onExportVcf(lensId);
      return;
    }
    downloadOwnVCard({ name, fingerprint, email, signal, site });
  };

  const openSaveCard = () => {
    if (closedLine) { // no lens to choose: only the name and the email; a Signal or site draft isn't put into a file unasked
      downloadOwnVCard({ name, fingerprint, email });
      setActionsOpen(false);
      return;
    }
    setSaveCardLensId(selectedLensId || lenses?.[0]?.id);
    setSaveCardOpen(true);
    setActionsOpen(false);
  };

  const rows: IdentityCardMethod[] = methods
    ? methods
    : [
        { kind: 'email', label: 'Email', value: email },
        { kind: 'signal', label: 'Signal', value: signalDisplay },
        { kind: 'site', label: 'Site', value: site },
      ];

  return (
    <div
      style={{
        width: '100%',
        maxWidth: 440,
        margin: '0 auto',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        gap: 8,
      }}
    >
      <div
        data-testid="sovereign-identity-card"
        style={{
          ...solarGlass,
          width: '100%',
          padding: '12px 12px 10px',
          borderRadius: 16,
          border: `1px solid ${E.borderLit}`,
          boxShadow: 'var(--se-glass-shadow)',
          background: E.surfaceSolid,
        }}
      >
        {closedLine ? (
          <p role="status" data-testid="identity-card-closed" style={{ margin: '0 0 10px', fontSize: 12, color: E.muted, lineHeight: 1.5 }}>{closedLine}</p>
        ) : lenses && lenses.length > 0 && onSelectLens ? (
          <div style={{ marginBottom: 10 }}>
            <OwnerLensPicker
              lenses={lenses}
              selectedId={selectedLensId}
              defaultId={lenses.find((l) => l.isDefault)?.id}
              onSelect={onSelectLens}
              onEditLenses={onEditLenses}
              testId="identity-lens-picker"
            />
          </div>
        ) : null}

        <div
          data-testid="identity-card-face"
          data-lens-id={closedLine ? '' : selectedLensId || ''}
          data-lens-name={lensName || ''}
          style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}
        >
          <IdentitySeal fingerprint={fingerprint} size={56} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <p
              style={{
                margin: 0,
                fontSize: 10,
                letterSpacing: '0.18em',
                textTransform: 'uppercase',
                color: E.accent,
                fontFamily: E.fontSans,
              }}
            >
              Your card{lensName ? ` · ${lensName}` : ''}
            </p>
            <h2
              data-testid="identity-card-name"
              style={{
                margin: '2px 0 0',
                fontSize: 20,
                fontWeight: 600,
                color: E.text,
                fontFamily: E.fontSans,
              }}
            >
              {name || 'Unnamed'}
            </h2>
            <p style={{ margin: '2px 0 0', fontSize: 12, color: E.accent, fontFamily: E.fontMono }}>
              {displayHandle}
            </p>
            {note ? (
              <p
                data-testid="identity-card-note"
                style={{
                  margin: '4px 0 0',
                  fontSize: 12,
                  color: E.muted,
                  fontFamily: E.fontSans,
                  lineHeight: 1.35,
                }}
              >
                {note}
              </p>
            ) : null}
            <p
              data-testid="identity-card-fingerprint"
              style={{
                margin: '4px 0 0',
                fontSize: 10,
                color: E.dim,
                fontFamily: E.fontMono,
                letterSpacing: '0.03em',
                wordBreak: 'break-word',
              }}
            >
              {formatKeyGroups(fingerprint)}
            </p>
            <button
              type="button"
              data-testid="identity-card-copy-fingerprint"
              onClick={handleCopyFingerprint}
              style={{
                margin: '4px 0 0',
                padding: '2px 8px',
                fontSize: 10,
                display: 'block',
                color: fpCopied ? E.accent : E.dim,
                background: 'transparent',
                border: `1px solid ${fpCopied ? E.accent : E.dim}`,
                borderRadius: 8,
                cursor: 'pointer',
                fontFamily: E.fontSans,
              }}
            >
              {fpCopied ? 'Copied' : 'Copy fingerprint'}
            </button>
          </div>
        </div>

        <div
          data-testid="identity-card-methods"
          style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 10 }}
        >
          {rows.length === 0 ? (
            <p style={{ margin: 0, fontSize: 12, color: E.dim, fontFamily: E.fontSans }}>
              No channels on this lens yet.
            </p>
          ) : (
            rows.map((row) => {
              const value =
                row.kind === 'signal' && row.value ? maskSignal(row.value) : row.value;
              const classic = isClassicKind(row.kind) ? row.kind : null;
              const revise = classic ? () => handleRevise(classic) : onEditLenses;
              return (
                <MethodRow
                  key={`${row.id || row.kind}-${row.label}`}
                  kind={row.kind}
                  label={row.label}
                  value={value}
                  emptyHint="not set"
                  onRevise={revise}
                />
              );
            })
          )}
        </div>

        {reviseNote && (
          <p style={{ margin: '0 0 10px', fontSize: 11, color: E.muted, textAlign: 'center' }}>
            {reviseNote}
          </p>
        )}

        <div style={{ display: 'flex', gap: 8 }}>
          {onShareIdentity ? (
            <button
              type="button"
              onClick={onShareIdentity}
              data-testid="share-identity-from-card"
              style={{
                flex: 1,
                padding: '10px 12px',
                borderRadius: 10,
                border: `1px solid ${E.borderLit}`,
                background: 'color-mix(in srgb, var(--se-accent) 12%, transparent)',
                color: E.accent,
                fontFamily: E.fontSans,
                fontSize: 13,
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Share
            </button>
          ) : null}
          <CardActionMenu open={actionsOpen} onOpenChange={setActionsOpen}>
            <CardMenuItem
              testId="export-own-vcf"
              label="Save contact card (.vcf)"
              onClick={openSaveCard}
            />
            {extraActions?.(() => setActionsOpen(false))}
          </CardActionMenu>
        </div>
        <p style={{ margin: '8px 0 0', fontSize: 10, color: E.dim, textAlign: 'center' }}>
          Local-first · {hasPqKeys ? 'Ed25519 + ML-DSA' : 'Ed25519'}
        </p>
      </div>
      {saveCardOpen ? (
        <div
          data-testid="save-card-lens-dialog"
          role="dialog"
          aria-label="Save contact card"
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(0,0,0,0.55)',
            display: 'flex',
            justifyContent: 'center',
            alignItems: 'center',
            zIndex: 50,
          }}
          onClick={() => setSaveCardOpen(false)}
        >
          <div
            style={{
              background: E.surfaceSolid,
              border: `1px solid ${E.border}`,
              borderRadius: 16,
              padding: 24,
              maxWidth: 360,
              width: '100%',
              margin: 20,
              boxShadow: 'var(--se-glass-shadow)',
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <h3
              style={{
                margin: '0 0 8px',
                fontFamily: E.fontSans,
                fontSize: 16,
                fontWeight: 500,
                color: E.text,
                textAlign: 'center',
              }}
            >
              Which lens?
            </h3>
            <p
              style={{
                margin: '0 0 14px',
                fontSize: 12,
                color: E.muted,
                textAlign: 'center',
              }}
            >
              The card you save matches that lens — name, handle, and methods.
            </p>
            <OwnerLensPicker
              lenses={lenses?.length ? lenses : [{ id: selectedLensId || 'everyone', name: lensName || 'Everyone' }]}
              selectedId={saveCardLensId}
              onSelect={setSaveCardLensId}
              testId="save-card-lens-picker"
            />
            <button
              type="button"
              data-testid="save-card-confirm"
              disabled={!saveCardLensId}
              onClick={() => {
                if (!saveCardLensId) return;
                handleExportVcf(saveCardLensId);
                setSaveCardOpen(false);
              }}
              style={{
                width: '100%',
                marginTop: 16,
                padding: 12,
                borderRadius: 8,
                border: `1px solid ${E.borderLit}`,
                background: 'color-mix(in srgb, var(--se-accent) 12%, transparent)',
                color: E.accent,
                fontFamily: E.fontSans,
                fontSize: 13,
                fontWeight: 600,
                cursor: saveCardLensId ? 'pointer' : 'default',
              }}
            >
              Save .vcf
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
