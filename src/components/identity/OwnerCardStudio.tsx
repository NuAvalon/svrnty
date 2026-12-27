'use client';

/**
 * Add fields to YOUR identity card + author lenses (disclosure faces).
 * Local intent only — extra methods are not on the signed exchange card yet.
 */

import { useEffect, useState, type CSSProperties } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { FirstVisitHint } from '@/components/ui/FirstVisitHint';
import {
  OWNER_METHOD_KINDS,
  addOwnerLens,
  addOwnerMethod,
  hydrateOwnerCard,
  methodKindLabel,
  patchLensProfile,
  patchOwnerLens,
  removeOwnerLens,
  removeOwnerMethod,
  saveOwnerCard,
  setLensPreferred,
  toggleLensMethod,
  updateOwnerMethod,
  type OwnerCardBag,
  type OwnerMethodKind,
} from '@/components/identity/owner-card';
import { OwnerLensPicker } from '@/components/identity/OwnerLensPicker';
import { saveLocalMethods } from '@/components/identity/local-methods';
import { OWNER_CARD_ROW } from '@/components/identity/owner-card';
import { OWNER_DATA_COPY } from '@/components/identity/owner-data-copy';
import { StartOverNotice } from '@/components/identity/StartOverNotice';
import { ownerRowCannot, readOwnerRow } from '@/lib/identity/owner-data';
import { useOwnerDataVersion } from '@/lib/identity/use-owner-data';
import { isLensDeliveryLive } from '@/lib/claim-gates';
import { EXTRA_METHODS_LENS_LINE, EXTRA_METHODS_LOCAL_LINE } from '@/lib/lenses/lens-copy';

export function OwnerCardStudio({
  fingerprint,
  email,
  onEmailChange,
  onBagChange,
  selectedLensId,
  onSelectedLensIdChange,
}: {
  fingerprint: string;
  email?: string;
  onEmailChange?: (email: string) => void;
  onBagChange?: (bag: OwnerCardBag) => void;
  selectedLensId?: string;
  onSelectedLensIdChange?: (id: string) => void;
}) {
  const [bag, setBag] = useState<OwnerCardBag>(() => hydrateOwnerCard(fingerprint, email));
  const [addKind, setAddKind] = useState<OwnerMethodKind>('phone');
  const [newLensName, setNewLensName] = useState('');
  const [cardNote, setCardNote] = useState<string | null>(null);
  const [localLensId, setLocalLensId] = useState(bag.defaultLensId || bag.lenses[0]?.id);
  const activeLensId = selectedLensId || localLensId;
  const setActiveLensId = (id: string | undefined) => {
    if (!id) return;
    setLocalLensId(id);
    onSelectedLensIdChange?.(id);
  };

  // The card is sealed and lands after unlock (and changes when another tab saves): re-hydrate when it does.
  const ownerDataV = useOwnerDataVersion();
  const cardState = readOwnerRow(OWNER_CARD_ROW, fingerprint).state;
  useEffect(() => {
    void ownerDataV;
    const next = hydrateOwnerCard(fingerprint, email);
    setBag(next);
    const keep =
      (selectedLensId && next.lenses.some((l) => l.id === selectedLensId) && selectedLensId) ||
      next.defaultLensId ||
      next.lenses[0]?.id;
    setLocalLensId(keep);
  }, [fingerprint, email, selectedLensId, ownerDataV]);

  const persist = (next: OwnerCardBag) => {
    setBag(next);
    setCardNote(null);
    // A card that wasn't saved is said, never silent. "Changed in another window" only when that is what happened (M7); otherwise the line names no cause.
    void saveOwnerCard(fingerprint, next).then((end) => {
      if (end !== 'written') setCardNote(end === 'changed-elsewhere' ? OWNER_DATA_COPY.cardChangedElsewhere : OWNER_DATA_COPY.cardNotSaved);
    });
    const emailM = next.methods.find((m) => m.id === 'm-email' || m.kind === 'email');
    const signalM = next.methods.find((m) => m.id === 'm-signal' || m.kind === 'signal');
    const siteM = next.methods.find((m) => m.id === 'm-site' || m.kind === 'site');
    saveLocalMethods(fingerprint, {
      signal: signalM?.value,
      site: siteM?.value,
    });
    if (emailM && onEmailChange && emailM.value !== (email || '')) onEmailChange(emailM.value);
    onBagChange?.(next);
  };

  const lens = bag.lenses.find((l) => l.id === activeLensId) || bag.lenses[0];


  // No editing until the sealed card is open here. An editor shown on an empty card before the load lands could save that empty card over the real one.
  // The notice stands at the same place in both answers, so its line ("Started") is still there when the new card opens and the editor takes over.
  const startOver = <StartOverNotice row="owner-card" ownerFingerprint={fingerprint} />;
  const column: CSSProperties = { width: '100%', maxWidth: 440, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 14 };
  if (cardState !== 'ok') {
    const cannot = ownerRowCannot(OWNER_CARD_ROW, fingerprint);
    return (
      <div style={column}>
      {startOver}
      {cannot === 'wont-open' || cannot === 'not-understood' ? null : <div
        data-testid="owner-card-studio"
        data-card-state={cardState}
        role="status"
        style={{ width: '100%', maxWidth: 440, margin: '0 auto', fontSize: 13, color: E.muted, lineHeight: 1.5 }}
      >
        {cardState === 'not-loaded' ? OWNER_DATA_COPY.opening : OWNER_DATA_COPY.cantOpen}
      </div>}
      </div>
    );
  }

  return (
    <div style={column}>
    {startOver}
    <div
      data-testid="owner-card-studio"
      style={{
        width: '100%',
        maxWidth: 440,
        margin: '0 auto',
        display: 'flex',
        flexDirection: 'column',
        gap: 14,
      }}
    >
      {cardNote && (
        <p data-testid="owner-card-note" role="alert" style={{ margin: 0, fontSize: 12, color: E.muted, fontFamily: E.fontSans, lineHeight: 1.45 }}>
          {cardNote}
        </p>
      )}
      <div>
        <p
          style={{
            margin: 0,
            fontSize: 11,
            letterSpacing: '0.16em',
            textTransform: 'uppercase',
            color: E.accent,
            fontFamily: E.fontSans,
          }}
        >
          Methods on your card
        </p>
        <p style={{ margin: '6px 0 0', fontSize: 12, color: E.dim, fontFamily: E.fontSans, lineHeight: 1.45 }}>
          Add channels the way you would a vCard. A lens below picks which ones a person gets.
        </p>
      </div>

      {bag.methods.map((m) => (
        <div key={m.id} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {m.kind === 'custom' ? (
            <input
              value={m.label || ''}
              placeholder="Label"
              onChange={(e) => persist(updateOwnerMethod(bag, m.id, { label: e.target.value }))}
              style={inp(88)}
            />
          ) : (
            <span style={{ width: 88, fontSize: 11, color: E.dim, fontFamily: E.fontSans, flexShrink: 0 }}>
              {methodKindLabel(m.kind)}
            </span>
          )}
          <input
            value={m.value}
            placeholder={methodKindLabel(m.kind)}
            onChange={(e) => persist(updateOwnerMethod(bag, m.id, { value: e.target.value }))}
            style={{ ...inp(0), flex: 1 }}
          />
          <button
            type="button"
            onClick={() => persist(removeOwnerMethod(bag, m.id))}
            style={ghostBtn}
          >
            Remove
          </button>
        </div>
      ))}

      <div style={{ display: 'flex', gap: 8 }}>
        <select
          value={addKind}
          data-testid="owner-card-add-kind"
          onChange={(e) => setAddKind(e.target.value as OwnerMethodKind)}
          style={{ ...inp(0), width: 120 }}
        >
          {OWNER_METHOD_KINDS.map((k) => (
            <option key={k.kind} value={k.kind}>
              {k.label}
            </option>
          ))}
        </select>
        <button
          type="button"
          data-testid="owner-card-add-field"
          onClick={() => persist(addOwnerMethod(bag, addKind, ''))}
          style={{
            ...ghostBtn,
            border: `1px solid ${E.borderLit}`,
            color: E.accent,
            padding: '6px 12px',
          }}
        >
          Add field
        </button>
      </div>

      <div style={{ height: 1, background: E.border, margin: '4px 0' }} />

      <div>
        <p
          style={{
            margin: 0,
            fontSize: 11,
            letterSpacing: '0.16em',
            textTransform: 'uppercase',
            color: E.accent,
            fontFamily: E.fontSans,
          }}
        >
          Lenses
        </p>
        <p style={{ margin: '6px 0 10px', fontSize: 12, color: E.dim, fontFamily: E.fontSans, lineHeight: 1.45 }}>
          Same you, same key, same seal. Each lens is a profile — a name and the channels that lens
          shows. Grow picks which lens you hand them.
        </p>
      </div>

      <OwnerLensPicker
        lenses={bag.lenses}
        selectedId={lens?.id}
        defaultId={bag.defaultLensId}
        onSelect={setActiveLensId}
        testId="studio-lens-picker"
      />

      {lens ? (
        <div
          style={{
            padding: 12,
            borderRadius: 12,
            border: `1px solid ${E.border}`,
            background: E.inputBg,
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          <input
            value={lens.name}
            onChange={(e) => persist(patchOwnerLens(bag, lens.id, { name: e.target.value }))}
            style={inp(0)}
            aria-label="Lens name"
            placeholder="Lens name — Business, Festival…"
          />
          <input
            value={lens.profile?.displayName || ''}
            onChange={(e) => persist(patchLensProfile(bag, lens.id, { displayName: e.target.value }))}
            style={inp(0)}
            aria-label="Profile name on this lens"
            data-testid="owner-lens-display-name"
            placeholder="Name on this card (leave blank to use your signed name)"
          />
          <input
            value={lens.profile?.handle || ''}
            onChange={(e) => persist(patchLensProfile(bag, lens.id, { handle: e.target.value }))}
            style={inp(0)}
            aria-label="Handle on this lens"
            data-testid="owner-lens-handle"
            placeholder="Handle on this lens — optional"
          />
          <input
            value={lens.profile?.note || ''}
            onChange={(e) => persist(patchLensProfile(bag, lens.id, { note: e.target.value }))}
            style={inp(0)}
            aria-label="Note on this lens"
            data-testid="owner-lens-note"
            placeholder="Short line under the name — optional"
          />
          {bag.methods.length === 0 ? (
            <p style={{ margin: 0, fontSize: 12, color: E.dim }}>Add a method above first.</p>
          ) : (
            bag.methods.map((m) => {
              const on = lens.methodIds.includes(m.id);
              const pref = lens.preferredMethodId === m.id;
              return (
                <label
                  key={m.id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 8,
                    fontSize: 12,
                    color: E.muted,
                    fontFamily: E.fontSans,
                    cursor: 'pointer',
                  }}
                >
                  <input
                    type="checkbox"
                    data-testid={`owner-lens-include-${m.id}`}
                    checked={on}
                    onChange={() => persist(toggleLensMethod(bag, lens.id, m.id))}
                  />
                  <span style={{ flex: 1 }}>
                    {m.kind === 'custom' ? m.label || 'Custom' : methodKindLabel(m.kind)}
                    {m.value ? ` · ${m.value}` : ''}
                  </span>
                  <button
                    type="button"
                    aria-label={pref ? 'Preferred' : 'Make preferred'}
                    disabled={!on}
                    onClick={() => persist(setLensPreferred(bag, lens.id, m.id))}
                    style={{
                      ...ghostBtn,
                      color: pref ? E.accent : E.dim,
                      opacity: on ? 1 : 0.35,
                    }}
                  >
                    {pref ? '★ preferred' : '☆ prefer'}
                  </button>
                </label>
              );
            })
          )}
          <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
            <button
              type="button"
              onClick={() => persist({ ...bag, defaultLensId: lens.id })}
              style={ghostBtn}
            >
              Use as share default
            </button>
            {bag.lenses.length > 1 ? (
              <button
                type="button"
                onClick={() => {
                  const next = removeOwnerLens(bag, lens.id);
                  persist(next);
                  setActiveLensId(next.defaultLensId);
                }}
                style={ghostBtn}
              >
                Remove lens
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      <div style={{ display: 'flex', gap: 8 }}>
        <input
          value={newLensName}
          onChange={(e) => setNewLensName(e.target.value)}
          placeholder="New lens name — Business, Festival…"
          style={{ ...inp(0), flex: 1 }}
        />
        <button
          type="button"
          data-testid="owner-card-add-lens"
          onClick={() => {
            const name = newLensName.trim();
            if (!name) return;
            const next = addOwnerLens(bag, name);
            persist(next);
            setActiveLensId(next.lenses[next.lenses.length - 1]?.id);
            setNewLensName('');
          }}
          style={{
            ...ghostBtn,
            border: `1px solid ${E.borderLit}`,
            color: E.accent,
            padding: '6px 12px',
          }}
        >
          Add lens
        </button>
      </div>

      <FirstVisitHint id="identity-lenses" label="What a lens is">
        The share link is still you — one key. A lens is the default profile you intend to hand them.
        {isLensDeliveryLive() ? EXTRA_METHODS_LENS_LINE : EXTRA_METHODS_LOCAL_LINE}
      </FirstVisitHint>
    </div>
    </div>
  );
}

const ghostBtn: CSSProperties = {
  border: 'none',
  background: 'transparent',
  color: E.dim,
  cursor: 'pointer',
  fontSize: 11,
  fontFamily: E.fontSans,
};

function inp(width: number): CSSProperties {
  return {
    width: width || undefined,
    fontSize: 13,
    fontFamily: E.fontSans,
    color: E.text,
    background: E.inputBg,
    border: `1px solid ${E.border}`,
    borderRadius: 8,
    padding: '6px 8px',
  };
}
