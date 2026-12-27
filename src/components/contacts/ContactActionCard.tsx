'use client';

/**
 * Shared contact card — Galaxy sheet and Living Address Book use the same chrome.
 * List vs graph is the view; Chat / Send update / More-Less stay one object.
 */

import type { CSSProperties, ReactNode } from 'react';
import { contactLabel } from '@/lib/contacts/contact-label';
import { sealSourceOf, type KeySource } from '@/lib/trust/trust-recipe';
import { ChevronDown } from 'lucide-react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { IdentitySeal } from '@/components/identity/IdentitySeal';
import { CardActionMenu, cardVerbBtnStyle } from '@/components/ui/CardActionMenu';
import { VivreBurn } from '@/components/VivreBurn';
import { paintInboundDistress } from '@/components/vivre-paint-gate';
import { RemovedBeforeNotice, type RemovedBeforeNoticeProps } from './RemovedBeforeNotice';

export function ContactActionCard({
  testId = 'contact-action-card',
  name,
  contact,
  bondLabel,
  bondColor = E.muted,
  lit = false,
  distress = false,
  introPending = false,
  expanded,
  onToggleExpand,
  onClose,
  canChat = false,
  onChat,
  canSendUpdate = false,
  onSendUpdate,
  actionsOpen,
  onActionsOpenChange,
  actionsSide = 'up',
  actions,
  more,
  edit,
  banner,
  removedBeforeNotice,
}: {
  testId?: string;
  name: string;
  contact?: KeySource;
  bondLabel: string;
  bondColor?: string;
  lit?: boolean;
  distress?: boolean;
  introPending?: boolean;
  expanded: boolean;
  onToggleExpand: () => void;
  onClose?: () => void;
  canChat?: boolean;
  onChat?: () => void;
  canSendUpdate?: boolean;
  onSendUpdate?: () => void;
  actionsOpen: boolean;
  onActionsOpenChange: (open: boolean) => void;
  actionsSide?: 'up' | 'down';
  actions: ReactNode;
  more?: ReactNode;
  edit?: ReactNode;
  banner?: ReactNode;
  /** OPT-IN, owner's private view only: "You removed this person before". Only the contact book passes it; the Galaxy (shown to people in person) never does, so the words cannot render there. */
  removedBeforeNotice?: RemovedBeforeNoticeProps;
}) {
  const showMore = expanded || !!edit;
  const showDistress = paintInboundDistress(distress);

  return (
    <div
      className="contact-action-card"
      data-testid={testId}
      onClick={(e) => e.stopPropagation()}
      style={{
        marginTop: 10,
        padding: 10,
        borderRadius: 14,
        background: E.surfaceSolid,
        border: `1px solid ${
          showDistress ? E.accent2 : lit || introPending ? E.borderLit : E.border
        }`,
        boxShadow: showDistress
          ? '0 0 22px color-mix(in srgb, var(--se-accent2) 28%, transparent)'
          : 'var(--se-glass-shadow)',
        fontFamily: E.fontSans,
        overflow: 'visible',
        position: 'relative',
      }}
      data-distress={distress ? '1' : '0'}
    >
      {showDistress ? (
        <div
          aria-hidden
          style={{
            position: 'absolute',
            inset: 0,
            overflow: 'hidden',
            borderRadius: 14,
            pointerEvents: 'none',
            zIndex: 6,
          }}
        >
          <VivreBurn />
        </div>
      ) : null}
      {banner}
      {removedBeforeNotice ? <RemovedBeforeNotice {...removedBeforeNotice} /> : null}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        {contact && sealSourceOf(contact) ? (
          <span className="contact-hex" aria-hidden="true">
            <IdentitySeal fingerprint={sealSourceOf(contact)} size={28} />
          </span>
        ) : (
          <div
            data-testid="classical-no-key"
            style={{
              width: 36,
              height: 36,
              borderRadius: 8,
              border: `1px dashed ${E.border}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: E.dim,
              fontSize: 8,
              flexShrink: 0,
            }}
          >
            no key
          </div>
        )}
        <div style={{ flex: 1, minWidth: 0 }}>
          <p
            style={{
              margin: 0,
              fontSize: 14,
              fontWeight: 600,
              color: E.text,
              whiteSpace: 'nowrap',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
            }}
          >
            {contactLabel(name)}
          </p>
          <p
            data-testid="trust-node-bond-label"
            style={{
              margin: '2px 0 0',
              fontSize: 11,
              color: bondColor,
              fontWeight: lit ? 600 : 500,
            }}
          >
            {bondLabel}
          </p>
        </div>
        <button
          type="button"
          data-testid="star-sheet-expand"
          aria-expanded={showMore}
          onClick={onToggleExpand}
          style={iconBtn}
        >
          {showMore ? 'Less' : 'More'}
          <ChevronDown
            size={12}
            style={{
              transform: showMore ? 'rotate(180deg)' : undefined,
              transition: 'transform 120ms ease',
            }}
          />
        </button>
        {onClose ? (
          <button type="button" onClick={onClose} style={{ ...iconBtn, border: 'none', padding: '6px 4px' }}>
            Close
          </button>
        ) : null}
      </div>

      {edit}

      {!edit ? (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: `repeat(${
              (canChat && onChat ? 1 : 0) + (canSendUpdate && onSendUpdate ? 1 : 0) + 1
            }, minmax(0, 1fr))`,
            gap: 8,
            marginTop: 10,
            alignItems: 'stretch',
          }}
        >
          {canChat && onChat ? (
            <button
              type="button"
              data-testid="galaxy-open-note"
              onClick={onChat}
              style={cardVerbBtnStyle()}
            >
              Chat
            </button>
          ) : null}
          {canSendUpdate && onSendUpdate ? (
            <button
              type="button"
              data-testid="contact-send-update"
              onClick={onSendUpdate}
              style={cardVerbBtnStyle({ muted: true })}
            >
              Send update
            </button>
          ) : null}
          <CardActionMenu open={actionsOpen} onOpenChange={onActionsOpenChange} side={actionsSide}>
            {actions}
          </CardActionMenu>
        </div>
      ) : null}

      {showMore && more ? more : null}
    </div>
  );
}

const iconBtn: CSSProperties = {
  background: 'transparent',
  border: `1px solid ${E.border}`,
  color: E.muted,
  cursor: 'pointer',
  fontSize: 11,
  fontFamily: E.fontSans,
  borderRadius: 8,
  padding: '6px 8px',
  display: 'inline-flex',
  alignItems: 'center',
  gap: 4,
  flexShrink: 0,
};

