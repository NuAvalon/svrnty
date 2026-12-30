// The per-contact visibility switch itself — the one control every screen of the slice renders.
// Pure glass: it holds no read/write logic and imports nothing for the feature — the screens own the
// getVisible/setVisible calls and hand this control a boolean and a callback. The accessible name is
// SWITCH_LABEL, its description SWITCH_HELP, and GATE_LINE (when asked for) reads before the button.
import { useId } from 'react';
import { solarEmber as E } from '@/components/recovery/solar-ember';
import { VISIBILITY_SWITCH_COPY, visibilitySwitchFill } from './visibility-switch-copy';

export interface VisibilitySwitchProps {
  /** The contact's display name as shown elsewhere on this screen — never a fingerprint/id/email. */
  name: string;
  /** The STORED value (or the gate's local pre-Admit choice). Never the tapped-but-unsaved state. */
  checked: boolean;
  onToggle: (next: boolean) => void;
  /** Unavailable control: a failed read leaves the switch OFF and unchangeable until a read succeeds. */
  disabled?: boolean;
  /** Screen 1: the OFF_STATE sentence under the control whenever the stored value is off. */
  showOffState?: boolean;
  /** Screens 2/3: GATE_LINE rendered before the switch. */
  gateLine?: boolean;
  /** A failed write: the switch keeps the stored value and this line shows. */
  saveError?: boolean;
  /** The person would start pending (no default saved or it can't be read, and no tap): off shows PENDING_START, never OFF_STATE. */
  pending?: boolean;
  /** Added by hand or from a card, and the phones aren't linked yet: the switch is held shut and HAND_LOCKED shows in place of OFF_STATE. */
  lockedUntilLinked?: boolean;
  /** Know's lines are drawn in this app: the sentences say both ways. */
  linesLive?: boolean;
}

export function VisibilitySwitch({
  name,
  checked,
  onToggle,
  disabled = false,
  showOffState = false,
  gateLine = false,
  saveError = false,
  pending = false,
  lockedUntilLinked = false,
  linesLive = false,
}: VisibilitySwitchProps) {
  const helpId = useId();
  const label = visibilitySwitchFill(VISIBILITY_SWITCH_COPY.SWITCH_LABEL, name);
  return (
    <div style={{ marginTop: 14 }}>
      {gateLine ? (
        <p style={{ margin: '0 0 8px', fontSize: 12, color: E.dim, lineHeight: 1.5 }}>
          {visibilitySwitchFill(VISIBILITY_SWITCH_COPY.GATE_LINE, name)}
        </p>
      ) : null}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <button
          type="button"
          role="switch"
          aria-checked={checked}
          aria-label={label}
          aria-describedby={helpId}
          disabled={disabled || lockedUntilLinked}
          onClick={() => onToggle(!checked)}
          style={{
            position: 'relative',
            width: 38,
            height: 20,
            flexShrink: 0,
            borderRadius: 10,
            border: `1px solid ${checked ? E.accent : E.border}`,
            background: checked ? 'rgba(249,168,37,0.18)' : 'rgba(251,234,210,0.06)',
            cursor: disabled || lockedUntilLinked ? 'default' : 'pointer',
            opacity: disabled || lockedUntilLinked ? 0.5 : 1,
            padding: 0,
          }}
        >
          <span
            aria-hidden="true"
            style={{
              position: 'absolute',
              top: 2,
              left: checked ? 20 : 3,
              width: 14,
              height: 14,
              borderRadius: '50%',
              background: checked ? E.accent : E.muted,
            }}
          />
        </button>
        <span style={{ fontSize: 12, color: E.text }}>{label}</span>
      </div>
      <p id={helpId} style={{ margin: '6px 0 0', fontSize: 11, color: E.muted, lineHeight: 1.5 }}>
        {visibilitySwitchFill(VISIBILITY_SWITCH_COPY.SWITCH_HELP, name)}
      </p>
      {lockedUntilLinked && !checked ? (
        <p data-testid="visibility-hand-locked" style={{ margin: '6px 0 0', fontSize: 11, color: E.dim, lineHeight: 1.5 }}>
          {visibilitySwitchFill(VISIBILITY_SWITCH_COPY.HAND_LOCKED, name)}
        </p>
      ) : pending && !checked ? (
        <p data-testid="visibility-pending-start" style={{ margin: '6px 0 0', fontSize: 11, color: E.dim, lineHeight: 1.5 }}>
          {visibilitySwitchFill(linesLive ? VISIBILITY_SWITCH_COPY.PENDING_START_BOTH : VISIBILITY_SWITCH_COPY.PENDING_START, name)}
        </p>
      ) : showOffState && !checked ? (
        <p style={{ margin: '6px 0 0', fontSize: 11, color: E.dim, lineHeight: 1.5 }}>
          {visibilitySwitchFill(VISIBILITY_SWITCH_COPY.OFF_STATE, name)}
          {linesLive ? <span data-testid="visibility-off-lines">{' '}{visibilitySwitchFill(VISIBILITY_SWITCH_COPY.OFF_LINES, name)}</span> : null}
        </p>
      ) : null}
      {saveError ? (
        <p style={{ margin: '6px 0 0', fontSize: 12, color: E.danger }}>
          {VISIBILITY_SWITCH_COPY.SAVE_ERROR}
        </p>
      ) : null}
    </div>
  );
}
