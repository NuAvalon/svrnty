/**
 * Single-source trust-phase → visual map (render-glass).
 *
 * ALL bond paints (TrustMap SVG, TrustMapGalaxy canvas, MasterAddressBookList,
 * ContactManagement badge) read THIS map. Trust phase comes from
 * `livingEdgeStatus(edge).trust` — this file never recomputes trust from
 * `edge.trusted` / `edge.mutual`.
 *
 * WHITE / LIT if and only if `trust === 'mutual'`.
 * One-way trust shares the mutual hex chrome — no core. Its line to the center is white and DASHED: pending (centerLinePaint).
 */

import {
  livingEdgeStatus,
  type LivingConnectionPhase,
  type LivingEdgeStatus,
  type LivingTrustPhase,
} from '@/lib/trust/living-edge-status';
import type { TrustEdge } from '@/lib/trust/types';

export type TrustBondState =
  | 'known'
  | 'trust-sent'
  | 'trust-received'
  | 'mutual'
  | 'blocked';

export type TrustBondShape =
  | 'outline'
  | 'dashed-hollow'
  | 'solid-filled'
  | 'struck';

/** Spoke paint. Mutual is the only thick-bright line, and the only solid white one. Outbound is a single dashed white line. */
export type TrustSpokeStyle = 'single' | 'dual-thin' | 'thick-bright';

export const TRUST_VISUAL_LABELS = {
  known: 'Known',
  // displayLabel overrides this with TRUST_SENT_PRE_WIRE_LABEL; kept equal to it so the dead word "Trust pending" cannot light up either (Hypatia #924).
  'trust-sent': 'Trusted',
  // 'trust-received' is never produced (bondStateOf folds 'inbound' into 'known': one-way trust is invisible to the trusted party, Peter's
  // hard gate #179866 / Flint #913). If it ever DID render, it must read exactly what a stranger with no trust reads, so a receiver cannot tell.
  'trust-received': 'Known',
  mutual: 'Mutual trust',
  blocked: 'Blocked',
  introPending: 'Pending intro',
} as const;

/**
 * Label for the one-way (trust-sent) bond — the owner's OWN outbound trust. The primary node/chip/badge
 * label (this map is the ONE paint source). #593: the affirm-wire was removed, so a one-way edge reads
 * the honest "Trusted" (its own device trust) — never "Trust pending" / "Awaiting mutual", which would
 * imply an affirm-in-flight that no longer exists. Mutual is PSI-discovered (#588), not an affirm wait.
 */
export const TRUST_SENT_PRE_WIRE_LABEL = 'Trusted';

/** Cream-white core — mutual bonds only. Never paint this on outbound. */
export const TRUST_VISUAL_WHITE_CORE = '#fffef8';
export const TRUST_VISUAL_WHITE_HALO = '#fff8ee';
export const TRUST_VISUAL_WHITE_SPOKE = '#fff6e8';

const MUTED_FILL = 'rgba(143,117,80,0.10)';
const MUTUAL_FILL = 'color-mix(in srgb, var(--se-accent2) 22%, var(--se-bg))';
const MUTUAL_CANVAS_FILL = 'rgba(255,122,26,0.55)';
const KNOWN_STROKE = 'rgba(249,168,37,0.55)';
const BLOCKED_STROKE = 'rgba(143,117,80,0.45)';

/** Intro-handshake dash — connection axis only. Not unverified. A star of one-way trust is never dashed (its line to the center is). */
export const INTRO_PENDING_DASH = '3 2';
export const ONE_WAY_SPOKE_WIDTH = 0.85;

/** How one line on the map is drawn. */
export type LinePaint = { stroke: string; opacity: number; width: number; dash?: string };
const LINE_GOLD = 'var(--se-accent)';
/** A Know line: between two people, and from a person to me at the center. One paint for both, so they can't drift apart. */
export const KNOW_LINE: LinePaint = { stroke: LINE_GOLD, opacity: 0.55, width: 1.2 };
/** An introduction that is still pending: to me at the center, and to the person who made it. Know's strength, dashed. */
export const INTRO_LINE: LinePaint = { ...KNOW_LINE, dash: '5 4' };
/** My own trust, as the line to the center: white and dashed, because the other side hasn't confirmed it. A SOLID white line says mutual.
 *  The map draws round line ends, which take the line's width off every gap: the gap here is wide enough to stay open on a small map. */
export const TRUST_TO_CENTER_LINE: LinePaint = { stroke: TRUST_VISUAL_WHITE_SPOKE, opacity: 0.95, width: 2.4, dash: '6 8' };
/** The opacity a line settles at after it fades in. Not per person: a faint line reads as no line. */
export const LINE_SETTLED = 0.95;

export type TrustPhaseVisual = {
  bondState: TrustBondState;
  connection: LivingConnectionPhase;
  /** Bond-phase label (or Blocked / Pending intro when those axes win). */
  label: string;
  /** True IFF mutual. The only white/lit bond. */
  lit: boolean;
  white: boolean;
  shape: TrustBondShape;
  /** Intro handshake (connection axis) — never aliased as trust-sent. */
  introPending: boolean;
  verifiedMark: boolean;
  svgFill: string;
  svgStroke: string;
  svgStrokeWidth: number;
  svgDasharray: string | undefined;
  canvasFill: string | null;
  canvasStroke: string;
  canvasDash: number[] | null;
  coreFill: string | null;
  haloStroke: string | null;
  spokeStroke: string;
  spokeDasharray: string | undefined;
  spokeStyle: TrustSpokeStyle;
  spokeGlow: boolean;
  chipColorCss: string;
};

function bondStateOf(
  trust: LivingTrustPhase,
  blocked: boolean,
): TrustBondState {
  if (blocked) return 'blocked';
  if (trust === 'mutual') return 'mutual';
  if (trust === 'outbound') return 'trust-sent';
  // 'inbound' (they trust me, I have NOT reciprocated) is SUPPRESSED → falls through to 'known'.
  // Peter #172742 I-F anti-coercion floor: one-way trust is invisible to all, ESPECIALLY the trusted
  // party — a visible "they trust you" is a coercion lever. Only 'mutual' (reciprocal) ever surfaces;
  // the truster's OWN 'outbound' stays (their choice). UNCONDITIONAL — not wireLive-gated.
  // (Flint #173118 operational-confirm; Archie #172910 symmetry-precedes-visibility.)
  return 'known';
}

function displayLabel(bond: TrustBondState, introPending: boolean, trust: LivingTrustPhase): string {
  if (bond === 'blocked') return TRUST_VISUAL_LABELS.blocked;
  if (introPending && trust === 'none') return TRUST_VISUAL_LABELS.introPending;
  // #593: the affirm-wire is removed — a one-way 'trust-sent' (the owner's own outbound trust) reads the
  // honest "Trusted", never the "Trust pending" affirm-in-flight word (no device affirm-wire exists).
  if (bond === 'trust-sent') return TRUST_SENT_PRE_WIRE_LABEL;
  return TRUST_VISUAL_LABELS[bond];
}

const KNOWN_STATUS: LivingEdgeStatus = {
  connection: 'classical',
  trust: 'none',
  canCommunicate: false,
  methodDelivery: 'none',
  statusLine: 'Known',
  detailLine: null,
  lastMoment: null,
  decayFreshness: 1,
};

function legendStatus(trust: LivingTrustPhase): LivingEdgeStatus {
  return {
    ...KNOWN_STATUS,
    trust,
    connection: 'linked',
    canCommunicate: trust !== 'none',
  };
}

/** Galaxy legend rows — same paint tokens as the stars. Labels follow the wire gate. */
export function trustLifecycleLegendItems(): Array<{
  visual: TrustPhaseVisual;
  label: string;
}> {
  // No 'mutual' key (Hypatia #924, Flint #913): since #593 nothing in-app can produce a mutual edge (PSI #588 re-grounds it), and a legend key
  // for a state nobody can reach says the state exists: the same dormant-overclaim shape as the removed "Trust is mutual" arm. When #588 lands,
  // add 'mutual' back HERE together with a fixture that can actually reach it.
  return (['none', 'outbound'] as const).map((trust) => {
    const visual = trustPhaseVisual({ status: legendStatus(trust) });
    return { visual, label: visual.label };
  });
}

/**
 * Map a living-edge status onto paint tokens. Fail closed: missing/unknown
 * trust paints Known (outline, not lit).
 */
export function trustPhaseVisual(input: {
  status: LivingEdgeStatus;
  blocked?: boolean;
  verified?: boolean;
}): TrustPhaseVisual {
  const trust: LivingTrustPhase = input.status.trust;
  const introPending = input.status.connection === 'pending';
  const bond = bondStateOf(trust, input.blocked === true);
  const lit = bond === 'mutual';
  // #593: no wire flag — the trust-sent label is unconditionally the honest "Trusted". white/lit stays
  // `bond === 'mutual'`; livingEdgeStatus no longer produces 'mutual' from a device bit (PSI #588 re-grounds it).
  const label = displayLabel(bond, introPending, trust);

  if (bond === 'blocked') {
    return {
      bondState: bond,
      connection: input.status.connection,
      label,
      lit: false,
      white: false,
      shape: 'struck',
      introPending,
      verifiedMark: input.verified === true,
      svgFill: 'transparent',
      svgStroke: BLOCKED_STROKE,
      svgStrokeWidth: 1.05,
      svgDasharray: '2 3',
      canvasFill: null,
      canvasStroke: BLOCKED_STROKE,
      canvasDash: [2, 3],
      coreFill: null,
      haloStroke: null,
      spokeStroke: BLOCKED_STROKE,
      spokeDasharray: '2 3',
      spokeStyle: 'single',
      spokeGlow: false,
      chipColorCss: 'var(--se-danger)',
    };
  }

  if (bond === 'mutual') {
    return {
      bondState: bond,
      connection: input.status.connection,
      label,
      lit: true,
      white: true,
      shape: 'solid-filled',
      introPending,
      verifiedMark: input.verified === true,
      svgFill: MUTUAL_FILL,
      svgStroke: TRUST_VISUAL_WHITE_HALO,
      svgStrokeWidth: 1.85,
      svgDasharray: undefined,
      canvasFill: MUTUAL_CANVAS_FILL,
      canvasStroke: TRUST_VISUAL_WHITE_HALO,
      canvasDash: null,
      coreFill: TRUST_VISUAL_WHITE_CORE,
      haloStroke: TRUST_VISUAL_WHITE_HALO,
      spokeStroke: TRUST_VISUAL_WHITE_SPOKE,
      spokeDasharray: undefined,
      spokeStyle: 'thick-bright',
      spokeGlow: true,
      chipColorCss: 'var(--se-accent2)',
    };
  }

  if (bond === 'trust-sent' || bond === 'trust-received') {
    return {
      bondState: bond,
      connection: input.status.connection,
      label,
      lit: false,
      white: false,
      shape: 'solid-filled',
      introPending,
      verifiedMark: input.verified === true,
      svgFill: MUTUAL_FILL,
      svgStroke: TRUST_VISUAL_WHITE_HALO,
      svgStrokeWidth: 1.85,
      svgDasharray: undefined,
      canvasFill: MUTUAL_CANVAS_FILL,
      canvasStroke: TRUST_VISUAL_WHITE_HALO,
      canvasDash: null,
      coreFill: null,
      haloStroke: null,
      spokeStroke: TRUST_TO_CENTER_LINE.stroke,
      spokeDasharray: TRUST_TO_CENTER_LINE.dash,
      spokeStyle: 'single',
      spokeGlow: false,
      chipColorCss: bond === 'trust-received' ? 'var(--se-accent)' : 'var(--se-muted)',
    };
  }

  // Known (and intro-pending-with-no-trust): dim outline, no fill.
  const pendingIntroPaint = introPending && trust === 'none';
  return {
    bondState: 'known',
    connection: input.status.connection,
    label,
    lit: false,
    white: false,
    shape: pendingIntroPaint ? 'dashed-hollow' : 'outline',
    introPending,
    verifiedMark: input.verified === true,
    svgFill: pendingIntroPaint ? 'transparent' : MUTED_FILL,
    svgStroke: pendingIntroPaint ? '#f9a825' : KNOWN_STROKE,
    svgStrokeWidth: pendingIntroPaint ? 1.4 : 1.05,
    svgDasharray: pendingIntroPaint ? INTRO_PENDING_DASH : undefined,
    canvasFill: null,
    canvasStroke: pendingIntroPaint ? 'rgba(249,168,37,0.85)' : KNOWN_STROKE,
    canvasDash: pendingIntroPaint ? [3, 2] : null,
    coreFill: null,
    haloStroke: null,
    spokeStroke: pendingIntroPaint ? INTRO_LINE.stroke : KNOW_LINE.stroke,
    spokeDasharray: pendingIntroPaint ? INTRO_LINE.dash : undefined,
    spokeStyle: 'single',
    spokeGlow: false,
    chipColorCss: pendingIntroPaint ? 'var(--se-accent)' : 'var(--se-dim)',
  };
}

/** Glass-pop / data-spoke lane. Intro pending stays `pending`; trust-sent is its own lane. */
export type TrustVisualLane =
  | 'pending'
  | 'known'
  | 'verified'
  | 'trust-sent'
  | 'trust-received'
  | 'mutual'
  | 'decayed'
  | 'blocked';

/** Read `livingEdgeStatus` (never recompute trust) then paint. Missing edge → Known. */
export function visualForEdge(
  edge: TrustEdge | null | undefined,
  extra?: { blocked?: boolean; verified?: boolean },
): TrustPhaseVisual {
  return trustPhaseVisual({
    status: edge ? livingEdgeStatus(edge) : KNOWN_STATUS,
    blocked: extra?.blocked,
    verified: extra?.verified,
  });
}

export function trustVisualLane(
  visual: TrustPhaseVisual,
  decayed: boolean,
): TrustVisualLane {
  if (visual.introPending && visual.bondState === 'known') return 'pending';
  if (visual.bondState === 'blocked') return 'blocked';
  if (decayed) return 'decayed';
  if (visual.bondState === 'mutual') return 'mutual';
  if (visual.bondState === 'trust-sent') return 'trust-sent';
  if (visual.bondState === 'trust-received') return 'trust-received';
  if (visual.verifiedMark) return 'verified';
  return 'known';
}

/**
 * The line from a person to me at the center: everyone on the map has one, and it reads as Trust or as Know.
 * It reads the visual only, which knows my own mark and nothing a contact sent. An introduction that is still pending is
 * neither yet: Know's strength, dashed. How long ago we were in touch changes nothing here: trust ends only when I end it.
 */
export function centerLinePaint(visual: TrustPhaseVisual): LinePaint {
  if (visual.bondState === 'blocked') return { stroke: visual.spokeStroke, opacity: 0.48, width: 1.05, dash: visual.spokeDasharray };
  if (visual.lit) return { stroke: visual.spokeStroke, opacity: 0.95, width: 2.4 };
  if (visual.bondState === 'trust-sent') return TRUST_TO_CENTER_LINE;
  return { ...KNOW_LINE, stroke: visual.spokeStroke, dash: visual.spokeDasharray };
}
