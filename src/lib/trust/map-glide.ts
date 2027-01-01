// src/lib/trust/map-glide.ts
// The stars of the trust map glide to a new place instead of jumping there. React always draws the END state; this moves the drawn elements back to where the eye
// last saw them, before the browser paints, and then lets them run to their place, by writing to the elements themselves.
//
// WHEN NOTHING GLIDES: only a change between two pictures that were both on the screen, one after the other, in the same session, is shown as a movement. The first
// draw, an unlock, another identity, another size of the world, and the return to the app or the tab place everything at once: a movement at the return would show
// whoever holds the phone what changed while nobody looked.
//
// WHAT IS GONE IS GONE: an element that React took away is taken out of the list in the same commit, so a line or a star that went has no frame left.
// NEVER AT THE PRICE OF A STANDSTILL: each frame of a movement paints every moved line again. Measured in a browser without a graphics card: 240 people with 1,200 lines
// (about 1,700 moved elements) glide, the longest frame 39 ms. More than MAP_GLIDE_MOST was never measured and is placed at once; on a slower device the first frame that
// takes longer than MAP_GLIDE_SLOW_MS ends the movement at the place.
//
// Nothing of a movement is stored. The places live in this object only, and end with the map.
export const MAP_GLIDE_MS = 300;
/** After the return to the app: changes that were found while it was hidden may still wait this long to be drawn (know-pairs.ts KNOW_PAIRS_MAX_GAP_MS). */
export const MAP_GLIDE_RETURN_MS = 1_000;
export const MAP_GLIDE_MOST = 2_000;
export const MAP_GLIDE_SLOW_MS = 100;
/** A way shorter than this is no movement (units of the map). */
const LEAST = 0.5;

export interface Place { x: number; y: number }
/** The parts of an element this writes to. */
export interface GlideElement {
  setAttribute(name: string, value: string): void;
  removeAttribute(name: string): void;
  style?: { translate: string };
}
type Item =
  | { kind: 'line'; a: string; b: string; x1: number; y1: number; x2: number; y2: number }
  | { kind: 'star'; id: string }
  | { kind: 'label'; id: string; sx: number; sy: number };
export interface MapGlideDeps {
  now(): number;
  /** Runs fn before the next paint; gives back how to call it off. */
  frame(fn: () => void): () => void;
  hidden(): boolean;
  /** The person asked their device for less movement. */
  still(): boolean;
}

export function createMapGlide(deps: MapGlideDeps) {
  const items = new Map<GlideElement, Item>();
  const moved = new Set<GlideElement>();
  let key: string | null = null;
  let target = new Map<string, Place>();
  /** How far each star is drawn from its place when the movement starts; empty = everybody is at their place. */
  let way = new Map<string, Place>();
  let start = 0;
  let drawn = 0;
  let quietUntil = -Infinity;
  let off: (() => void) | null = null;
  const NONE: Place = { x: 0, y: 0 };

  /** What is left of the way at this moment: 1 at the start, 0 at the end; quick first, then slower. */
  const left = (): number => {
    const t = (deps.now() - start) / MAP_GLIDE_MS;
    return t >= 1 ? 0 : t <= 0 ? 1 : (1 - t) ** 3; // a clock that went back holds the start; the frames go on
  };
  const offBy = (id: string, k: number): Place => {
    const w = k > 0 ? way.get(id) : undefined;
    return w ? { x: w.x * k, y: w.y * k } : NONE;
  };
  function write(k: number): void {
    for (const [el, it] of items) {
      const a = offBy(it.kind === 'line' ? it.a : it.id, k);
      const b = it.kind === 'line' ? offBy(it.b, k) : a;
      const atPlace = a === NONE && b === NONE;
      if (atPlace && !moved.has(el)) continue;
      if (it.kind === 'line') {
        el.setAttribute('x1', String(it.x1 + a.x));
        el.setAttribute('y1', String(it.y1 + a.y));
        el.setAttribute('x2', String(it.x2 + b.x));
        el.setAttribute('y2', String(it.y2 + b.y));
      } else if (it.kind === 'star') {
        if (atPlace) el.removeAttribute('transform');
        else el.setAttribute('transform', `translate(${a.x} ${a.y})`);
      } else if (el.style) el.style.translate = atPlace ? '' : `${a.x * it.sx}px ${a.y * it.sy}px`;
      if (atPlace) moved.delete(el);
      else moved.add(el);
    }
    for (const el of moved) if (!items.has(el)) moved.delete(el); // taken away in the middle of a movement: don't keep it, its name is on it
  }
  function settle(): void {
    off?.();
    off = null;
    way = new Map();
    write(0);
  }
  function step(): void {
    off = null;
    const k = left();
    const slow = deps.now() - drawn > MAP_GLIDE_SLOW_MS;
    drawn = deps.now();
    if (k === 0 || slow) return settle();
    write(k);
    off = deps.frame(step);
  }
  return {
    /** An element that was drawn, with its END place. Gives back how to take it out. */
    add(el: GlideElement, it: Item): () => void {
      items.set(el, it);
      return () => { if (items.get(el) === it) items.delete(el); };
    },
    /** A new picture was drawn: call it after React wrote it and before the browser paints. `session` names the owner, the session and the world it is drawn in. */
    place(stars: readonly { id: string; x: number; y: number }[], session: string): void {
      const k = way.size > 0 ? left() : 0;
      const next = new Map<string, Place>();
      const from = new Map<string, Place>();
      const now = deps.now();
      const glides = session === key && now >= quietUntil && !deps.hidden() && !deps.still();
      for (const s of stars) {
        if (next.has(s.id)) continue; // two rows of one person: the first star has the lines
        next.set(s.id, { x: s.x, y: s.y });
        const old = target.get(s.id);
        if (!glides || !old) continue; // a new star appears at its place
        const o = offBy(s.id, k);
        const d = { x: old.x + o.x - s.x, y: old.y + o.y - s.y };
        if (Math.hypot(d.x, d.y) >= LEAST) from.set(s.id, d);
      }
      key = session;
      target = next;
      let many = 0;
      for (const it of items.values()) if (it.kind === 'line' ? from.has(it.a) || from.has(it.b) : from.has(it.id)) many += 1;
      if (many === 0 || many > MAP_GLIDE_MOST) return settle();
      way = from;
      start = drawn = now;
      write(1);
      off ??= deps.frame(step);
    },
    /** The app or the tab was hidden or came back: everything is at its place, and what is drawn in the next moment is placed at once. */
    hiddenChanged(): void {
      quietUntil = deps.now() + MAP_GLIDE_RETURN_MS;
      settle();
    },
    /** The map goes away. */
    end(): void {
      settle();
      key = null;
      target = new Map();
    },
  };
}
export type MapGlide = ReturnType<typeof createMapGlide>;
