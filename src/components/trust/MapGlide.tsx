'use client';
// The drawn side of lib/trust/map-glide.ts: lines, stars and labels that can be moved while they run to their place.
import React, { createContext, useContext, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createMapGlide, type MapGlide } from '@/lib/trust/map-glide';

const GlideContext = createContext<MapGlide | null>(null);
export const MapGlideProvider = GlideContext.Provider;

export function useMapGlide(stars: readonly { id: string; x: number; y: number }[], session: string): MapGlide {
  const [glide] = useState(() => createMapGlide({
    now: () => performance.now(),
    frame: (fn) => { const id = requestAnimationFrame(fn); return () => cancelAnimationFrame(id); },
    hidden: () => document.hidden,
    still: () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false,
  }));
  // The lines and stars below have told their new places before this runs: effects of children come first.
  useLayoutEffect(() => { glide.place(stars, session); }, [glide, stars, session]);
  useEffect(() => {
    const changed = () => glide.hiddenChanged();
    document.addEventListener('visibilitychange', changed);
    return () => { document.removeEventListener('visibilitychange', changed); glide.end(); };
  }, [glide]);
  return glide;
}

/** A line between two stars (or a star and the owner), by their graph ids. */
export function GlideLine({ a, b, x1, y1, x2, y2, ...rest }: { a: string; b: string; x1: number; y1: number; x2: number; y2: number }
  & Omit<React.SVGProps<SVGLineElement>, 'x1' | 'y1' | 'x2' | 'y2' | 'ref'>) {
  const glide = useContext(GlideContext);
  const ref = useRef<SVGLineElement>(null);
  useLayoutEffect(() => (ref.current ? glide?.add(ref.current, { kind: 'line', a, b, x1, y1, x2, y2 }) : undefined), [glide, a, b, x1, y1, x2, y2]);
  return <line ref={ref} x1={x1} y1={y1} x2={x2} y2={y2} {...rest} />;
}

export function GlideStar({ id, children }: { id: string; children: React.ReactNode }) {
  const glide = useContext(GlideContext);
  const ref = useRef<SVGGElement>(null);
  useLayoutEffect(() => (ref.current ? glide?.add(ref.current, { kind: 'star', id }) : undefined), [glide, id]);
  return <g ref={ref}>{children}</g>;
}

/** A name on the map; `sx`, `sy`: pixels for one unit of the map. */
export function GlideLabel({ id, sx, sy, ...rest }: { id: string; sx: number; sy: number } & Omit<React.HTMLAttributes<HTMLSpanElement>, 'id'>) {
  const glide = useContext(GlideContext);
  const ref = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => (ref.current ? glide?.add(ref.current, { kind: 'label', id, sx, sy }) : undefined), [glide, id, sx, sy]);
  return <span ref={ref} {...rest} />;
}
