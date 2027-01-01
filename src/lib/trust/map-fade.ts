// src/lib/trust/map-fade.ts
// When a star or a line of the trust map begins to fade in. They come one after the other, but the last one never waits longer than MAP_FADE_SPREAD_S: a line stays
// invisible until its wait is over, so a wait that grows with the number of lines would hide the last of 1,200 for 24 seconds.
export const MAP_FADE_SPREAD_S = 0.4;

/** The CSS animation-delay of the i-th one. */
export function fadeDelay(i: number, base = 0, step = 0.02): string {
  return `${(base + Math.min(Math.max(0, i) * step, MAP_FADE_SPREAD_S)).toFixed(3)}s`;
}
