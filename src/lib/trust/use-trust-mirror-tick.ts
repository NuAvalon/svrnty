// src/lib/trust/use-trust-mirror-tick.ts
// A screen that offers Trust has to redraw when the trust mirror changes (it loads after an unlock, is dropped and reloaded on every write to the lists, and is cleared on lock). This hook ONLY
// bumps a counter, so the screen re-renders and reads the mirror again through trustItemShown. It never starts a load, never invalidates, never clears: the mirror notifies after every successful
// load, so a subscriber that loaded would loop. The notice carries no owner, no person and no list.
import { useEffect, useState } from 'react';
import { onTrustMirrorChange } from '@/lib/trust/effective-trust';

export function subscribeTrustMirrorTick(bump: () => void): () => void {
  return onTrustMirrorChange(bump);
}

export function useTrustMirrorTick(): number {
  const [tick, setTick] = useState(0);
  useEffect(() => subscribeTrustMirrorTick(() => setTick((n) => n + 1)), []);
  return tick;
}
