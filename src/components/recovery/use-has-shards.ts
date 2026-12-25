'use client';

import { useEffect, useState } from 'react';

// Giving is off until the Spell.
export async function hasShards(_fingerprint: string): Promise<boolean> {
  return false;
}

export function useHasShards(fingerprint?: string): boolean {
  const [owner, setOwner] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    setOwner(null);
    if (fingerprint) {
      void hasShards(fingerprint).then(available => {
        if (!cancelled && available) setOwner(fingerprint);
      }).catch(() => { /* Locked or unreadable. Leave giving hidden. */ });
    }
    return () => { cancelled = true; };
  }, [fingerprint]);
  return !!fingerprint && owner === fingerprint;
}
