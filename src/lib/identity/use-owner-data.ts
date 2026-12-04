'use client';
// #1081: re-render when the owner's sealed data lands or changes (a load after unlock, a save, a lock). The data itself is read with the stores' own getters.
import { useSyncExternalStore } from 'react';
import { ownerDataVersion, subscribeOwnerData } from './owner-data';

export function useOwnerDataVersion(): number {
  return useSyncExternalStore(subscribeOwnerData, ownerDataVersion, () => 0);
}
