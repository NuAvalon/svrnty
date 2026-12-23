// src/lib/trust/pass-exchange-state.ts
// Plan v8 R5 BY DERIVATION (it SUPERSEDES v8 :36's "one field written with the contact"): whether the pass
// exchange with a person has finished on THIS device, read from the sealed lists, never from a field on the contact row (a file, an import, a restore or an old road
// could leave such a field out).
//   - 'mutual': the owner holds a pass FROM them and has issued one TO them. Decided by trustOfferedIn, the SAME function the screens' Trust offer uses, over the
//     same mirror of the sealed lists: one reader, never two copies. Checked FIRST, so a set waiting for a second Grow never turns mutual into waiting.
//   - 'waiting-for-their-pass': not mutual, and a set made at the owner's own Accept waits for them (the giver's pass hasn't come in a frame yet: M3).
//   - 'none': anything else, AND every doubt: a mirror not loaded, a locked session, an unreadable record. Never a throw.
// NOT AN AUTHORISATION: this is a reading for words on a screen. Nothing may grant, send or reveal on 'mutual'; trust stays with the pair gate
// (the pair-gate evidence in effective-trust.ts, which also needs the owner's grant and is not this). A source test pins its callers.
import { trustOffered } from './effective-trust';
import { hasWaitingSet } from '@/lib/identity/client-store';

export type PassExchangeState = 'mutual' | 'waiting-for-their-pass' | 'none';

export interface PassExchangeStateDeps {
  offered(owner: string, peer: string): boolean;
  waiting(owner: string, peer: string): Promise<boolean>;
}

const realDeps: PassExchangeStateDeps = { offered: trustOffered, waiting: hasWaitingSet };

export async function passExchangeState(owner: string, peer: string, deps: PassExchangeStateDeps = realDeps): Promise<PassExchangeState> {
  try {
    if (deps.offered(owner, peer)) return 'mutual';
    return (await deps.waiting(owner, peer)) ? 'waiting-for-their-pass' : 'none';
  } catch {
    return 'none';
  }
}
