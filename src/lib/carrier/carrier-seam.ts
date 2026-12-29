// src/lib/carrier/carrier-seam.ts
// The seam between the mailbox and the update carrier: a carrier letter that the mailbox's gate cleared goes to `receive` of the carrier THIS TAB runs, now. Dark: nothing in the app builds it.
//
//  - ONE TAB AT A TIME runs the carrier. `takes` is the gate session's question for the letter's type: a tab that doesn't run it leaves the letter at the relay, unclaimed. The answer is a
//    hint, so accept() asks again right before it hands the letter over.
//  - THE CONTACT is the one the PASS was issued to, read from the owner's own pass book. Nothing in the letter names a contact here.
//  - WHAT THE CARRIER ANSWERS is final for the mailbox, a refusal too: the letter is settled and acked. Only a throw, or a turn that was lost in between, leaves it at the relay.
//    It is claimed by then, so it is asked for again when the claim's lease is over (CLAIM_LEASE_MS, five minutes): late, never lost, never twice.
//
// This module imports nothing of the app: the running carrier, the opener and the pass book come in as ports.

import type { UpdateCarrier } from './update-carrier';

/** What this tab runs, or null while it doesn't hold the turn or its carrier isn't ready (the carrier host's current()). */
export interface RunningCarrier {
  owner: string;
  carrier: Pick<UpdateCarrier, 'receive'>;
}

/** An opened carrier letter. `cell` null = it names the carrier's type but is not one of its cells. */
export interface CarrierLetter {
  blob: string;
  cell: Uint8Array | null;
}

export interface CarrierSeam {
  /** The opened letter, or null for any other type. */
  verify(blob: string): Promise<CarrierLetter | null>;
  /** 'taken' = the carrier answered; 'refused' = not a cell, or its pass is no longer in the book; 'undecided' = this tab can't hand it over now. A throw of the carrier or of the book passes through: undecided too. */
  accept(letter: CarrierLetter): Promise<'taken' | 'refused' | 'undecided'>;
}

export interface CarrierSeamDeps {
  owner: string;
  /** Asked for every letter, never kept: a carrier from an earlier answer may be over. */
  current(): RunningCarrier | null;
  /** Through the gate's opener only: { cell } for a carrier letter, null for anything else. */
  open(blob: string): Promise<{ cell: Uint8Array | null } | null>;
  /** The id of the pass that cleared this blob (the gate session's passOf). */
  passOf(blob: string): string | null;
  /** Who that pass was issued to, or null when it is in the book no more. Throws when the book can't be read. */
  peerOfPass(passId: string): Promise<string | null>;
  now(): number;
}

const runs = (owner: string, current: () => RunningCarrier | null): RunningCarrier | null => {
  const r = current();
  return r !== null && r.owner === owner ? r : null;
};

/** The gate session's question (SessionArgs.takes) for the carrier's one letter type. */
export function carrierTakes(type: string, owner: string, current: () => RunningCarrier | null): ReadonlyMap<string, () => boolean> {
  return new Map([[type, () => runs(owner, current) !== null]]);
}

/** One seam per poll cycle, like the gate session it reads. */
export function createCarrierSeam(d: CarrierSeamDeps): CarrierSeam {
  const answered = new Set<string>(); // this cycle's letters the carrier has answered: one letter listed under two envelope ids is handed over once
  return {
    async verify(blob) {
      const opened = await d.open(blob);
      return opened === null ? null : { blob, cell: opened.cell };
    },
    async accept({ blob, cell }) {
      if (cell === null) return 'refused';
      if (answered.has(blob)) return 'taken';
      const passId = d.passOf(blob);
      if (passId === null) return 'undecided';
      const peer = await d.peerOfPass(passId);
      if (peer === null) return 'refused';
      const run = runs(d.owner, d.current); // after the last wait: no step lies between this answer and its use
      if (run === null) return 'undecided';
      await run.carrier.receive(peer, cell, d.now());
      answered.add(blob);
      return 'taken';
    },
  };
}
