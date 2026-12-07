// src/components/verify/verify-gate.ts
// When the Verify sheet may let the owner say "I've checked this code with them". The sentence is about the code the sheet SHOWS; with nothing shown there is nothing to have checked, so the box and
// Confirm stay off, whatever the tick says. Pure: no store, no network.

/** True when the sheet is showing some code: any text that is not blank. */
export function codeIsShown(grouped: string): boolean {
  return typeof grouped === 'string' && grouped.trim() !== '';
}

/** The box can be ticked when a code is shown and nothing is being saved. */
export function tickBoxEnabled(grouped: string, busy: boolean): boolean {
  return codeIsShown(grouped) && !busy;
}

/** Confirm by the tick: a code is shown, the owner ticked, and nothing is being saved. */
export function confirmByTickEnabled(grouped: string, ticked: boolean, busy: boolean): boolean {
  return codeIsShown(grouped) && ticked && !busy;
}
