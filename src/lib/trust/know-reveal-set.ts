// src/lib/trust/know-reveal-set.ts
// The ONE answer to "is this person in the know reveal set?". Every place that reveals a person through
// the know layer asks this and nothing else: the list of peers a round may name (getKnownPeers), the pass
// that completes or drops a session already in flight (runPsiCompletionPass), and the headless report.
//
// The reveal set is: the owner's open-visibility box is ticked, and the person is not blocked, and the
// person is not held back. "Held back" is the one projected bit per_contact_private on the edge:
// contactRecordToEdge sets it for a person the owner switched off AND for a person the owner was never
// asked about (readVisibility says hidden for both), so "never asked" wins over a ticked box.
//
// It reads an EDGE (the output of contactRecordToEdge), never a raw record, so no place can re-derive
// the rule from a different field. The bit is derived at read time and never written back to a record.
// Truthy exclusion: a malformed flag leaves the person out.

export interface RevealSetEdge {
  open_visibility?: boolean;
  per_contact_private?: boolean;
  blocked?: boolean;
}

export function inKnowRevealSet(edge: RevealSetEdge): boolean {
  return edge.open_visibility === true && !edge.per_contact_private && !edge.blocked;
}
