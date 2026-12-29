// src/lib/sync/owed-history.ts
// Writes the owed-update history outcomes AFTER relay answers. The history row stores the structured outcome and the person id
// (the same audience list method history already had), never the person's name. Names are read from the book when the line is drawn.

import type { OwedPerson } from '../contacts/owed-updates';
import { upsertOwedOutcomeRevision, type MethodKind } from '@/components/identity/method-history';

export function owedFieldName(method: string): string {
  if (method === 'email') return 'email';
  if (method === 'site' || method === 'website') return 'website';
  if (method === 'signal') return 'Signal number';
  return `${method} number`;
}

/** One structured outcome per method the person was owed. Written only by the runner after the answer exists. */
export async function recordOwedOutcome(ownerFingerprint: string, event: { kind: 'accepted' | 'refused'; person: OwedPerson }): Promise<void> {
  for (const [method, owed] of Object.entries(event.person.methods)) {
    upsertOwedOutcomeRevision(ownerFingerprint, {
      kind: method as MethodKind,
      value: owed.value,
      recipientFingerprints: [event.person.person],
      owedOutcome: { result: event.kind === 'accepted' ? 'sent' : 'not-sent' },
    });
  }
}

/** H1/H2 for the first batch, once its relay answers exist. One structured revision per answered person. */
export async function recordDirectOwedAnswers(ownerFingerprint: string, input: {
  method: string;
  value: string;
  accepted: ReadonlySet<string>;
  refused: ReadonlySet<string>;
}): Promise<void> {
  for (const person of input.accepted) {
    upsertOwedOutcomeRevision(ownerFingerprint, {
      kind: input.method as MethodKind,
      value: input.value,
      recipientFingerprints: [person],
      owedOutcome: { result: 'sent' },
    });
  }
  for (const person of input.refused) {
    upsertOwedOutcomeRevision(ownerFingerprint, {
      kind: input.method as MethodKind,
      value: input.value,
      recipientFingerprints: [person],
      owedOutcome: { result: 'not-sent' },
    });
  }
}
