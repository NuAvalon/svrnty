// src/lib/trust/person-id.ts
// WHO A PERSON IS, in ONE place. A person is named by a canonical id: 64 lower-case hex. A contact's fingerprint is kept as it was typed or imported (capitals, padding, colons or spaced
// groups), so every path that must find the SAME person (the Trust tap, Block, Remove, the latch set, the sweeps) cleans it by this one rule: remove separators (white space, colon, dash,
// underscore, dot) and lower-case it, and it must then be exactly 64 hex. Anything else is NOT a person id and is refused (fail closed: not mutual, not trusted; Block and Remove still do
// their visible part). It deliberately does NOT drop other characters: a looser rule could turn a malformed string into someone else's id.
const SEPARATORS = /[\s:\-_.]/g;
const CANONICAL = /^[0-9a-f]{64}$/;

export function canonicalPersonId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const id = raw.replace(SEPARATORS, '').toLowerCase();
  return CANONICAL.test(id) ? id : null;
}
