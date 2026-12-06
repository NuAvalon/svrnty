// The per-contact visibility switch's words — the one source file the slice's tests pin byte-for-byte
// (Autobots spec, strings section). {name} is the contact's display name as shown elsewhere on that
// screen. It is never a fingerprint, an id or an email — the fill fallback is 'them'.
export const VISIBILITY_SWITCH_COPY = Object.freeze({
  SWITCH_LABEL: 'Show {name} as someone I know',
  SWITCH_HELP:
    'People you both know can see that you know each other, and {name} can introduce you. ' +
    'Only if {name} allows it too. You still choose who to accept.',
  OFF_STATE: "Private: {name} can't show or introduce you.",
  GATE_LINE: 'Before you connect: you can keep {name} private.',
  SAVE_ERROR: "Couldn't save. Try again.",
});

/** Fill {name} with the contact's display name. Card-sourced names are untrusted text: strip control
 *  chars, bound the length, and fall back to 'them' — never to a fingerprint, id or email. */
export function visibilitySwitchFill(template: string, name: string): string {
  const cleaned = (name || '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 80);
  return template.replace(/\{name\}/g, cleaned || 'them');
}
