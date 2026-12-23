// src/lib/identity/frame-safe-name.ts
// A name, made safe to place inside a quoted sentence. It can't close the quotes, start a new line or reorder the text around it. It does NOT make the
// name true: a name can still be a whole sentence, which is why every caller puts it in quotes.

/** Longest name a sentence will show, in code points (the Gate's arrival-name clamp is the same 80). */
export const FRAME_SAFE_NAME_MAX = 80;

// Bidi embedding/override/isolate controls and the directional marks.
const BIDI_CONTROLS = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu;
// The characters that show nothing: the same four that contact-update.ts refuses in a display name (a test keeps the two lists equal). ZWJ is not one
// of them, because emoji families need it.
const NAME_INVISIBLE = /[\u00ad\u200b\u2060\ufeff]/gu;

/** The name with controls, bidi controls and double quotes taken out, white space folded and the length capped. Anything but a string gives ''. */
export function frameSafeName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .replace(/\p{Cc}/gu, ' ') // C0 + C1 controls, newlines included: nothing can break the sentence onto its own line
    .replace(BIDI_CONTROLS, '')
    .replace(/["\u201c\u201d]/gu, "'") // a quote in the name can't close the sentence's own quotes
    .replace(/\s+/gu, ' ')
    .trim();
  return Array.from(cleaned).slice(0, FRAME_SAFE_NAME_MAX).join('');
}

/** True when the cleaned name would show nothing at all, so a sentence needs another word in its place. */
export function isBlankName(raw: unknown): boolean {
  return frameSafeName(raw).replace(NAME_INVISIBLE, '').trim() === '';
}
