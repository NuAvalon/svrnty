import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { readFirst, readFirstKeys, readChange, type Answer, type First } from './identity-chain';

// What a friend's phone makes of the key changes it holds for one DID: one pure function of the held
// documents, the root (the state whose safety number he last compared) and what he had at that comparison.
// No caller yet. The order of arrival can't change the end state, also when the store drops signatures
// between arrivals: every state on the path keeps its keys, a dispute writes nothing, only a Verify shortens.

type Bytes = Uint8Array;
const ZERO = new Uint8Array(32);
const NOT_ME = 1;
const hex = (b: Bytes) => bytesToHex(b);

/** A state whose signatures were checked; the store keeps it without them. */
export type HoldEntry = {
  hash: Bytes;
  number: number;
  before: Bytes; // zeros for the first document and for a return by words that names no state
  keys: Bytes | null; // null only for the first state while its keys never came
  kind: 'first' | 'both' | 'words';
  answers: readonly Answer[];
  /** A Verify's root whose second signature hasn't passed yet (rule 10e): its keys count because a person compared its hash;
   *  it is never a checked BOTH, its answers count only while it is the root, and it is written back only as the root. */
  unproven?: true;
};

export type HoldInput = {
  first: Bytes;
  firstKeys: Bytes | null;
  present: Bytes;
  entries: readonly HoldEntry[];
  unchecked: readonly Bytes[];
  root: Bytes;
  settled: readonly Bytes[];
  over: readonly Bytes[];
  /** The words-stolen mark as stored at the last Verify: arrivals never write it. A Verify keeps the stored mark and adds what the new root's own checked
   *  line says. Across a gap the line he had before is NOT carried over, because nothing checked ties it to the number he compared; its mark counts
   *  again when the gap fills and that line lies behind the root. */
  mark: boolean;
  /** Hashes an answer on a compared line speaks against, where no checked step shows them over: refused by compare. */
  against: readonly Bytes[];
};

export type HoldWhy = 'claim' | 'dispute' | 'missing' | 'unreadable' | null;

export type HoldView = {
  current: { hash: Bytes; number: number; keys: Bytes } | null;
  present: Bytes;
  stoppedAt: Bytes | null;
  wait: boolean;
  why: HoldWhy;
  mark: boolean;
  missing: { after: Bytes; firstKeys: boolean } | null;
  entries: HoldEntry[];
  unchecked: Bytes[];
  forget: Bytes[];
  counted: number;
};

type Raw = { bytes: Bytes; hash: Bytes; before: Bytes; kind: 1 | 2; keys: Bytes; number: number; answers: readonly Answer[] };

/** Two changes per state are kept: the one on the path and one other (rule 10c). */
const PER_STATE = 2;

function unreadable(input: HoldInput): HoldView {
  return {
    current: null, present: input.present, stoppedAt: null, wait: true, why: 'unreadable', mark: input.mark,
    missing: null, entries: [...input.entries], unchecked: [...input.unchecked], forget: [], counted: 0,
  };
}

function firstEntry(first: First, firstKeys: Bytes | null): HoldEntry | null {
  let keys: Bytes | null = null;
  if (firstKeys) {
    const read = readFirstKeys(firstKeys, first);
    if (!read.ok) return null;
    keys = read.value.currentKeys;
  }
  return { hash: first.stateHash, number: 0, before: ZERO, keys, kind: 'first', answers: [] };
}

function beforeOf(bytes: Bytes): Bytes | null {
  return bytes.length > 70 ? bytes.subarray(38, 70) : null;
}

/** Reads a raw change. With the keys of the state it names, a BOTH is checked or refused (N1, N2). */
function readRaw(bytes: Bytes, first: First, beforeKeys: Bytes | null):
  { ok: 'checked' | 'unchecked'; raw: Raw } | { ok: false } {
  const read = readChange(bytes, { first, beforeKeys });
  if (!read.ok) return { ok: false };
  const c = read.value;
  const raw: Raw = { bytes, hash: c.stateHash, before: c.before, kind: c.kind, keys: c.newKeys, number: c.number, answers: c.answers };
  return { ok: c.weight === 'both' ? 'checked' : 'unchecked', raw };
}

function toEntry(raw: Raw): HoldEntry {
  return { hash: raw.hash, number: raw.number, before: raw.before, keys: raw.keys, kind: raw.kind === 1 ? 'both' : 'words', answers: raw.answers };
}

type State = {
  first: First;
  byHash: Map<string, HoldEntry>;
  raws: Map<string, Raw>; // one copy per state hash while it can't be checked (N2)
  forget: Bytes[];
  spoiled: boolean;
};

/** Takes every raw change that can now be checked, until nothing changes. */
function settle(input: HoldInput, first: First, rootHex: string): State | null {
  const byHash = new Map<string, HoldEntry>();
  const fe = firstEntry(first, input.firstKeys);
  if (!fe) return null;
  for (const e of input.entries) byHash.set(hex(e.hash), e);
  const overFirst = input.over.some(b => equalBytes(b, fe.hash));
  if (overFirst) { /* proven behind the root by a Verify (rule 10d) */ }
  else if (!byHash.has(hex(fe.hash))) byHash.set(hex(fe.hash), fe);
  else if (!byHash.get(hex(fe.hash))!.keys && fe.keys) byHash.set(hex(fe.hash), fe);
  const s: State = { first, byHash, raws: new Map(), forget: [], spoiled: false };
  // Read without the keys before it, a change reads the same until those keys arrive: once per call is enough.
  const keyless = new Map<Bytes, ReturnType<typeof readRaw>>();
  let pending = [...input.unchecked];
  for (let changed = true; changed;) {
    changed = false;
    const next: Bytes[] = [];
    for (const bytes of pending) {
      const before = beforeOf(bytes);
      if (!before) { s.forget.push(bytes); continue; } // too short to be a change: no document, forgotten (in a dispute too)
      const named = byHash.get(hex(before));
      const keys = bytes[1] === 1 && named?.keys ? named.keys : null;
      let read = keys ? undefined : keyless.get(bytes);
      if (!read) {
        read = readRaw(bytes, first, keys);
        if (!keys) keyless.set(bytes, read);
      }
      if (!read.ok) {
        // keys of the named state held and the second signature wrong: as if never held (N1); ask again (N2)
        if (keys) {
          s.forget.push(bytes);
          // a spoiled copy of a state already held asks for nothing: else anybody passing copies on could make us ask again and again
          let bare = keyless.get(bytes);
          if (!bare) { bare = readRaw(bytes, first, null); keyless.set(bytes, bare); }
          const named2 = bare.ok ? hex(bare.raw.hash) : null;
          const held = named2 ? byHash.get(named2) : undefined;
          const isOver = named2 !== null && input.over.some(b => hex(b) === named2); // behind the root: known by hash, nothing to ask for (rule 6)
          // bytes that don't even read without the keys before them are no document: forgotten, and nothing is asked for (anybody can make such bytes)
          if (bare.ok && !(held?.keys && !held.unproven) && !isOver) s.spoiled = true;
          changed = true;
          for (const [h, r] of s.raws) if (equalBytes(r.bytes, bytes)) s.raws.delete(h); // it may have waited unchecked
        } else s.forget.push(bytes); // doesn't read as a change even without keys: no document. Forgotten, so it can't pile up while a dispute keeps the record as it came
        continue;
      }
      const h = hex(read.raw.hash);
      const had = byHash.get(h);
      if (had?.unproven) {
        // the root of a Verify waiting for its second signature: checked now -> an ordinary entry; else its bytes stay
        if (read.ok === 'checked') { byHash.set(h, toEntry(read.raw)); s.raws.delete(h); changed = true; continue; }
        next.push(bytes);
        if (!s.raws.has(h)) s.raws.set(h, read.raw);
        continue;
      }
      if (had) { changed = true; continue; } // a late copy of a state already known (rule 6)
      if (read.ok === 'checked') { byHash.set(h, toEntry(read.raw)); s.raws.delete(h); changed = true; continue; }
      if (h === rootHex && read.raw.kind === 2) { byHash.set(h, toEntry(read.raw)); changed = true; continue; }
      next.push(bytes);
      if (!s.raws.has(h)) s.raws.set(h, read.raw);
    }
    pending = next;
  }
  for (const b of input.over) s.raws.delete(hex(b)); // rule 6: known by hash, a late copy changes nothing
  return s;
}

function rootKeysFromRaw(s: State, rootHex: string): HoldEntry | null {
  const raw = s.raws.get(rootHex);
  return raw ? toEntry(raw) : null; // rule 10e: a Verify's root whose second signature is unchecked
}

function children(s: State, of: string): HoldEntry[] {
  const out: HoldEntry[] = [];
  for (const e of s.byHash.values()) if (e.kind === 'both' && !e.unproven && hex(e.before) === of) out.push(e);
  return out;
}

/** Behind `from` along CHECKED steps only (rule 0 on 10d's "proven"): a BOTH whose second signature passed proves its
 *  `before`. A WORDS's or an unproven root's `before` is only the words' signature, which a thief can have: it proves nothing. */
function checkedBehind(s: State, from: string): Set<string> {
  const out = new Set<string>();
  let at = s.byHash.get(from);
  while (at && at.kind === 'both' && !at.unproven && !equalBytes(at.before, ZERO)) {
    const h = hex(at.before);
    if (out.has(h)) break;
    out.add(h);
    at = s.byHash.get(h);
  }
  return out;
}

/** Entries from the root to `present` must join; otherwise the record is unreadable. */
function joins(input: HoldInput, s: State): boolean {
  const root = hex(input.root);
  let at = hex(input.present);
  for (let steps = 0; steps <= s.byHash.size + 1; steps++) {
    if (at === root) return true;
    const e = s.byHash.get(at);
    if (!e || equalBytes(e.before, ZERO)) return false;
    at = hex(e.before);
  }
  return false;
}

/** The record read as far as its claims: the settled state, the walk, the mark and THE rule for what is a claim. null = unreadable. holdView and claimsAmong both
 *  read through this, so there is one definition of a claim. */
function readLines(input: HoldInput) {
  const read = readFirst(input.first);
  if (!read.ok) return null;
  const first = read.value;
  const rootHex = hex(input.root);
  const s = settle(input, first, rootHex);
  if (!s) return null;
  if (!s.byHash.has(rootHex)) {
    const r = rootKeysFromRaw(s, rootHex);
    if (!r) return null;
    s.byHash.set(rootHex, { ...r, unproven: true }); // its bytes stay in `unchecked` until the state before it is held
  }
  if (!joins(input, s)) return null;

  // WALK (rule 1): exactly one checked BOTH on this state -> go there; two = dispute. Settled never stops it.
  const path = new Set<string>([rootHex]);
  let cur = rootHex;
  let dispute = false;
  for (;;) {
    const kids = children(s, cur);
    if (kids.length > 1) { dispute = true; break; }
    if (!kids.length) break;
    cur = hex(kids[0].hash);
    if (path.has(cur)) break;
    path.add(cur);
  }

  // ANSWERS (rule 4, N4): from checked BOTHs on the path, the root, and the states behind the root on checked steps.
  const behind = checkedBehind(s, rootHex);
  const answered = new Set<string>();
  let mark = input.mark;
  for (const h of [...path, ...behind]) {
    const e = s.byHash.get(h);
    if (!e || ((e.kind !== 'both' || e.unproven) && h !== rootHex)) continue;
    for (const a of e.answers) {
      answered.add(hex(a.hash));
      if (a.verb === NOT_ME) mark = true;
    }
  }

  // CLAIMS (rule 2): held, not on the path, not behind it, not settled, not answered, whatever the kind.
  const settled = new Set(input.settled.map(hex));
  const over = new Set(input.over.map(hex));
  const against = new Set(input.against.map(hex));
  const isClaim = (h: string) =>
    !path.has(h) && !behind.has(h) && !over.has(h) && !against.has(h) && !settled.has(h) && !answered.has(h);
  return { first, s, rootHex, path, behind, cur, dispute, mark, isClaim };
}

/**
 * Which of these hashes still count as claims, by the view's own rule (rule 2). A hash the record has no copy of IS a claim: it ends only by being on
 * the path, behind the root or over, settled by a Verify, or named by an answer. A record that can't be read ends nothing: every hash comes back.
 */
export function claimsAmong(input: HoldInput, hashes: readonly Bytes[]): Bytes[] {
  const lines = readLines(input);
  return lines ? hashes.filter(h => lines.isClaim(hex(h))) : [...hashes];
}

export function holdView(input: HoldInput): HoldView {
  const lines = readLines(input);
  if (!lines) return unreadable(input);
  const { first, s, rootHex, path, behind, cur, dispute, mark, isClaim } = lines;
  let claims = false;
  for (const h of s.byHash.keys()) if (isClaim(h)) claims = true;
  for (const h of s.raws.keys()) if (isClaim(h)) claims = true;

  // rule 10c: per state the one on the line and one other are kept; more are counted. The line is the path AND what checked steps show behind the root:
  // those entries carry the answers and the mark, so no number of other changes on an old state may count one of them out.
  let counted = 0;
  const kept: HoldEntry[] = [];
  const perState = new Map<string, number>();
  const ordered = [...s.byHash.values()].sort((a, b) =>
    Number(!path.has(hex(b.hash))) - Number(!path.has(hex(a.hash))) ||
    // a claim is kept before anything that is no claim (settled, answered, over), so a counted-out claim never lifts the hold (10c)
    Number(isClaim(hex(b.hash))) - Number(isClaim(hex(a.hash))) || (hex(a.hash) < hex(b.hash) ? -1 : 1));
  // While the root is unproven nothing says yet which entries lie behind it: what was held at that comparison stays until the gap fills.
  // Arrivals can't make that set grow, only a Verify writes it.
  const gap = !!s.byHash.get(rootHex)?.unproven, atVerify = new Set(input.settled.map(hex));
  for (const e of ordered) {
    if (e.unproven && hex(e.hash) !== rootHex) continue; // its bytes, if any, stay in `unchecked` as an ordinary copy
    if (e.kind !== 'both' || path.has(hex(e.hash)) || behind.has(hex(e.hash)) || (gap && atVerify.has(hex(e.hash)))) { kept.push(e); continue; }
    const k = hex(e.before);
    const n = (perState.get(k) ?? ([...path, ...behind].some(p => hex(s.byHash.get(p)?.before ?? ZERO) === k) ? 1 : 0)) + 1;
    perState.set(k, n);
    if (n <= PER_STATE) kept.push(e); else counted++;
  }

  const gone = new Set(input.over.map(hex)); // rule 10f: built on a state behind the root: never checkable, so nothing to ask for
  const needMissing = s.spoiled || [...s.raws.values()].some(r => r.kind === 1 && !gone.has(hex(r.before)) && !s.byHash.get(hex(r.before))?.keys);
  const firstHex = hex(first.stateHash);
  const firstKeysMissing = !input.over.some(b => hex(b) === firstHex) && !s.byHash.get(firstHex)?.keys;
  const unchecked = [...s.raws.values()].map(r => r.bytes);

  if (dispute) {
    // A dispute writes nothing (rule 10b): present and entries stay as they came; no current keys (rule 1).
    return {
      current: null, present: input.present, stoppedAt: s.byHash.get(cur)!.hash, wait: true, why: 'dispute', mark,
      missing: needMissing || firstKeysMissing ? { after: input.present, firstKeys: firstKeysMissing } : null,
      entries: [...input.entries], unchecked: [...input.unchecked].filter(b => !s.forget.includes(b)), forget: s.forget, counted,
    };
  }

  const at = s.byHash.get(cur)!;
  const missing = needMissing || firstKeysMissing ? { after: at.hash, firstKeys: firstKeysMissing } : null;
  let why: HoldWhy = null;
  if (claims && !mark) why = 'claim';
  else if (!at.keys) why = 'missing';
  // A claim holds letters but keeps the current keys: the ask is sealed to them (rule 7). Only a dispute or keys never received give none.
  const current = at.keys ? { hash: at.hash, number: at.number, keys: at.keys } : null;
  return {
    current, present: at.hash, stoppedAt: null, wait: why !== null, why, mark, missing,
    entries: kept, unchecked, forget: s.forget, counted,
  };
}

// What a refused comparison says (stand-in words until confirmed). None of them marks Verified.
export const COPY_SENTENCE = "This copy of {name}'s number couldn't be checked. Nothing was marked. Scan {name}'s number again.";
export const RECORD_SENTENCE = "{name}'s record on this device can't be read, so this number couldn't be checked. Nothing was marked.";
export const OVER_SENTENCE = "{name} has changed keys since this number. Nothing was marked. Compare {name}'s newest number.";
export const ANSWERED_SENTENCE =
  "A later change on {name}'s line disputes this number, so it can't be marked Verified here. {name} can show you their newest number, or change keys once more and show you that one. Nothing was marked.";
export type CompareRefusal = 'copy' | 'record' | 'over' | 'answered';
const SENTENCES: Record<CompareRefusal, string> = { copy: COPY_SENTENCE, record: RECORD_SENTENCE, over: OVER_SENTENCE, answered: ANSWERED_SENTENCE };
const refuse = (result: CompareRefusal) => ({ ok: false as const, result, sentence: SENTENCES[result] });

export type CompareResult =
  | {
    ok: true; root: Bytes; present: Bytes; settled: Bytes[]; over: Bytes[]; against: Bytes[]; entries: HoldEntry[]; unchecked: Bytes[];
    mark: boolean; earlier: boolean;
  }
  | { ok: false; result: CompareRefusal; sentence: string };

/**
 * A Verify (rule 5): the friend compared the number of `document`, which comes with it (M4).
 * Refused as 'copy' (this copy can't be checked), 'record' (the record can't be read), 'over' (he knows that number is
 * over: behind his present state on checked steps, or a checked BOTH is built on it) or
 * 'answered' (an answer on his line speaks against it). Otherwise it becomes the root and everything held is settled. Only what CHECKED
 * steps prove to lie before it becomes over (10d); the answers and mark carried over are the new root's own checked line's,
 * plus what was stored at the last Verify.
 */
export function compare(input: HoldInput, document: Bytes): CompareResult {
  const first = readFirst(input.first);
  if (!first.ok) return refuse('record');
  const view = holdView(input);
  if (view.why === 'unreadable') return refuse('record');
  const s = settle({ ...input, unchecked: [...input.unchecked, document] }, first.value, hex(input.root));
  if (!s) return refuse('record');

  let x: string;
  let xEntry: HoldEntry | undefined;
  const asFirst = readFirst(document);
  if (asFirst.ok) {
    if (!equalBytes(asFirst.value.stateHash, first.value.stateHash)) return refuse('copy');
    x = hex(first.value.stateHash);
    xEntry = s.byHash.get(x);
  } else {
    const before = beforeOf(document);
    const named = before ? s.byHash.get(hex(before)) : undefined;
    const read = readRaw(document, first.value, document[1] === 1 && named?.keys ? named.keys : null);
    if (!read.ok) return refuse('copy');
    x = hex(read.raw.hash);
    if (!s.byHash.has(x) && !s.raws.has(x)) s.raws.set(x, read.raw);
    xEntry = s.byHash.get(x) ?? toEntry(s.raws.get(x)!);
  }

  // His present line: the present state and what lies behind it on checked steps; the root's own answers count while it is root.
  const from = hex(view.stoppedAt ?? view.present);
  const line = checkedBehind(s, from);
  const rootHex = hex(input.root);
  const answeredOnLine = [...line, from].some(h => {
    const e = s.byHash.get(h);
    return e && ((e.kind === 'both' && !e.unproven) || h === rootHex) && e.answers.some(a => hex(a.hash) === x);
  });
  const overSet = new Set(input.over.map(hex));
  if (line.has(x) || overSet.has(x) || children(s, x).length) return refuse('over');
  // A BOTH waiting on x checks with x's keys now: if one passes, x is over (it was built on).
  if (xEntry?.keys) {
    for (const r of s.raws.values()) {
      if (r.kind === 1 && hex(r.before) === x && readRaw(r.bytes, first.value, xEntry.keys).ok === 'checked') return refuse('over');
    }
  }
  if (input.against.some(b => hex(b) === x) || answeredOnLine) return refuse('answered');

  const proven = checkedBehind(s, x);
  for (const h of proven) overSet.add(h);
  const entries: HoldEntry[] = [];
  for (const [h, e] of s.byHash) if (!proven.has(h) && !(e.unproven && h !== x)) entries.push(e);
  if (!s.byHash.has(x)) {
    const raw = s.raws.get(x)!;
    if (raw.kind === 2) { entries.push(toEntry(raw)); s.raws.delete(x); }
    else entries.push({ ...toEntry(raw), unproven: true }); // rule 10e: bytes stay in `unchecked` for the check
  }
  const unchecked = [...s.raws.entries()].filter(([h]) => !proven.has(h)).map(([, r]) => r.bytes);
  // Carried over: the answers on the new root's own checked line (its own, and checked BOTHs behind it), plus the stored ones.
  // Answers speak against a number and go to `against`, whatever the verb and whoever says it (only "not me" sets the mark). Only a checked step makes over; a hash in both stays over.
  const against = new Set(input.against.map(hex));
  let mark = input.mark;
  for (const h of [x, ...proven]) {
    const e = h === x ? xEntry : s.byHash.get(h);
    if (!e || (h !== x && (e.kind !== 'both' || e.unproven))) continue;
    for (const a of e.answers) {
      against.add(hex(a.hash));
      if (a.verb === NOT_ME) mark = true;
    }
  }
  for (const h of overSet) against.delete(h);
  const settled = [...new Set([...s.byHash.keys(), ...s.raws.keys()])].filter(h => !proven.has(h));
  return {
    ok: true, root: hexToBytes(x), present: hexToBytes(x), settled: settled.map(hexToBytes), over: [...overSet].map(hexToBytes),
    against: [...against].map(hexToBytes), entries, unchecked, mark,
    earlier: input.settled.some(b => hex(b) === x) && x !== rootHex,
  };
}
