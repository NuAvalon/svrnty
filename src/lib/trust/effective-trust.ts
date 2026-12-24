// src/lib/trust/effective-trust.ts
//
// Trust only for mutual contacts: the ONE check. A person counts as trusted only when three SEALED facts all hold for them, and they are not LATCHED:
//   - the owner's own grant (the owner chose to trust them),
//   - a pass FROM them (they admitted the owner),
//   - a pass the owner ISSUED to them (the owner admitted them),
//   - and no latch: a person the owner blocked or removed (the live beacon latch, whatever its kind) is untrusted whatever the lists still say.
// Nothing on the contact record decides anything: a flag a file, an import or an update can carry means nothing here. This module
// reads no contact field, makes no network call and imports nothing, so it cannot be fed a planted "mutual".
//
// effectiveTrusted() is SYNC so a render path can use it. It reads an in-memory mirror of the three sealed lists and of the latch,
// filled by loadTrustMirror() after unlock. The mirror is dropped on lock, logout and identity switch (clearTrustMirror, a session
// epoch), and on any write to one of the three lists or to a latch (invalidateTrustMirror). Whatever is not loaded reads FALSE: a
// locked, unread, unreadable or stale mirror can only make a person look untrusted, never trusted.

export interface TrustEvidence {
  /** People the owner has chosen to trust. */
  grants: ReadonlySet<string>;
  /** People who admitted the owner (a pass from them is held). */
  outbound: ReadonlySet<string>;
  /** People the owner admitted (a live pass was issued to them). */
  issued: ReadonlySet<string>;
  /** Of the people the three lists above all name, the ones that are LATCHED (or whose latch could not be read). Evidence without this set trusts nobody. */
  latched: ReadonlySet<string>;
}

/** Where the three lists and the latch come from. Each returns canonical person ids; a locked or unreadable source throws. */
export interface TrustEvidenceReaders {
  grants: (owner: string) => Promise<readonly string[]>;
  outbound: (owner: string) => Promise<readonly string[]>;
  issued: (owner: string) => Promise<readonly string[]>;
  /** Of `candidates` (canonical ids), the ones that are latched or whose latch could not be read. Answers about nobody else. */
  latched: (owner: string, candidates: readonly string[]) => Promise<readonly string[]>;
}

/** The durable id every sealed list keys on, for a person and for the owner alike: 64 lower-case hex. Anything else is not an id. */
const CANONICAL_PEER_ID = /^[0-9a-f]{64}$/;

/** The decision. False unless the person is a canonical id, all three facts name them, and the evidence says outright that they are not latched. */
export function effectiveTrustedIn(ev: TrustEvidence | null | undefined, peer: unknown): boolean {
  if (!ev || typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return false;
  return ev.grants?.has(peer) === true && ev.outbound?.has(peer) === true && ev.issued?.has(peer) === true && ev.latched instanceof Set && ev.latched.has(peer) === false;
}

/**
 * Is Trust OFFERED for this person on a screen? Only when the person is a canonical id, the owner holds a pass FROM them and has issued one TO them: the two facts that make them a mutual contact. The owner's grant is not
 * part of it (the grant is what Trust makes) and neither is the latch: a blocked contact is hidden by its own check on the screens, and the tap and effectiveTrusted still refuse and still decide. This only chooses what a screen
 * shows; it never says a person is trusted. Anything not loaded or not well formed answers false, so a locked, unread or unreadable mirror can only HIDE the option.
 */
export function trustOfferedIn(ev: TrustEvidence | null | undefined, peer: unknown): boolean {
  if (!ev || typeof peer !== 'string' || !CANONICAL_PEER_ID.test(peer)) return false;
  return ev.outbound instanceof Set && ev.issued instanceof Set && ev.outbound.has(peer) && ev.issued.has(peer);
}

const mirror = new Map<string, TrustEvidence>();

/**
 * A screen that offers Trust has to redraw when the mirror changes (it loads after an unlock, is dropped and reloaded on every write to the lists, and is cleared on lock). The notice says ONLY that
 * something changed: it carries no owner, no person and no list, and a subscriber re-reads through trustOffered. It fires AFTER the mirror was set, deleted or cleared, never before and never between two
 * steps of one change, and ONLY when what a reader can see changed: a successful load always, a delete or a clear only if something was there; a load that loses a race changes nothing and fires nothing.
 * A subscriber must only note that a redraw is due (bump a counter): it must not start a load or write the mirror from inside a notice. Each subscriber runs in its own try/catch (one that throws stops neither the change nor the others), the loop is synchronous
 * (no await), and it runs over a copy of the list, so a subscriber that subscribes or unsubscribes during a notice cannot break it. State of this module only: the decision readers above do not read it.
 */
const mirrorSubscribers: Array<{ fn: () => void }> = [];
export function onTrustMirrorChange(fn: () => void): () => void {
  const entry = { fn };
  mirrorSubscribers.push(entry);
  return () => {
    const at = mirrorSubscribers.indexOf(entry);
    if (at >= 0) mirrorSubscribers.splice(at, 1);
  };
}
function notifyMirrorChanged(): void {
  for (const entry of [...mirrorSubscribers]) {
    try {
      entry.fn();
    } catch {
      /* a subscriber's fault is its own */
    }
  }
}
/** Moved by every load start and every invalidate, per owner: a read that finishes under an older number is dropped. */
const generation = new Map<string, number>();
/** Moved by every clear (lock, logout, identity switch). A read that finishes under an older epoch is dropped. */
let sessionEpoch = 0;

/** The owner gets the same door as a person: lower-cased, then a canonical id or nothing. Anything else is ignored by every call, so no odd spelling can reach a different mirror than the one it names. */
function ownerKey(owner: unknown): string | null {
  if (typeof owner !== 'string') return null;
  const k = owner.toLowerCase();
  return CANONICAL_PEER_ID.test(k) ? k : null;
}

/** Is this person trusted right now? Never throws; false for anything not loaded. */
export function effectiveTrusted(owner: string, peer: unknown): boolean {
  const k = ownerKey(owner);
  if (!k) return false;
  return effectiveTrustedIn(mirror.get(k), peer);
}

/** Is Trust offered for this person right now, for a screen? Sync; never throws; false for anything not loaded (see trustOfferedIn). */
export function trustOffered(owner: string, peer: unknown): boolean {
  const k = ownerKey(owner);
  if (!k) return false;
  return trustOfferedIn(mirror.get(k), peer);
}

/** Is this owner's mirror loaded right now? A screen that says something is NOT the case ("not linked yet") asks this first: an unloaded mirror reads false for
 *  every person, which is "I don't know", not "no". Sync; never throws. */
export function trustMirrorLoaded(owner: string): boolean {
  const k = ownerKey(owner);
  return k !== null && mirror.has(k);
}

/** A write to the grants, the issued passes or the passes held changed the facts: read false until the next load. */
export function invalidateTrustMirror(owner: string): void {
  const k = ownerKey(owner);
  if (!k) return;
  generation.set(k, (generation.get(k) ?? 0) + 1);
  if (mirror.delete(k)) notifyMirrorChanged();
}

/** Forget every owner (the session-lock hook: lock, logout and identity switch). Anything still being read is dropped when it lands. */
export function clearTrustMirror(): void {
  sessionEpoch++;
  const held = mirror.size > 0;
  mirror.clear();
  if (held) notifyMirrorChanged();
}

/** One list, strictly: an array of canonical ids with no repeat, else null (the source is then unreadable, never partly used). */
function strictSet(x: unknown): Set<string> | null {
  if (!Array.isArray(x)) return null;
  const out = new Set<string>();
  for (const e of x as unknown[]) {
    if (typeof e !== 'string' || !CANONICAL_PEER_ID.test(e) || out.has(e)) return null;
    out.add(e);
  }
  return out;
}

/**
 * Read the three lists and the latch of the people they all name, and publish them for this owner. True only when everything was read,
 * was well formed, and nothing (a lock, a write, a newer load) happened while it was being read. False otherwise, and the owner then reads untrusted: a read
 * that fails also drops what the mirror held for this owner. Never throws, and never carries what a source said into the result.
 */
export async function loadTrustMirror(owner: string, readers: TrustEvidenceReaders): Promise<boolean> {
  const k = ownerKey(owner);
  if (!k) return false;
  const epoch = sessionEpoch;
  const gen = (generation.get(k) ?? 0) + 1;
  generation.set(k, gen);
  let ev: TrustEvidence | null = null;
  try {
    const [g, o, i] = await Promise.all([readers.grants(k), readers.outbound(k), readers.issued(k)]); // the canonical id, so the readers and the mirror always name the same owner
    const grants = strictSet(g);
    const outbound = strictSet(o);
    const issued = strictSet(i);
    if (grants && outbound && issued) {
      // Only the people all three lists name can be trusted, so only they are asked about: never the book, never a person missing a fact.
      const candidates = [...grants].filter((p) => outbound.has(p) && issued.has(p));
      const latched = strictSet(await readers.latched(k, candidates));
      if (latched && [...latched].every((p) => candidates.includes(p))) ev = { grants, outbound, issued, latched };
    }
  } catch {
    ev = null;
  }
  if (epoch !== sessionEpoch || generation.get(k) !== gen) return false; // lost the race: not ours to publish or to clear
  if (!ev) {
    if (mirror.delete(k)) notifyMirrorChanged();
    return false;
  }
  mirror.set(k, ev);
  notifyMirrorChanged();
  return true;
}
