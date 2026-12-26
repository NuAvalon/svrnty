// src/lib/sync/attribution-book.ts
// Who gets blamed for a throw. A v2 envelope whose open or gate THROWS is retried (never acked); it is dropped as undecodable only after K attributed throws,
// and a throw is attributed to the ENVELOPE only in a cycle that PROVED the opener healthy (another envelope opened without throwing). A cycle where everything
// throws says something is wrong HERE, so it counts for nothing. Our own faults (book, dedupe, clock, a missing secret) are never noted, so they can never reach K.
//
// In memory, one per poller: a reload resets every count. That errs toward a retry, never toward a drop. Bounded: an id that is acked or no longer in the relay's
// listing is forgotten; at the hard cap the OLDEST entry is evicted and only its count is lost. With more failing ids than the cap, eviction thrashes and nobody
// is dropped (more retries, which the relay's own TTL ends). A relay that re-ids an envelope on every poll never reaches K either (that costs CPU only).
export interface AttributionBook {
  /** Name an envelope whose open or gate THREW in this cycle. Only the causes 'opener' and 'gate' are kept; any other cause is ignored. */
  note(envelopeId: string, cause: string): void;
  /** End of a cycle: returns the ids whose count reached K in this cycle (the caller drops them). `present` = the ids in this poll's listing; `resolved` = ids decided this cycle. */
  settle(a: { healthy: boolean; present: ReadonlySet<string>; resolved: ReadonlySet<string>; whole?: boolean }): string[];
}

export function createAttributionBook(opts: { k?: number; cap?: number } = {}): AttributionBook {
  const k = opts.k ?? 3;
  const cap = opts.cap ?? 1024;
  if (!Number.isSafeInteger(k) || k < 1) throw new Error('attribution-book: k must be a positive whole number');
  if (!Number.isSafeInteger(cap) || cap < 1) throw new Error('attribution-book: cap must be a positive whole number');
  const counts = new Map<string, number>(); // first-inserted first: the oldest entry is the first key
  let noted = new Set<string>();
  return {
    note(envelopeId, cause) {
      if (typeof envelopeId === 'string' && (cause === 'opener' || cause === 'gate')) noted.add(envelopeId);
    },
    settle({ healthy, present, resolved, whole = true }) {
      const thisCycle = noted;
      noted = new Set();
      for (const id of [...counts.keys()]) if ((whole && !present.has(id)) || resolved.has(id)) counts.delete(id); // not whole: `present` is only what this poll saw
      const dropped: string[] = [];
      if (!healthy) return dropped;
      for (const id of thisCycle) {
        if (!present.has(id) || resolved.has(id)) continue;
        const n = (counts.get(id) ?? 0) + 1;
        if (n >= k) {
          counts.delete(id);
          dropped.push(id);
          continue;
        }
        if (!counts.has(id)) while (counts.size >= cap) counts.delete(counts.keys().next().value as string); // the oldest entry loses its count, nothing more
        counts.set(id, n);
      }
      return dropped;
    },
  };
}
