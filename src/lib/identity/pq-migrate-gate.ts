// src/lib/identity/pq-migrate-gate.ts: Does an imported backup go to the "add post-quantum keys" step?
// That step GENERATES new PQ keys for the imported identity. For a canonical (64-hex) id the id commits to the PQ publics the identity
// already has, so fresh keys can never belong to it: the client would knowingly write a pq row the store refuses (and that today silently
// holds secrets peers don't seal to). So only a pre-canonical (40-hex) identity may take it; a canonical one carries on as if the person
// chose "skip" (its identity still opens; PQ secrets come from a backup that carries them). No new text: the existing skip road.
import { ownerIsCanonical } from './key-bind';

export function offersPqMigration(backup: { pq_keys?: unknown; identity?: { identity?: { fingerprint?: unknown } } } | null | undefined): boolean {
  if (!backup || backup.pq_keys) return false;
  const fp = backup.identity?.identity?.fingerprint;
  if (typeof fp !== 'string' || fp.length === 0) return false;
  return !ownerIsCanonical(fp);
}
