// src/lib/trust/layout-purge.ts
// The trust map used to save its layout to this device in plaintext: localStorage svrnty.trust-map.layout.v1:<owner> held every
// contact's fingerprint and position, which of them are linked, and my known / verified / trusted state per contact; and
// sessionStorage svrnty.galaxy.ignited.v1:<owner> held contact fingerprints. The contact book is sealed; those copies were not, and
// nothing removed them (not lock, not purge, not "delete me"). The map now keeps its layout in session memory only (layout-memory.ts),
// so these items are only exposure. The root layout runs the boot script below on every page load of the app origin, before the
// app code, so they go even on a device that never opens the map again.
//
// Only items whose name STARTS WITH one of the two prefixes are removed. No other item is touched, and a storage that throws (blocked
// or private mode) is ignored.
//
// Run: npx tsx --test src/lib/trust/layout-purge.test.ts

export const TRUST_MAP_LAYOUT_PREFIX = 'svrnty.trust-map.layout.v1:';
export const TRUST_MAP_IGNITED_PREFIX = 'svrnty.galaxy.ignited.v1:';

type PurgeableStorage = Pick<Storage, 'key' | 'removeItem' | 'length'>;

/** Remove every item in `storage` whose name starts with `prefix`. Returns how many were removed; a missing or throwing storage = 0. */
export function purgeByPrefix(storage: PurgeableStorage | null | undefined, prefix: string): number {
  try {
    if (!storage) return 0;
    const names: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k !== null && k.startsWith(prefix)) names.push(k);
    }
    // Collected first, removed after: removing while indexing would shift the indices and skip items.
    for (const k of names) storage.removeItem(k);
    return names.length;
  } catch {
    return 0;
  }
}

/** Delete every saved trust map layout on this device (localStorage). Returns how many items were removed. */
export function purgeStoredLayouts(
  storage: PurgeableStorage | null | undefined = typeof localStorage === 'undefined' ? undefined : localStorage,
): number {
  return purgeByPrefix(storage, TRUST_MAP_LAYOUT_PREFIX);
}

/** The same removal, for both items, as an inline script for the root layout (it runs before the app code and on pages that never
 *  mount the trust map). */
export const TRUST_MAP_LAYOUT_PURGE_BOOT_SCRIPT = `
(function(){
  function purge(s, p) {
    try {
      if (!s) return;
      var names = [];
      for (var i = 0; i < s.length; i++) { var k = s.key(i); if (k !== null && k.indexOf(p) === 0) names.push(k); }
      for (var j = 0; j < names.length; j++) s.removeItem(names[j]);
    } catch (e) {}
  }
  try { purge(localStorage, ${JSON.stringify(TRUST_MAP_LAYOUT_PREFIX)}); } catch (e) {}
  try { purge(sessionStorage, ${JSON.stringify(TRUST_MAP_IGNITED_PREFIX)}); } catch (e) {}
})();
`;
