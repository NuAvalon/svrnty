// src/lib/util/own-key.ts
// A map keyed by text from outside (a fingerprint, a code) must be read by OWN keys only and written so that "__proto__" is an ordinary key: a plain `m[k]` finds Object.prototype or a built-in for the names every object has, and `m["__proto__"] = v`
// changes the object's prototype instead of adding a key (a row lost on the next JSON round trip).

/** The value under an OWN key, or undefined (also for a null or undefined map). */
export function ownValue<T>(map: Record<string, T> | null | undefined, key: string): T | undefined {
  return map && typeof map === 'object' && Object.hasOwn(map, key) ? map[key] : undefined;
}

/** Set an OWN key, "__proto__" included (defineProperty never runs the prototype setter). */
export function setOwn<T>(map: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(map, key, { value, enumerable: true, writable: true, configurable: true });
}
