// The relay's stored size for the carrier tests. Tests only: the real size is the binding's (carrier-binding.ts).

/** base64 of the sealed cell: 4 bytes per 3. */
export const testStoredSize = (sealedLength: number): number => Math.ceil(sealedLength / 3) * 4;
