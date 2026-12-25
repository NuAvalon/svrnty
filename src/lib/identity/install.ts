import { bytesToHex } from '@noble/hashes/utils.js';

// Device-local only. The timestamp is informational, never an ordering rule.
export function newInstall() {
  return { id: bytesToHex(crypto.getRandomValues(new Uint8Array(16))), installedAt: new Date().toISOString() };
}
