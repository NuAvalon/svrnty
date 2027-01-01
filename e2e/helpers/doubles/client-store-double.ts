// Test double for '@/lib/identity/client-store' in the menu half of the error-text harness. clearAll throws
// an error whose message carries typed text; the test holds that the text reaches neither the screen nor the log.
export const MENU_TYPED_TEXT = 'TYPEDTEXT-4d2b88-menu';

export async function listIdentities(): Promise<never[]> { return []; }
export async function checkPassphraseFor(): Promise<string> { return 'ok'; }
export async function clearAll(): Promise<void> { throw new Error(MENU_TYPED_TEXT); }
export function lockSession(): void { /* no-op in the harness */ }
export async function setActiveFingerprint(): Promise<void> { /* no-op in the harness */ }
