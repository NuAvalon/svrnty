// Test double for '@/lib/identity/own-card' in the error-text harness bundle: a null return stands for a
// locked session (the real builder returns null when the key cannot be read).
export async function buildOwnCard(): Promise<object | null> {
  const mode = (window as unknown as { __cardMode?: string }).__cardMode;
  if (mode === 'locked') return null;
  return { signed: true };
}
