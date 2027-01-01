// Test double for '@/lib/sync/relay' in the error-text harness bundle. The mode is read off the window at
// call time so one bundle serves every scenario.
export const TYPED_TEXT = 'TYPEDTEXT-7f3a91-ceremony';

type Mode = 'typed' | 'refusal' | 'ok';

export async function createRelay(): Promise<{ url: string; code: string; expiresAt: string }> {
  const mode = ((window as unknown as { __relayMode?: Mode }).__relayMode) ?? 'typed';
  if (mode === 'ok') return { url: 'https://example.test/x/abc', code: 'abc', expiresAt: '2027-01-02T00:00:00Z' };
  if (mode === 'refusal') {
    const err = new Error('TYPEDTEXT-9c1e-refusal') as Error & { code: string; reason: string };
    err.code = 'key-record-does-not-bind';
    err.reason = 'other-identity';
    throw err;
  }
  throw new Error(TYPED_TEXT);
}
