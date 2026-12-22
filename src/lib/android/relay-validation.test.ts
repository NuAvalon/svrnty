import { describe, expect, it } from 'vitest';
import { validateRelayJsonResponse, validateRelayOrigin } from './relay-validation';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

describe('validateRelayOrigin', () => {
  it('allows a relative API path on web and normalizes the envelope endpoint', () => {
    expect(validateRelayOrigin('/api/relay', false)).toEqual({
      ok: true,
      origin: 'relative',
      endpoint: '/api/relay/envelope',
    });
    expect(validateRelayOrigin('/api/relay/envelope/', false)).toEqual({
      ok: true,
      origin: 'relative',
      endpoint: '/api/relay/envelope',
    });
  });

  it('rejects relative URLs on native because they hit the static app shell', () => {
    const result = validateRelayOrigin('/api/relay', true);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toContain('static Android app shell');
  });

  it.each(['https://localhost/api/relay', 'http://localhost:3000/api/relay'])(
    'rejects localhost on native: %s',
    (value) => {
      const result = validateRelayOrigin(value, true);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error).toContain('static Android app shell');
    },
  );

  it('rejects loopback development endpoints without an explicit non-default port', () => {
    for (const value of ['http://127.0.0.1/api/relay', 'https://127.0.0.1:3000/api/relay', 'http://127.0.0.1:80/api/relay']) {
      expect(validateRelayOrigin(value, true).ok).toBe(false);
    }
  });

  it('rejects every loopback relay origin on native, including development ports and IPv6', () => {
    for (const value of ['http://127.0.0.1:8787/api/relay', 'https://127.0.0.1:8787/api/relay', 'https://[::1]:8787/api/relay']) {
      const result = validateRelayOrigin(value, true);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error).toContain('loopback relay origins are not allowed');
    }
  });

  it('requires explicit https origins on native', () => {
    expect(validateRelayOrigin('http://relay.example.com/api/relay', true).ok).toBe(false);
    expect(validateRelayOrigin('https://relay.example.com/api/relay', true)).toEqual({
      ok: true,
      origin: 'https://relay.example.com',
      endpoint: 'https://relay.example.com/api/relay/envelope',
    });
  });

  it('requires https for absolute web URLs', () => {
    expect(validateRelayOrigin('http://relay.example.com/api/relay', false).ok).toBe(false);
    expect(validateRelayOrigin('https://relay.example.com/api/relay/', false).ok).toBe(true);
  });

  it('rejects empty and malformed input', () => {
    expect(validateRelayOrigin('', false).ok).toBe(false);
    expect(validateRelayOrigin('not a url', false).ok).toBe(false);
  });
});

describe('validateRelayJsonResponse envelope', () => {
  it('accepts only the uniform queued acknowledgement', async () => {
    await expect(validateRelayJsonResponse(jsonResponse({ status: 'queued' }), 'envelope')).resolves.toMatchObject({ ok: true });
  });

  it('rejects HTTP 200 text/html static app-shell responses', async () => {
    const res = new Response('<!DOCTYPE html><html></html>', {
      status: 200,
      headers: { 'content-type': 'text/html' },
    });
    const result = await validateRelayJsonResponse(res, 'envelope');
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toContain('non-JSON content-type text/html');
  });

  it('rejects non-2xx before reading a success-shaped body', async () => {
    const result = await validateRelayJsonResponse(jsonResponse({ status: 'queued' }, 500), 'envelope');
    expect(result).toEqual({ ok: false, error: 'relay HTTP 500' });
  });

  it('rejects wrong schema, missing status, arrays, and invalid JSON', async () => {
    for (const body of [{ status: 'accepted' }, {}, [], null]) {
      const result = await validateRelayJsonResponse(jsonResponse(body), 'envelope');
      expect(result.ok).toBe(false);
    }
    const invalid = new Response('{not-json', { status: 200, headers: { 'content-type': 'application/json' } });
    await expect(validateRelayJsonResponse(invalid, 'envelope')).resolves.toEqual({ ok: false, error: 'relay returned invalid JSON' });
  });
});

describe('validateRelayJsonResponse invite', () => {
  it('accepts non-empty code and expiresAt strings', async () => {
    const result = await validateRelayJsonResponse(jsonResponse({ code: 'ABC123', expiresAt: '2026-01-01T00:00:00Z' }), 'invite');
    expect(result.ok).toBe(true);
  });

  it('rejects empty, missing, or wrongly typed invite fields', async () => {
    for (const body of [
      {},
      { code: '', expiresAt: 'x' },
      { code: 'x', expiresAt: '' },
      { code: 123, expiresAt: 'x' },
      { code: 'x', expiresAt: 123 },
    ]) {
      const result = await validateRelayJsonResponse(jsonResponse(body), 'invite');
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error).toContain('non-empty code and expiresAt');
    }
  });

  it('rejects HTML even when it is delivered with HTTP 200', async () => {
    const res = new Response('<!DOCTYPE html>', { status: 200, headers: { 'content-type': 'text/html' } });
    expect((await validateRelayJsonResponse(res, 'invite')).ok).toBe(false);
  });
});
