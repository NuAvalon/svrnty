import { beforeEach, describe, expect, it, vi } from 'vitest';

const state = vi.hoisted(() => ({
  native: true,
  plugin: {
    postJson: vi.fn(),
  },
}));

vi.mock('@capacitor/core', () => ({
  Capacitor: { isNativePlatform: () => state.native },
  registerPlugin: () => state.plugin,
}));

describe('postRelayJson', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    state.native = true;
    vi.unstubAllGlobals();
  });

  it('enforces mesh-only before validation, plugin invocation, or any network request', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const { postRelayJson } = await import('./native-relay-http');

    await expect(postRelayJson({
      url: 'not a url',
      body: '{}',
      kind: 'envelope',
      meshOnly: true,
    })).rejects.toThrow('mesh-only: relay disabled');
    expect(state.plugin.postJson).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('uses the narrow native plugin for envelope posts and validates status=queued', async () => {
    state.plugin.postJson.mockResolvedValue({
      status: 200,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify({ status: 'queued' }),
    });
    const { postRelayJson } = await import('./native-relay-http');

    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{"mailbox_id":"mbx","blob":"abc"}',
      kind: 'envelope',
      meshOnly: false,
      allowedOrigin: 'https://svrnty.is',
    })).resolves.toMatchObject({ ok: true, status: 200 });

    expect(state.plugin.postJson).toHaveBeenCalledTimes(1);
    expect(state.plugin.postJson).toHaveBeenCalledWith({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{"mailbox_id":"mbx","blob":"abc"}',
      kind: 'envelope',
      allowedOrigin: 'https://svrnty.is',
    });
  });

  it('supports a configurable non-localhost self-hosted HTTPS origin', async () => {
    state.plugin.postJson.mockResolvedValue({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ status: 'queued' }),
    });
    const { postRelayJson } = await import('./native-relay-http');

    await expect(postRelayJson({
      url: 'https://relay.example.net/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
      allowedOrigin: 'https://relay.example.net',
    })).resolves.toMatchObject({ ok: true });
    expect(state.plugin.postJson).toHaveBeenCalledWith(expect.objectContaining({
      allowedOrigin: 'https://relay.example.net',
    }));
  });

  it('rejects the wrong endpoint path before plugin or network invocation', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay',
      body: '{}',
      kind: 'envelope',
    })).rejects.toThrow('relay path must be exactly /api/relay/envelope');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'invite',
    })).rejects.toThrow('relay path must be exactly /api/relay');
    expect(state.plugin.postJson).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects query strings and fragments before plugin or network invocation', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://user:pass@svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).rejects.toThrow('relay URL must not contain userinfo');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope?x=1',
      body: '{}',
      kind: 'envelope',
    })).rejects.toThrow('relay URL must not contain a query string');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope#x',
      body: '{}',
      kind: 'envelope',
    })).rejects.toThrow('relay URL must not contain a fragment');
    expect(state.plugin.postJson).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects the Capacitor static localhost shell before native network I/O', async () => {
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://localhost/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).rejects.toThrow('https://localhost is the static Android app shell');
    expect(state.plugin.postJson).not.toHaveBeenCalled();
  });

  it('rejects IPv4 and IPv6 loopback before native network I/O', async () => {
    const { postRelayJson } = await import('./native-relay-http');
    for (const url of ['https://127.0.0.1:8787/api/relay/envelope', 'https://[::1]:8787/api/relay/envelope']) {
      await expect(postRelayJson({
        url,
        body: '{}',
        kind: 'envelope',
      })).rejects.toThrow('loopback relay origins are not allowed');
    }
    expect(state.plugin.postJson).not.toHaveBeenCalled();
  });

  it('rejects a non-2xx native result as a validation failure', async () => {
    state.plugin.postJson.mockResolvedValue({
      status: 429,
      contentType: 'application/json',
      body: JSON.stringify({ status: 'queued' }),
    });
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).resolves.toEqual({ ok: false, error: 'relay HTTP 429' });
  });

  it('rejects non-JSON native content even when status is 200', async () => {
    state.plugin.postJson.mockResolvedValue({
      status: 200,
      contentType: 'text/html',
      body: '<html>static shell</html>',
    });
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).resolves.toEqual({ ok: false, error: 'relay returned non-JSON content-type text/html' });
  });

  it('rejects malformed JSON and exact-schema mismatches', async () => {
    const { postRelayJson } = await import('./native-relay-http');
    state.plugin.postJson.mockResolvedValueOnce({ status: 200, contentType: 'application/json', body: 'not json' });
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).resolves.toEqual({ ok: false, error: 'relay returned invalid JSON' });

    state.plugin.postJson.mockResolvedValueOnce({ status: 200, contentType: 'application/json', body: '{"status":"ok"}' });
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).resolves.toEqual({ ok: false, error: 'relay envelope ack did not have status=queued' });
  });

  it('validates invite schema on native', async () => {
    state.plugin.postJson.mockResolvedValue({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ code: 'abc123', expiresAt: '2026-12-22T03:00:00.000Z' }),
    });
    const { postRelayJson } = await import('./native-relay-http');
    await expect(postRelayJson({
      url: 'https://svrnty.is/api/relay',
      body: '{"encrypted":"abc"}',
      kind: 'invite',
      allowedOrigin: 'https://svrnty.is',
    })).resolves.toMatchObject({
      ok: true,
      data: { code: 'abc123', expiresAt: '2026-12-22T03:00:00.000Z' },
    });
  });

  it('uses WebView fetch on web rather than the native plugin', async () => {
    state.native = false;
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ status: 'queued' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));
    vi.stubGlobal('fetch', fetchMock);
    const { postRelayJson } = await import('./native-relay-http');

    await expect(postRelayJson({
      url: '/api/relay/envelope',
      body: '{}',
      kind: 'envelope',
    })).resolves.toMatchObject({ ok: true, status: 200 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(state.plugin.postJson).not.toHaveBeenCalled();
  });
});
