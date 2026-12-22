// src/lib/android/relay-validation.ts — validates that experimental Android BLE/relay
// fallback is speaking to a real relay API rather than the Capacitor static app shell.

export type RelayOriginValidation =
  | { ok: true; origin: string; endpoint: string }
  | { ok: false; error: string };

export type RelayJsonValidation =
  | { ok: true; data: unknown }
  | { ok: false; error: string };

function trimTrailingSlashes(value: string): string {
  return value.replace(/\/+$/, '');
}

function endpointForParsed(url: URL): string {
  const base = trimTrailingSlashes(url.toString());
  return base.endsWith('/envelope') ? base : `${base}/envelope`;
}

/** Validate and normalize the relay base/endpoint URL. Native Capacitor cannot
 *  use a relative URL: https://localhost is the static exported app, not an API. */
export function validateRelayOrigin(rawUrl: string, isNative: boolean): RelayOriginValidation {
  const input = rawUrl.trim();
  if (!input) return { ok: false, error: 'relay URL is empty' };

  if (input.startsWith('/')) {
    if (isNative) return { ok: false, error: 'relative relay URLs resolve to the static Android app shell; use an explicit https relay origin' };
    const base = trimTrailingSlashes(input);
    return { ok: true, origin: 'relative', endpoint: base.endsWith('/envelope') ? base : `${base}/envelope` };
  }

  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return { ok: false, error: 'relay URL is not a valid URL' };
  }

  if (isNative) {
    const host = url.hostname.toLowerCase();
    if (host === 'localhost') {
      return { ok: false, error: 'https://localhost is the static Android app shell, not a relay API' };
    }
    if (host === '127.0.0.1' || host === '[::1]') {
      return { ok: false, error: 'loopback relay origins are not allowed on native Android' };
    }
    if (url.protocol !== 'https:') {
      return { ok: false, error: 'native relay URLs must use an explicit https origin' };
    }
    return { ok: true, origin: url.origin, endpoint: endpointForParsed(url) };
  }

  if (url.protocol !== 'https:') {
    return { ok: false, error: 'absolute relay URLs must use https' };
  }
  return { ok: true, origin: url.origin, endpoint: endpointForParsed(url) };
}


/** Validate the exact relay JSON object schema independent of transport. */
export function validateRelayJsonData(data: unknown, kind: 'envelope' | 'invite'): RelayJsonValidation {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { ok: false, error: 'relay JSON response was not an object' };
  }
  if (kind === 'envelope') {
    const status = (data as { status?: unknown }).status;
    if (status !== 'queued') return { ok: false, error: 'relay envelope ack did not have status=queued' };
    return { ok: true, data };
  }
  const code = (data as { code?: unknown }).code;
  const expiresAt = (data as { expiresAt?: unknown }).expiresAt;
  if (typeof code !== 'string' || code.length === 0 || typeof expiresAt !== 'string' || expiresAt.length === 0) {
    return { ok: false, error: 'relay invite response lacked a non-empty code and expiresAt' };
  }
  return { ok: true, data };
}

/** Validate both the transport and exact uniform response schema. A static
 *  app-shell HTML document can be HTTP 200, but it is never relay acceptance. */
export async function validateRelayJsonResponse(
  res: Response,
  kind: 'envelope' | 'invite',
): Promise<RelayJsonValidation> {
  if (!res.ok) return { ok: false, error: `relay HTTP ${res.status}` };
  const contentType = res.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return { ok: false, error: `relay returned non-JSON content-type ${contentType || '(missing)'}` };
  }
  let data: unknown;
  try {
    data = await res.json();
  } catch {
    return { ok: false, error: 'relay returned invalid JSON' };
  }
  return validateRelayJsonData(data, kind);
}
