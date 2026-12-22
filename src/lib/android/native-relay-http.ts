// native-relay-http.ts — narrowly scoped relay POST transport for Android.
// The WebView CSP remains connect-src 'self'; on native this crosses through a
// purpose-built plugin that only permits the two relay endpoints on the
// configured HTTPS relay origin. It is not a general network bypass.

import { Capacitor, registerPlugin } from '@capacitor/core';
import {
  validateRelayJsonData,
  validateRelayJsonResponse,
  validateRelayOrigin,
  type RelayJsonValidation,
} from './relay-validation';

export type RelayPostKind = 'envelope' | 'invite';

export type NativeRelayPostResult = {
  status: number;
  contentType: string;
  body: string;
};

export interface SvrntyRelayHttpPlugin {
  postJson(opts: {
    url: string;
    body: string;
    kind: RelayPostKind;
    allowedOrigin?: string;
  }): Promise<NativeRelayPostResult>;
}

const nativeRelayHttp = registerPlugin<SvrntyRelayHttpPlugin>('SvrntyRelayHttp');

export type RelayPostJsonResult =
  | { ok: true; status: number; data: unknown }
  | { ok: false; error: string };

function validationError(validation: RelayJsonValidation): string {
  return validation.ok ? 'relay response validation failed' : validation.error;
}

function exactEndpointPath(kind: RelayPostKind): string {
  return kind === 'invite' ? '/api/relay' : '/api/relay/envelope';
}

function validateExactEndpoint(urlText: string, kind: RelayPostKind): void {
  let url: URL;
  try {
    url = new URL(urlText, 'https://relative-relay.invalid');
  } catch {
    throw new Error('relay URL is not a valid URL');
  }
  const expected = exactEndpointPath(kind);
  if (url.pathname !== expected) throw new Error(`relay path must be exactly ${expected}`);
  if (url.username || url.password) throw new Error('relay URL must not contain userinfo');
  if (url.search) throw new Error('relay URL must not contain a query string');
  if (url.hash) throw new Error('relay URL must not contain a fragment');
}

function validateNativeResult(result: NativeRelayPostResult, kind: RelayPostKind): RelayPostJsonResult {
  if (result.status < 200 || result.status >= 300) {
    return { ok: false, error: `relay HTTP ${result.status}` };
  }
  if (!result.contentType.toLowerCase().includes('application/json')) {
    return { ok: false, error: `relay returned non-JSON content-type ${result.contentType || '(missing)'}` };
  }
  let data: unknown;
  try {
    data = JSON.parse(result.body);
  } catch {
    return { ok: false, error: 'relay returned invalid JSON' };
  }
  const validation = validateRelayJsonData(data, kind);
  if (!validation.ok) return { ok: false, error: validationError(validation) };
  return { ok: true, status: result.status, data: validation.data };
}

/** POST one JSON relay operation. Mesh-only is enforced before origin
 *  validation, plugin invocation, retries, or any other network path. */
export async function postRelayJson(opts: {
  url: string;
  body: string;
  kind: RelayPostKind;
  meshOnly?: boolean;
  allowedOrigin?: string;
  nativePlugin?: SvrntyRelayHttpPlugin;
}): Promise<RelayPostJsonResult> {
  if (opts.meshOnly === true) throw new Error('mesh-only: relay disabled');

  const isNative = Capacitor.isNativePlatform();
  const originValidation = validateRelayOrigin(opts.url, isNative);
  if (!originValidation.ok) throw new Error(originValidation.error);
  validateExactEndpoint(opts.url, opts.kind);

  if (isNative) {
    const plugin = opts.nativePlugin ?? nativeRelayHttp;
    const result = await plugin.postJson({
      url: opts.url,
      body: opts.body,
      kind: opts.kind,
      ...(opts.allowedOrigin ? { allowedOrigin: opts.allowedOrigin } : {}),
    });
    return validateNativeResult(result, opts.kind);
  }

  const response = await fetch(opts.url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: opts.body,
  });
  const validation = await validateRelayJsonResponse(response, opts.kind);
  if (!validation.ok) return { ok: false, error: validationError(validation) };
  return { ok: true, status: response.status, data: validation.data };
}
