// src/lib/messaging/transport-deliver.test.ts
// Byte-compatibility proof for the http-relay adapter: the exact POST shape and the exact
// status-class mapping today's send path implements inline (spec §6.5 step 2 — "byte-for-byte
// compatible"). Run: npx tsx --test src/lib/messaging/transport-deliver.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { httpRelayTransport } from './transport-deliver';

const PREP = { mailbox_id: 'mbx_test', bytes: 'c2VhbGVkLWJsb2I=' };

function fakeFetch(status: number, opts?: { hangMs?: number; throwErr?: boolean }) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const impl = (async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), init });
    if (opts?.throwErr) throw new Error('network down');
    if (opts?.hangMs) {
      await new Promise((res, rej) => {
        const t = setTimeout(res, opts.hangMs);
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          rej(new Error('aborted'));
        });
      });
    }
    return { ok: status >= 200 && status < 300, status } as Response;
  }) as typeof fetch;
  return { impl, calls };
}

test('2xx → delivered, and the POST shape is byte-identical to today', async () => {
  const { impl, calls } = fakeFetch(200);
  const t = httpRelayTransport({ relayBase: '/api/relay', fetchImpl: impl });
  const r = await t.deliver(PREP);
  assert.equal(r.status, 'delivered');
  assert.equal(r.transport, 'http-relay');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, '/api/relay/envelope');
  assert.equal(calls[0].init?.method, 'POST');
  assert.equal(
    (calls[0].init?.headers as Record<string, string>)['Content-Type'],
    'application/json',
  );
  // the exact body shape: {mailbox_id, blob} — blob key name pinned (relay contract).
  assert.equal(calls[0].init?.body, JSON.stringify({ mailbox_id: PREP.mailbox_id, blob: PREP.bytes }));
});

test('4xx → refused (terminal: the relay looked and stored nothing)', async () => {
  for (const status of [400, 413, 429]) {
    const { impl } = fakeFetch(status);
    const t = httpRelayTransport({ fetchImpl: impl });
    const r = await t.deliver(PREP);
    assert.equal(r.status, 'refused', `status ${status}`);
    assert.equal(r.detail?.httpStatus, status);
  }
});

test('5xx → unconfirmed (the answer can be lost AFTER the relay stored it)', async () => {
  for (const status of [500, 502, 504]) {
    const { impl } = fakeFetch(status);
    const t = httpRelayTransport({ fetchImpl: impl });
    const r = await t.deliver(PREP);
    assert.equal(r.status, 'unconfirmed', `status ${status}`);
  }
});

test('network throw → unconfirmed, never delivered/not-sent', async () => {
  const { impl } = fakeFetch(0, { throwErr: true });
  const t = httpRelayTransport({ fetchImpl: impl });
  const r = await t.deliver(PREP);
  assert.equal(r.status, 'unconfirmed');
});

test('timeout → unconfirmed, and the race fires even if fetch ignores the abort signal', async () => {
  // a fetch that hangs 5s while NEVER listening to the signal: the bounded race must still
  // resolve at the timeout — today's hard-race semantic, not just an abort hint.
  const ignoreSignal = (async () => {
    await new Promise((res) => setTimeout(res, 5000));
    return { ok: true, status: 200 } as Response;
  }) as typeof fetch;
  const t = httpRelayTransport({ fetchImpl: ignoreSignal, timeoutMs: 50 });
  const started = Date.now();
  const r = await t.deliver(PREP);
  assert.equal(r.status, 'unconfirmed');
  assert.ok(Date.now() - started < 1000, 'the race, not the hang, decided');
});

test('bytes pass through byte-identically — the pipe never re-seals, never re-frames', async () => {
  const weird = 'AAECA//+/f7+AA=='; // arbitrary base64 the adapter must not touch
  const { impl, calls } = fakeFetch(200);
  const t = httpRelayTransport({ fetchImpl: impl });
  await t.deliver({ mailbox_id: 'mbx_x', bytes: weird });
  const sent = JSON.parse(String(calls[0].init?.body));
  assert.equal(sent.blob, weird);
});
