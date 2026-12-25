// Without SVRNTY_TRUST_ROUTES=1 on the server, the proxies pass on nothing that adds to the relay's list of who trusts whom, or joins it.
// Run: npx tsx --test src/lib/satellite/trust-routes.test.ts
import { afterEach, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { NextRequest } from 'next/server';
import * as allowed from '../../../app/api/satellite/allowed/[...path]/route';
import * as psi from '../../../app/api/satellite/trust/psi/[...path]/route';

const OWNER = 'a'.repeat(64), OTHER = 'b'.repeat(64);
const realFetch = globalThis.fetch;
let asked: string[] = [];
beforeEach(() => {
  asked = [];
  delete process.env.SVRNTY_TRUST_ROUTES;
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    asked.push(`${init?.method ?? 'GET'} ${new URL(String(url)).pathname}`);
    return new Response('{}', { status: 200 });
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; delete process.env.SVRNTY_TRUST_ROUTES; });

const at = (path: string[]) => ({ params: Promise.resolve({ path }) });
const req = (method: string, body?: object) => new NextRequest('http://localhost/x', { method, headers: { 'X-Signature': '1:c2ln' }, ...(body ? { body: JSON.stringify(body) } : {}) });
const add = { sender_fingerprint: OTHER, signature: '1:c2ln' };

const REFUSED: Array<[string, () => Promise<Response>]> = [
  ['adding a person', () => allowed.POST(req('POST', add), at([OWNER]))],
  ['who added me', () => allowed.GET(req('GET'), at([OWNER, 'inbound']))],
  ['who added me, with an encoded slash in one segment', () => allowed.GET(req('GET'), at([`${OWNER}/inbound`]))],
  ['starting a discovery session', () => psi.POST(req('POST', {}), at(['initiate']))],
  ['reading sessions that name me', () => psi.GET(req('GET'), at(['pending', OWNER]))],
  ['posting to the public key road', () => psi.POST(req('POST', {}), at(['satellite-key']))],
];

for (const [what, call] of REFUSED) {
  for (const value of [undefined, '', '0', 'true', ' 1'])
    test(`${what} is refused and never reaches the satellite (setting: ${JSON.stringify(value)})`, async () => {
      if (value !== undefined) process.env.SVRNTY_TRUST_ROUTES = value;
      assert.equal((await call()).status, 403);
      assert.deepEqual(asked, []);
    });
  test(`${what} passes when the operator turned it on`, async () => {
    process.env.SVRNTY_TRUST_ROUTES = '1';
    assert.equal((await call()).status, 200);
    assert.equal(asked.length, 1);
  });
}

test('taking a person off, reading my own list and the public key always pass', async () => {
  assert.equal((await allowed.DELETE(req('DELETE'), at([OWNER, OTHER]))).status, 200);
  assert.equal((await allowed.GET(req('GET'), at([OWNER]))).status, 200);
  assert.equal((await psi.GET(req('GET'), at(['satellite-key']))).status, 200);
  assert.deepEqual(asked, [`DELETE /allowed/${OWNER}/${OTHER}`, `GET /allowed/${OWNER}`, 'GET /trust/psi/satellite-key']);
});
