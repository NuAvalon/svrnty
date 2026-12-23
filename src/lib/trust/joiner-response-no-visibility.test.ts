// src/lib/trust/joiner-response-no-visibility.test.ts: the joiner's answer to the giver carries no visibility answer. Whether the owner shows somebody is decided and kept on
// the owner's own device (the switch, the saved choices, the default) and is never part of what is sent: so an untouched tap that writes nothing cannot send a "shown"
// either, and a "private" saved meanwhile stays the only answer. A new field in the answer that names a visibility turns this red and forces that review.
// Run: npx tsx --test src/lib/trust/joiner-response-no-visibility.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildJoinerResponseEnvelope } from './joiner-response';

const ROOT = join(__dirname, '..', '..', '..');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => readFileSync(join(ROOT, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const FORBIDDEN = /visib|know_?choice|show|hidden|pending|reveal|private/i;
/** The signing inputs: handed to the signer, never put in the answer (V1 proves the answer holds no such key). */
const SIGNING_ONLY = new Set(['privateKeyArmored']);

function keysOf(v: unknown, out: string[] = []): string[] {
  if (Array.isArray(v)) v.forEach((x) => keysOf(x, out));
  else if (v !== null && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); keysOf(x, out); }
  return out;
}
function fieldsOf(rel: string, iface: string): string[] {
  const src = code(rel);
  const start = src.indexOf(`export interface ${iface} {`);
  assert.ok(start >= 0, `PRECONDITION: ${iface} found in ${rel}`);
  const body = src.slice(start, src.indexOf('\n}', start));
  return [...body.matchAll(/^\s+(\w+)\??\s*:/gm)].map((m) => m[1]);
}

test('V1 the answer built with every optional field holds no key that names a visibility, at any depth', () => {
  const env = buildJoinerResponseEnvelope({
    joinerFp: 'a'.repeat(64),
    joinerEpoch: 0,
    joinerPubKeyArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----',
    joinerName: 'Bob',
    giverFp: 'b'.repeat(64),
    inviteNonce: 'GRoW42',
    joinerPqSigPublicKey: 'c2ln',
    joinerPqKemPublicKey: 'a2Vt',
    joinerNextAuthorityCommitment: 'd'.repeat(64),
    ts: '2026-12-22T00:00:00.000Z',
  });
  const keys = keysOf(env);
  assert.ok(keys.includes('joiner_fingerprint') && keys.includes('joiner_next_authority_commitment'), 'CONTROL: the walk sees the answer, optional fields included');
  assert.deepEqual(keys.filter((k) => FORBIDDEN.test(k)), []);
});

test('V2 (source) no field of the sender, the builder args or the answer names a visibility', () => {
  const fields = [
    ...fieldsOf('src/lib/sync/send-joiner-response.ts', 'JoinerResponseSender'),
    ...fieldsOf('src/lib/trust/joiner-response.ts', 'BuildJoinerResponseArgs'),
    ...fieldsOf('src/lib/format/envelope.ts', 'JoinerResponseEnvelope'),
  ];
  assert.ok(fields.includes('displayName') && fields.includes('joinerName') && fields.includes('joiner_fingerprint'), 'CONTROL: all three interfaces were read');
  assert.deepEqual(fields.filter((f) => FORBIDDEN.test(f) && !SIGNING_ONLY.has(f)), []);
});
