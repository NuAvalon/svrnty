// src/lib/sync/wire-types-route.test.ts
// The handled-types list (wire-types.ts) and the real routes must agree BOTH ways. A type that is listed but not routed would be dropped by
// the catch-all; a type that is routed but not listed would be called 'future-type' on the build that handles it, or the reverse on the next
// one. Either is a silent loss of a real frame, worse than the false count future-type fixes. So:
//   R1 every listed type, as a well-formed body, reaches ITS seam through consume (accept asked; the catch-all never opens it);
//   R2 every seam consumeOne routes by `deps.<seam>.verify(` is listed, either with its types or as an untyped seam;
//   R3 every exported *_WIRE_TYPE constant in src/lib is listed;
//   R4 a listed type is never future-type.
// Run: npx tsx --test src/lib/sync/wire-types-route.test.ts

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readKey } from 'openpgp';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { parseNoteWire } from '@/lib/messaging/seal';
import { parseReceiptWireV1, RECEIPT_V1_WIRE_TYPE } from '@/lib/messaging/receipt-wire-v1';
import { parseContactUpdateWire } from './contact-update-envelope';
import { consumeInboundContactUpdates, type ConsumeDeps, type DeadLetterSink } from './consume-mailbox';
import { isFutureWireType } from './future-type';
import { GIVER_SET_V1_TYPE } from '@/lib/trust/giver-set-wire';
import { HANDLED_WIRE_TYPES, ROUTED_WIRE_TYPES, UNTYPED_SEAMS, V2_ONLY_SEAMS, type SeamKey } from './wire-types';

let OWNER: { fingerprint: string; publicKeyArmored: string; privateKeyArmored: string; passphrase: string };
before(async () => {
  const passphrase = 'pw-route';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'route', email: 'route@x.test' }],
    passphrase,
    format: 'armored',
  });
  OWNER = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});

const NOW = '2026-12-23T12:00:00.000Z';

/** One well-formed body per listed type. A type added to the list with no body here fails R1 (fixture missing). */
const FIXTURES: Record<string, unknown> = {
  [NOTE_WIRE_TYPE]: { type: NOTE_WIRE_TYPE, note_id: 'n1', thread_id: 't1', from_fingerprint: 'cd'.repeat(32), sent_at: NOW, body: 'hi', participant_kind: 'human' },
  [RECEIPT_V1_WIRE_TYPE]: { type: RECEIPT_V1_WIRE_TYPE, note_id: 'n1', code: 'delivered', tag: 'ab'.repeat(32) },
};

/** The REAL wire parser each typed seam uses (the seam's own type gate). A seam added to the list with no parser here fails R1. */
const PARSERS: Partial<Record<SeamKey, (inner: string) => unknown>> = {
  note: parseNoteWire,
  receipt: parseReceiptWireV1,
};

async function route(blob: string): Promise<{ accepted: SeamKey[]; decrypted: boolean; reasons: string[] }> {
  const accepted: SeamKey[] = [];
  let decrypted = false;
  const reasons: string[] = [];
  const fetchImpl = (async (url: string) => {
    if (String(url).includes('/queue')) return new Response(JSON.stringify([{ envelope_id: 'e0', blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (String(url).includes('/ack')) return new Response(JSON.stringify({ deleted: 1 }), { status: 200 });
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const sink: DeadLetterSink = { record: async (row) => { reasons.push(row.reason); return row; }, clear: async () => {} };
  const seams: Partial<ConsumeDeps> = {};
  for (const [key, parse] of Object.entries(PARSERS) as Array<[SeamKey, (inner: string) => unknown]>) {
    (seams as Record<string, unknown>)[key] = {
      verify: async (b: string) => parse(b),
      accept: async () => {
        accepted.push(key);
        return null;
      },
    };
  }
  const deps = {
    owner: OWNER,
    decrypt: async (b: string) => {
      decrypted = true;
      return parseContactUpdateWire(b);
    },
    store: { lookup: async () => null, persist: async () => {} },
    relayBase: 'http://relay.test/api/relay',
    now: () => NOW,
    deadLetter: sink,
    fetchImpl,
    ...seams,
  } as ConsumeDeps;
  await consumeInboundContactUpdates(deps);
  return { accepted, decrypted, reasons };
}

test('R1 every listed type reaches ITS seam: accept is asked, the catch-all never opens it, never a future-type row', async () => {
  assert.deepEqual(Object.keys(FIXTURES).sort(), Object.keys(ROUTED_WIRE_TYPES).sort(), 'one fixture per listed type, no more');
  for (const [type, seam] of Object.entries(ROUTED_WIRE_TYPES)) {
    assert.ok(PARSERS[seam], `${type}: its seam '${seam}' has a real parser in this test`);
    const r = await route(JSON.stringify(FIXTURES[type]));
    assert.deepEqual(r.accepted, [seam], `${type} -> ${seam}`);
    assert.equal(r.decrypted, false, `${type}: the catch-all never saw it`);
    // The seam's own outcome may write a row (this stub's accept answers null, a legacy drop): never the catch-all's or future-type.
    for (const no of ['future-type', 'unknown-format', 'decrypt-failed']) assert.equal(r.reasons.includes(no), false, `${type}: no ${no} row`);
  }
});

test('R2 every seam consumeOne routes is listed: typed seams by their types, the rest as untyped or v2-only; nothing listed that is not a seam', () => {
  const src = readFileSync(join(__dirname, 'consume-mailbox.ts'), 'utf8');
  const start = src.indexOf('async function consumeOne(');
  assert.ok(start > 0, 'consumeOne found');
  const body = src.slice(start);
  const routed = new Set([...body.matchAll(/deps\.([A-Za-z0-9_]+)\.verify\(/g)].map((m) => m[1]));
  const listed = new Set<string>([...Object.values(ROUTED_WIRE_TYPES), ...UNTYPED_SEAMS, ...V2_ONLY_SEAMS]);
  assert.deepEqual([...routed].sort(), [...listed].sort());
  for (const s of UNTYPED_SEAMS) assert.equal(Object.values(ROUTED_WIRE_TYPES).includes(s), false, `${s} is either typed or untyped, not both`);
  // The giver's set and the update carrier's letters: asked only with the v2 deps, and on no other list, so that on the v1 mailbox it goes quiet and is never counted as a message that couldn't be opened.
  assert.deepEqual([...V2_ONLY_SEAMS], ['giverSet', 'carrier']);
  for (const s of V2_ONLY_SEAMS) {
    assert.equal(Object.values(ROUTED_WIRE_TYPES).includes(s) || UNTYPED_SEAMS.includes(s), false, `${s} is on one list only`);
    assert.ok(body.includes(`if (deps.${s} && deps.v2 && v2c) {`), `${s} is asked only on the v2 mailbox`);
  }
  assert.equal(HANDLED_WIRE_TYPES.has(GIVER_SET_V1_TYPE), false);
  assert.equal(isFutureWireType({ type: GIVER_SET_V1_TYPE }), true, 'quiet where nothing routes it');
});

function tsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...tsFiles(p));
    else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(p);
  }
  return out;
}

test('R3 every exported *_WIRE_TYPE constant under src/lib is a listed type', () => {
  const found: string[] = [];
  for (const f of tsFiles(join(__dirname, '..'))) {
    for (const m of readFileSync(f, 'utf8').matchAll(/export const [A-Z0-9_]*_WIRE_TYPE\s*=\s*'([^']+)'/g)) found.push(m[1]);
  }
  assert.ok(found.length >= 2, 'the scan finds the known constants');
  for (const t of found) assert.ok(HANDLED_WIRE_TYPES.has(t), `${t} is exported as a wire type but not in wire-types.ts`);
});

test('R4 a listed type is never future-type, and every listed type has the svrnty-<name>-v<n> shape', () => {
  for (const t of HANDLED_WIRE_TYPES) {
    assert.equal(isFutureWireType({ type: t }), false, t);
    assert.match(t, /^svrnty-[a-z0-9]+(?:-[a-z0-9]+)*-v[0-9]{1,4}$/, t);
  }
});
