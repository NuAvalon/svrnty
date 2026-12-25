// src/lib/trust/trust-handoff.test.ts
// The hand-off between the two Trust phases is ONE text, pinned here byte for byte. Both sides import their port types from
// trust-handoff.d.ts. A change to that file changes what the two sides agreed on: agree on it first, and move this pin with it.
// Run: npx tsx --test src/lib/trust/trust-handoff.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const text = readFileSync(join(__dirname, 'trust-handoff.d.ts'));

// Fault this catches: any edit of the block (a renamed field, a changed return type, an added function) made on one side without the other.
test('PIN: the hand-off block is the agreed text, byte for byte', () => {
  assert.equal(createHash('sha256').update(text).digest('hex'), '62665140891e4c4197da97a6b7df54ea1998328e4ea9f07c40e9a55da456da88');
});

// Fault this catches: a port losing a function, the gate leaving the block, or the gate declared as a function: a declaration file has no
// code behind it, so importing it as a value would type-check and then fail at load.
test('SHAPE: two ports and one gate type, and nothing else exported', () => {
  const s = text.toString('utf8');
  assert.deepEqual([...s.matchAll(/export (\w+) (\w+)/g)].map((m) => `${m[1]} ${m[2]}`), [
    'interface TrustMatch',
    'interface Phase2Port',
    'interface DiscoveryPort',
    'type TrustGate',
  ]);
  for (const name of ['holds(', 'onMatch(', 'owed(', 'recorded(', 'release(', 'fanOut(']) assert.equal(s.split(name).length - 1, 1, name);
});
