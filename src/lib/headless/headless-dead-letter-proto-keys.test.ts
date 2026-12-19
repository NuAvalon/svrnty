// src/lib/headless/headless-dead-letter-proto-keys.test.ts
// The headless dead-letter file is a JSON object keyed by the ENVELOPE ID. An id matching the safe charset ("__proto__" does: letters and underscores) is its own key, and the id can be chosen by whoever deposited the envelope. A loss row recorded under such an
// id must be on disk when flush() resolves (consume acks the envelope right after), and clearing it must remove only it.
// Run: npx tsx --test src/lib/headless/headless-dead-letter-proto-keys.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { headlessDeadLetterSink, DEAD_LETTER_FILE } from './headless-dead-letter';
import { makeDeadLetterRow, safeEnvelopeId } from '@/lib/sync/dead-letter';

const KEYS = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'] as const;
const row = (id: string, firstSeen = '2026-12-01T00:00:00.000Z') => {
  const r = makeDeadLetterRow({ envelopeId: id, firstSeen, reason: 'decrypt-failed', blob: 'not-a-blob' });
  assert.ok(r, `control: ${id} makes a row`);
  return r!;
};
const onDisk = (p: string) => JSON.parse(readFileSync(p, 'utf8')) as Record<string, { envelope_id: string }>;
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

test('H0 control: every one of these names passes the safe-id check, so each is stored under its own name', () => {
  for (const k of KEYS) assert.equal(safeEnvelopeId(k), k, k);
});

for (const key of KEYS) {
  test(`H1 a loss row for envelope id "${key}" is ON DISK when flush resolves, beside an ordinary row; a later record for another id keeps it; clearing it removes only it`, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dl-proto-'));
    try {
      const path = join(dir, DEAD_LETTER_FILE);
      const sink = headlessDeadLetterSink(path, () => Date.parse('2026-12-01T00:00:00.000Z'), dir);
      const flush = async () => { assert.ok(sink.flush, 'the headless sink has a flush'); await sink.flush(); };
      await sink.record(row('e1'));
      await sink.record(row(key));
      await flush();
      assert.ok(existsSync(path));
      let disk = onDisk(path);
      assert.ok(own(disk, 'e1'), 'the ordinary row is there');
      assert.ok(own(disk, key), `${key}: its row is on disk under its own name`);
      assert.equal(disk[key]?.envelope_id, key);
      await sink.record(row('e2'));
      await flush(); // a second commit re-reads the file under the lock: the first rows must survive the round trip
      disk = onDisk(path);
      assert.deepEqual(Object.keys(disk).sort(), ['e1', 'e2', key].sort(), `${key}: all three rows after the second commit`);
      await sink.clear(key);
      await flush();
      disk = onDisk(path);
      assert.deepEqual(Object.keys(disk).sort(), ['e1', 'e2'], `${key}: clearing removed only it`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
