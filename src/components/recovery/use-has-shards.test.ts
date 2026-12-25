import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { exportAll, initSessionKey, loadShards, storeIdentity, storeShards, lockSession } from '@/lib/identity/client-store';
import { createShards, generateMasterSecret } from '@/lib/crypto/recovery';
import { hasShards, useHasShards } from './use-has-shards';

test('R1 legacy pieces remain stored and exportable while giving is off', async () => {
  const fp = 'a'.repeat(64);
  await initSessionKey('legacy test device');
  try {
    await storeIdentity(fp, { identity: { fingerprint: fp } });
    const shards = await createShards(generateMasterSecret(), 2, 3, fp);
    const record = { threshold: 2, total: 3, shards };
    await storeShards(fp, record);
    assert.deepEqual(await loadShards(fp), record);

    function Availability() {
      return String(useHasShards(fp));
    }
    assert.equal(renderToStaticMarkup(createElement(Availability)), 'false');
    assert.equal(await hasShards(fp), false);
    assert.deepEqual(await loadShards(fp), record);
    assert.deepEqual((await exportAll(fp, true)).shards, record);
  } finally {
    lockSession();
  }
});

test('R1 missing pieces and stale seed identity pieces cannot enable giving', async () => {
  const fp = 'c'.repeat(64);
  await initSessionKey('legacy test device');
  try {
    const shards = await createShards(generateMasterSecret(), 2, 3, fp);
    await storeShards(fp, { threshold: 2, total: 3, shards });
    assert.equal(await hasShards('b'.repeat(64)), false);
    await storeIdentity(fp, { identity: { fingerprint: fp }, seed_derived: true });
    assert.equal(await hasShards(fp), false, 'a stale record cannot enable giving on a seed identity');
  } finally {
    lockSession();
  }
});

test('P1 giving entry points require pieces and the dialog stops on a missing record', () => {
  const screen = (name: string) => readFileSync(new URL('../' + name + '.tsx', import.meta.url), 'utf8');
  for (const [name, gate] of [
    ['RecoverySheet', "panel === 'guardians' && canGive"],
    ['TrustMap', 'living && canGive ?'],
    ['ContactManagement', 'svrn && canGive ?'],
    ['contacts/ContactDetailDialog', 'svrn && canGive ?'],
    ['Ceremony', "state.step === 'tear' && canGive"],
  ]) {
    const source = screen(name);
    assert.ok(source.includes('const canGive = useHasShards('), name);
    assert.ok(source.includes(gate) && source.indexOf(gate) < source.indexOf('Give a piece'), name);
  }
  assert.match(screen('ShardGiveDialog'), /if \(!data \|\| !data.shards\?\.length\) \{ setPhase\('none'\); return; \}/);
});
