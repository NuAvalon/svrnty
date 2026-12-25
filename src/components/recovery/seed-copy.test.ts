import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { copyRecoveryWords } from './SoulSeedReveal';

const screen = (name: string) => readFileSync(new URL(name + '.tsx', import.meta.url), 'utf8').replaceAll('&apos;', "'");

test('Q3 recovery screens explain the words, clipboard and unlocked loss without obsolete promises', () => {
  const reveal = screen('SoulSeedReveal');
  assert.ok(reveal.includes('Anyone who has these words can rebuild your keys, act as you and read messages waiting for you, without your phone. Keep them on paper, somewhere only you can reach. To restore on this app today you also need your .svrnty backup file.'));
  assert.doesNotMatch(reveal, /this recovery code opens that file|can't rebuild you alone/);
  assert.match(reveal.replace(/<[^>]*>/g, ''), /Shown once.*not your everyday passphrase/);
  assert.ok(reveal.includes('Copied. This app clears the clipboard after 60 seconds if it can, so paste it somewhere safe now.'));
  assert.doesNotMatch(screen('SeedRestoreInterstitial'), /Post-quantum keys re-derive on next card publish/);
  assert.doesNotMatch(screen('../HelpGuide'), /recoverySelect|recoveryComing|guardian|\bpieces?\b/i);
  const restore = screen('../SoverentityFrontend');
  const field = restore.indexOf('value={seedNewPassphrase}');
  assert.ok(field >= 0);
  assert.ok(restore.slice(field, restore.indexOf('</div>', field)).includes("If your phone was stolen while it was unlocked, restoring here doesn't lock the thief out. svrnty can't do that yet."));
});

test('Q3 only a successful copy schedules an empty write at 60 seconds and a denied clear is harmless', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const writes: string[] = [];
  const clipboard = {
    async writeText(value: string) {
      writes.push(value);
      if (value !== 'test words') throw new Error('denied');
    },
  };
  await assert.rejects(copyRecoveryWords('blocked', clipboard), /denied/);
  t.mock.timers.tick(60_000);
  assert.deepEqual(writes, ['blocked']);
  await copyRecoveryWords('test words', clipboard);
  t.mock.timers.tick(59_999);
  assert.deepEqual(writes, ['blocked', 'test words']);
  t.mock.timers.tick(1);
  assert.deepEqual(writes, ['blocked', 'test words', '']);
});
