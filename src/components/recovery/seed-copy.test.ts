import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { copyRecoveryWords, SoulSeedReveal } from './SoulSeedReveal';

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

const root = new URL('../../../', import.meta.url);
function sourceFiles(folder: string) {
  return readdirSync(new URL(folder, root), { recursive: true, encoding: 'utf8' })
    .filter(file => /\.[cm]?[jt]sx?$/.test(file))
    .map(file => folder + '/' + file.replaceAll('\\', '/'));
}

test('confirm words: only the shared helper locates the reveal acknowledgement', () => {
  const direct = sourceFiles('e2e').filter(file =>
    file !== 'e2e/fixtures/confirm-recovery.ts' && /\bi\s+have\s+it\b/i.test(readFileSync(new URL(file, root), 'utf8')));
  assert.deepEqual(direct, []);
});

test('confirm words: the numbered reveal keeps the phrase text verbatim', () => {
  const seedPhrase = 'able acid actor adapt admit adult agent air alarm album alley alpha amend angle ankle apple arch arm art ask atom auto away axis';
  const html = renderToStaticMarkup(createElement(SoulSeedReveal, {
    seedPhrase, fingerprint: 'a'.repeat(64), positions: [], onBack() {}, onContinue: async () => undefined,
  }));
  assert.match(html, /<div[^>]*data-testid="seed-phrase-display"[^>]*translate="no"/);
  const display = html.match(/data-testid="seed-phrase-display"[^>]*>([\s\S]*?)<\/div>/)?.[1];
  assert.ok(display);
  assert.equal(display.replace(/<[^>]+>/g, ''), seedPhrase);
  const items = [...display.matchAll(/<span class="seed-word" data-n="(\d+)">([a-z]+)<\/span>/g)];
  assert.equal(items.length, 24);
  assert.deepEqual(items.map(m => [Number(m[1]), m[2]]), seedPhrase.split(' ').map((word, i) => [i + 1, word]));
  assert.match(readFileSync(new URL('app/globals.css', root), 'utf8'), /\.seed-word::before\s*\{[^}]*content:\s*attr\(data-n\)/);
});

test('confirm words: browser production code cannot call one-step generateIdentity', () => {
  const direct = sourceFiles('src').filter(file => {
    if (file === 'src/lib/identity/core.ts' || /\.(?:test|spec|selftest)\.|\/__tests__\//.test(file)) return false;
    return /(?:\.\s*generateIdentity|\[\s*['"]generateIdentity['"]\s*\])\s*(?:\?\.)?\s*\(/.test(readFileSync(new URL(file, root), 'utf8'));
  });
  assert.deepEqual(direct, []);
});
