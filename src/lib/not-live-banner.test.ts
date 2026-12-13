import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { showNotLiveBanner } from './not-live-banner';

const src = (p: string) => readFileSync(p, 'utf8');

test('shown on the home page unless the setting is exactly "off"; every other value, empty, or unset shows it', () => {
  assert.equal(showNotLiveBanner('/', 'off'), false, 'only the exact string off hides it');
  for (const setting of [undefined, '', 'on', 'ON', 'On', 'Off', 'OFF', ' off', 'off ', 'off\n', '0', 'false', 'no', '1', 'true', 'disabled']) {
    assert.equal(showNotLiveBanner('/', setting), true, `setting ${JSON.stringify(setting)}`);
  }
});

test('shown only on the home page, whatever the setting', () => {
  for (const setting of [undefined, '', 'on', 'off', 'whatever']) {
    for (const path of [null, '', '/u/alice', '/alice', '/c/abc', '//', '/?x=1']) {
      assert.equal(showNotLiveBanner(path, setting), false, `path ${JSON.stringify(path)} setting ${JSON.stringify(setting)}`);
    }
  }
});

test('the setting is read on the server, per request, so toggling needs no rebuild', () => {
  const layout = src('app/layout.tsx');
  assert.match(layout, /showNotLiveBanner\(\(await headers\(\)\)\.get\('x-svrnty-path'\), process\.env\.SVRNTY_NOT_LIVE_BANNER\)/);
  assert.match(layout, /\{notLive && <NotLiveBanner \/>\}/);
  assert.match(layout, /export const dynamic = 'force-dynamic'/);
  assert.doesNotMatch(layout + src('src/lib/not-live-banner.ts'), /NEXT_PUBLIC_SVRNTY_NOT_LIVE/);
});

test('middleware overwrites the path header, so a client cannot supply it', () => {
  assert.match(src('middleware.ts'), /headers\.set\('x-svrnty-path', pathname\);/);
});

test('the page no longer renders its own banner', () => {
  assert.doesNotMatch(src('app/page.tsx'), /NotLiveBanner/);
});

test('self-hosters get it ON by default, and the setting reaches the app container', () => {
  assert.match(src('docker-compose.yml'), /SVRNTY_NOT_LIVE_BANNER: \$\{SVRNTY_NOT_LIVE_BANNER:-on\}/);
  assert.doesNotMatch(src('docker-compose.yml'), /SVRNTY_NOT_LIVE_BANNER:-off/);
  const example = src('.env.example');
  assert.match(example, /SVRNTY_NOT_LIVE_BANNER=/);
  assert.match(example, /exactly off/);
  assert.match(example, /unset, shows it/);
});

test('the test servers set the notice off explicitly, so a spec that needs the home page without it keeps working', () => {
  for (const f of ['playwright.config.ts', 'playwright.beat3.config.ts']) {
    assert.match(src(f), /SVRNTY_NOT_LIVE_BANNER=off/, `${f} starts its server with the notice off`);
  }
});
