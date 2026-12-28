import { defineConfig, devices } from '@playwright/test';

// Playwright e2e against the dev server. The demo-critical flows (contact import, the trust
// ceremony) render React that can't be verified in-container any other way — this is the
// standing verification path (T11 demo-arc). `webServer` boots `next dev` and
// tears it down automatically; CI installs the browser, then runs `playwright test`.
export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: process.env.CI ? 1 : undefined,
  reporter: process.env.CI ? [['github'], ['list']] : 'list',
  timeout: 30_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL: process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000',
    trace: 'on-first-retry',
    headless: true,
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: process.env.PLAYWRIGHT_SKIP_WEBSERVER
    ? undefined
    : {
        // RELAY_DB_PATH kept from main: OPT-2's durable relay store (#248) needs a writable
        // sqlite path for the relay e2e; the #225 branch's SKIP_WEBSERVER/BASE_URL overrides
        // are preserved around it.
        // RELAY_RATE_LIMIT_MAX: every e2e deposit comes from ONE client IP, so the notes specs and
        // return-channel's setup share one address's limit for the minute and could overflow it when timing lines up.
        // Raised here only, by env, with RELAY_RATE_LIMIT_BYTES beside it; the product's defaults are pinned by mailbox-rate-limit.test.ts.
        // GROW_CREATE_RATE_MAX: the same reason, for the share links the specs create. The product default stays 10 a minute.
        // RELAY_DISK_WATERMARK_PCT=95: test servers only, so a nearly full dev machine doesn't refuse e2e deposits (429 disk_full).
        // The product default stays 80 (mailbox-config.ts).
        command: 'RELAY_DB_PATH=/tmp/svrnty-e2e-relay/mailbox.sqlite RELAY_RATE_LIMIT_MAX=1000 RELAY_RATE_LIMIT_BYTES=1073741824 GROW_CREATE_RATE_MAX=1000 RELAY_DISK_WATERMARK_PCT=95 npm run dev',
        url: process.env.PLAYWRIGHT_BASE_URL || 'http://localhost:3000',
        reuseExistingServer: !process.env.CI,
        timeout: 120_000,
      },
});
