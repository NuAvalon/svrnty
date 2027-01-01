// e2e/helpers/bundle-for-page.ts
// Bundles a browser-side harness with esbuild, to be injected into a page. ONE place for it, because the app's code reads values that Next writes
// into its own build and a plain bundle doesn't have: there "process" doesn't exist, and every store write would throw.
import { execFileSync } from 'node:child_process';

/** What next.config.ts always defines, with the value every shipped app has. A new build-time value that the store reads goes here. */
const BUILD_VALUES = ['--define:process.env.NEXT_PUBLIC_KNOW_TEST_BUILD=""'];

export function bundleForPage(file: string, more: string[] = []): string {
  return execFileSync(
    'node_modules/.bin/esbuild',
    [file, '--bundle', '--format=iife', '--platform=browser', '--alias:@=./src', '--external:circomlibjs', ...BUILD_VALUES, ...more],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
}
