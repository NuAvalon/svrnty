// e2e/helpers/bundle-notes-owner-harness.mjs
// Bundles e2e/helpers/notes-inbox-owner-harness.tsx for a browser page and prints it. The REAL NotesInbox is bundled; only three reads are replaced, each by a module that re-exports the real one and overrides one function with a
// version the test controls (a read it can hold open and release): the notice read (readJoinerNotices), the cant-open rows (listDeadLetters, getCantOpenSDismissedAt) and the key loader. The notes store itself is the real one.
import { build } from 'esbuild';
import { resolve } from 'node:path';

const root = process.cwd();
const real = (p) => JSON.stringify(resolve(root, p));
const MOCKS = {
  '@/lib/identity/client-store': `export * from ${real('src/lib/identity/client-store.ts')};
export const readJoinerNotices = (owner) => globalThis.__octl.readNotices(owner);
export const dismissJoinerNotices = (owner, seen) => globalThis.__octl.dismiss(owner, seen);`,
  '@/lib/messaging/dead-letter-store': `export * from ${real('src/lib/messaging/dead-letter-store.ts')};
export const listDeadLetters = () => globalThis.__octl.listDead();
export const getCantOpenSDismissedAt = async () => null;
export const setCantOpenSDismissedAt = (iso) => globalThis.__octl.setS(iso);`,
  './notes-keys': `export * from ${real('src/components/notes/notes-keys.ts')};
export const loadOwnerNoteSender = async (fp) => ({ passphrase: 'owner-pass-' + fp });`,
};
const plugin = {
  name: 'owner-guard-mocks',
  setup(b) {
    b.onResolve({ filter: /^(@\/lib\/identity\/client-store|@\/lib\/messaging\/dead-letter-store|\.\/notes-keys)$/ }, (args) => {
      if (args.path === './notes-keys' && !/NotesInbox\.tsx$/.test(args.importer)) return null; // only the inbox's own import is replaced
      return { path: args.path, namespace: 'owner-mock' };
    });
    b.onLoad({ filter: /.*/, namespace: 'owner-mock' }, (args) => ({ contents: MOCKS[args.path], loader: 'ts', resolveDir: root }));
  },
};
const out = await build({
  entryPoints: ['e2e/helpers/notes-inbox-owner-harness.tsx'],
  bundle: true, write: false, format: 'iife', platform: 'browser', jsx: 'automatic',
  alias: { '@': './src' }, external: ['circomlibjs'], plugins: [plugin], logLevel: 'error',
  define: { 'process.env.NODE_ENV': '"development"', 'process.env.NEXT_PUBLIC_KNOW_TEST_BUILD': '""' }, // the second: see bundle-for-page.ts
});
process.stdout.write(out.outputFiles[0].text);
