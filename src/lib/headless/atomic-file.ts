/**
 * Crash- and race-safe persistence for a headless agent's state files (store.json, ratchet-sessions.json,
 * gate.json, issued-codes.json). Flint 2026-10-24: a plain writeFileSync truncates then writes, so a
 * concurrent reader can see a torn file; the old readers treated "won't parse" as "empty", and the next
 * write then persisted the empty state over the real one (address book or ratchet sessions wiped).
 *
 *  - writeFileAtomic: unlink any stale <path>.tmp.<pid>, create it O_EXCL 0600 → write → fsync → rename,
 *    then fsync the dir. A reader sees the old file or the new one. With backup (default) the previous
 *    copy is kept as <path>.bak (0600), but only if it was valid JSON, so a bad file never overwrites the
 *    last good backup. Ratchet state passes backup:false: a restored stale ratchet re-derives chain keys
 *    that were already used (key/nonce reuse), so there must be nothing to restore.
 *  - readJsonStrict: a MISSING file is empty; a file that EXISTS but won't parse is an error (fail closed).
 *
 * This removes torn reads. It does not serialize writers: two processes can still lose each other's
 * update (read-modify-write); that needs one writer per agent dir.
 */
import {
  chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readSync, readdirSync,
  readFileSync, renameSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';

export const RESTORE_BAK_HINT = 'Restore from <path>.bak or repair it by hand.';
export const RATCHET_HINT =
  'Do NOT restore a backup of ratchet state (a stale ratchet reuses chain keys): move the file aside and ' +
  're-handshake; sessions re-establish. Until each is confirmed, send sealed classical notes (not tr-v1).';

function isValidJson(path: string): boolean {
  try {
    JSON.parse(readFileSync(path, 'utf8'));
    return true;
  } catch {
    return false;
  }
}

function unlinkQuiet(path: string): void {
  try { unlinkSync(path); } catch { /* absent */ }
}

// The reaper is deliberately name-based, never a directory-wide "*.tmp.*" sweep: these are the live
// writeFileAtomic targets in a headless agent dir, plus send-attempts.jsonl as a legacy writer whose
// orphans are still present in fleet agent dirs. For a target F both F.tmp.<pid> and F.bak.tmp.<pid>
// are recognized; nothing else is, except the mailbox places' files below.
export const ATOMIC_TMP_REAPER_CURRENT_FILES = Object.freeze([
  'store.json',
  'ratchet-sessions.json',
  'issued-codes.json',
  'gate.json',
  'decrypt-attempts.json',
  'dead-letters.json',
] as const);
export const ATOMIC_TMP_REAPER_LEGACY_FILES = Object.freeze(['send-attempts.jsonl'] as const);
export const ATOMIC_TMP_REAPER_FILES = Object.freeze([
  ...ATOMIC_TMP_REAPER_CURRENT_FILES,
  ...ATOMIC_TMP_REAPER_LEGACY_FILES,
] as const);
const ATOMIC_TMP_REAPER_FILE_SET: ReadonlySet<string> = new Set(ATOMIC_TMP_REAPER_FILES);
/** One file per relay and mailbox (mailbox-place-file.ts), so a pattern and not a name. */
export const ATOMIC_TMP_REAPER_PLACE_FILE = /^mailbox-place-[0-9a-f]{32}\.json$/;
const ATOMIC_TMP_NAME = /^(.+?)(\.bak)?\.tmp\.([1-9]\d{0,15})$/;

function pidIsRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code !== 'ESRCH';
  }
}

function processStartMs(): number {
  return Date.now() - process.uptime() * 1000;
}

export function sweepAtomicTmpOrphans(
  dir: string,
  opts: {
    startedAt?: number;
    isPidRunning?: (pid: number) => boolean;
    log?: (line: string) => void;
  } = {},
): string[] {
  const startedAt = opts.startedAt ?? processStartMs();
  const isRunning = opts.isPidRunning ?? pidIsRunning;
  const log = opts.log ?? ((line: string) => console.error(line));
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return [];
    // Cleanup must never cost the store: an unreadable dir is noise, not an open failure.
    log(JSON.stringify({
      atomic_tmp_reaper_error: { dir, op: 'readdir', code: (e as NodeJS.ErrnoException).code ?? 'UNKNOWN' },
    }));
    return [];
  }
  const removed: string[] = [];
  const unlinkErrors: string[] = [];
  let totalBytes = 0;
  for (const name of names) {
    const match = ATOMIC_TMP_NAME.exec(name);
    if (!match || !(ATOMIC_TMP_REAPER_FILE_SET.has(match[1]) || ATOMIC_TMP_REAPER_PLACE_FILE.test(match[1]))) continue;
    const pid = Number(match[3]);
    if (!Number.isSafeInteger(pid) || isRunning(pid)) continue;
    const path = join(dir, name);
    let st;
    try {
      st = lstatSync(path);
    } catch {
      continue;
    }
    if (!(st.isFile() || st.isSymbolicLink())) continue;
    // Across pid namespaces the pid probe can lie; the pre-process-start mtime is the in-flight guard.
    if (st.mtimeMs >= startedAt) continue;
    try {
      unlinkSync(path);
      removed.push(name);
      totalBytes += st.size;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code !== 'ENOENT') unlinkErrors.push(`${name}:${code ?? 'UNKNOWN'}`);
    }
  }
  if (unlinkErrors.length > 0) {
    log(JSON.stringify({
      atomic_tmp_reaper_error: { dir, op: 'unlink', count: unlinkErrors.length, entries: unlinkErrors.slice(0, 10) },
    }));
  }
  if (removed.length > 0) {
    log(JSON.stringify({ atomic_tmp_reaper: { dir, count: removed.length, total_bytes: totalBytes, removed } }));
  }
  return removed;
}

/**
 * backupTransform: rewrite the PREVIOUS file's text before it is kept as <path>.bak (e.g. seal it). Without it the
 * backup is a byte copy, so a store that just switched from plaintext to encrypted would leave its old plaintext
 * book sitting in <path>.bak (Flint R3 on #275).
 * durable:false leaves out both fsyncs (each can take 30 ms and more): only for a file whose loss, or an older copy after a power cut, costs nothing.
 */
export function writeFileAtomic(
  path: string,
  data: string,
  opts: { mode?: number; backup?: boolean; durable?: boolean; backupTransform?: (previousText: string) => string } = {},
): void {
  const mode = opts.mode ?? 0o600;
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true });
  const tmp = `${path}.tmp.${process.pid}`;
  unlinkQuiet(tmp);                                       // a crashed run's leftover: never reuse or follow it
  const fd = openSync(tmp, 'wx', mode);                   // O_CREAT|O_EXCL: no symlink follow
  try {
    writeFileSync(fd, data);                              // loops until every byte is written
    if (opts.durable ?? true) fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    if ((opts.backup ?? true) && existsSync(path) && isValidJson(path)) {
      const bakTmp = `${path}.bak.tmp.${process.pid}`;
      unlinkQuiet(bakTmp);
      const bakFd = openSync(bakTmp, 'wx', 0o600);
      try {
        if (opts.backupTransform) {
          writeFileSync(bakFd, opts.backupTransform(readFileSync(path, 'utf8')));
        } else {
          const srcFd = openSync(path, 'r');
          try {
            const chunk = Buffer.allocUnsafe(1024 * 1024);
            let n = 0;
            while ((n = readSync(srcFd, chunk, 0, chunk.length, null)) > 0) {
              writeFileSync(bakFd, chunk.subarray(0, n));
            }
          } finally {
            closeSync(srcFd);
          }
        }
      } finally {
        closeSync(bakFd);
      }
      chmodSync(bakTmp, 0o600);                           // neither call's mode is guaranteed under every umask/fs
      renameSync(bakTmp, `${path}.bak`);
    }
    renameSync(tmp, path);
  } catch (e) {
    unlinkQuiet(tmp);
    throw e;
  }
  if (!(opts.durable ?? true)) return;
  try {
    const dfd = openSync(dir, 'r');
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } catch { /* best effort: durability across power loss, not correctness */ }
}

export function readJsonStrict<T>(path: string, empty: T, hint: string = RESTORE_BAK_HINT): T {
  if (!existsSync(path)) return empty;
  const text = readFileSync(path, 'utf8');
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(
      `${path} exists but is not valid JSON (${text.length} bytes): refusing to treat it as empty, ` +
      `which would overwrite it. ${hint.replace('<path>', path)}`,
    );
  }
}
