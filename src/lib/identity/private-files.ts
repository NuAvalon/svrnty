// src/lib/identity/private-files.ts
// The Node adapter's files at rest: private keys, their passphrase, the recovery vault and the identity. On a shared machine the
// usual umask (022) would leave them readable by every local user, so:
//  - the storage folder is created 0700; an existing folder that is looser is tightened, and one that is not ours (another uid,
//    or not a folder) is refused, never written into;
//  - every file is opened 0600 and set to 0600 before its bytes are written, so a file that already existed with a looser mode is
//    tightened too (open()'s mode applies only when it creates the file);
//  - a file path that is a symlink is refused, never followed (O_NOFOLLOW), so a planted link cannot send the write or the chmod outside.
// Where the platform has no uids (Windows) the owner check is skipped; the modes are best effort there, as Node maps them.
import { constants } from 'fs';
import { chmod, lstat, mkdir, open } from 'fs/promises';

export const PRIVATE_DIR_MODE = 0o700;
export const PRIVATE_FILE_MODE = 0o600;

export class PrivateDirRefusedError extends Error {
  constructor(dir: string, why: string) {
    super(`identity storage: refused ${dir}: ${why}`);
    this.name = 'PrivateDirRefusedError';
  }
}

/** Create the folder 0700, or check an existing one: ours and a folder, then tightened to 0700 if any group/other bit is set. */
export async function ensurePrivateDir(dir: string): Promise<void> {
  await mkdir(dir, { recursive: true, mode: PRIVATE_DIR_MODE });
  const st = await lstat(dir);
  if (!st.isDirectory()) throw new PrivateDirRefusedError(dir, 'not a folder');
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid !== null && st.uid !== uid) throw new PrivateDirRefusedError(dir, 'owned by another user');
  if ((st.mode & 0o077) !== 0) await chmod(dir, PRIVATE_DIR_MODE);
}

/** Write the whole file with mode 0600, set to 0600 before the bytes go in (tightens a file that existed before). A symlink is refused. */
export async function writePrivateFile(path: string, data: string): Promise<void> {
  const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0);
  const fh = await open(path, flags, PRIVATE_FILE_MODE); // a symlink at `path` fails here (ELOOP) instead of being followed
  try {
    await fh.chmod(PRIVATE_FILE_MODE); // BEFORE the bytes: a file that existed with a looser mode never holds the new ones readable
    await fh.writeFile(data, 'utf8');
  } finally {
    await fh.close();
  }
}
