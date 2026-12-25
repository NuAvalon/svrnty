// src/lib/identity/private-files.test.ts
// The Node adapter's files at rest are 0600 in a 0700 folder, under the usual umask, whether they are new or were there before.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, open, readdir, readFile, rm, stat, symlink, writeFile, type FileHandle } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { ensurePrivateDir, PrivateDirRefusedError, writePrivateFile } from './private-files';
import { SoverentityIdentity } from './core';

const posix = process.platform !== 'win32';
const mode = async (p: string) => (await stat(p)).mode & 0o777;

async function withTmp(fn: (dir: string) => Promise<void>) {
  const old = process.umask(0o022); // the usual umask: without the fix, files come out 0644 and folders 0755
  const dir = await mkdtemp(join(tmpdir(), 'private-files-'));
  try {
    await fn(dir);
  } finally {
    process.umask(old);
    await rm(dir, { recursive: true, force: true });
  }
}

test('PF1 a new folder is 0700 and a new file 0600, under umask 022', { skip: !posix }, async () => {
  await withTmp(async (root) => {
    const dir = join(root, 'a', 'store');
    await ensurePrivateDir(dir);
    assert.equal(await mode(dir), 0o700);
    await writePrivateFile(join(dir, 'k.key'), 'secret');
    assert.equal(await mode(join(dir, 'k.key')), 0o600);
    assert.equal(await readFile(join(dir, 'k.key'), 'utf8'), 'secret');
  });
});

test('PF2 a folder and a file that already existed with looser modes are tightened, and the file is replaced whole', { skip: !posix }, async () => {
  await withTmp(async (root) => {
    const dir = join(root, 'store');
    await mkdir(dir, { mode: 0o755 });
    await chmod(dir, 0o755);
    await ensurePrivateDir(dir);
    assert.equal(await mode(dir), 0o700);
    const f = join(dir, 'k.vault');
    await writeFile(f, 'an older and longer content');
    await chmod(f, 0o644);
    await writePrivateFile(f, 'new');
    assert.equal(await mode(f), 0o600);
    assert.equal(await readFile(f, 'utf8'), 'new');
  });
});

test('PF3 a storage path that is not a folder (a link, a file) is refused, nothing written', { skip: !posix }, async () => {
  await withTmp(async (root) => {
    const real = join(root, 'real');
    await mkdir(real);
    const link = join(root, 'link');
    await symlink(real, link);
    await assert.rejects(ensurePrivateDir(link), PrivateDirRefusedError);
    const file = join(root, 'file');
    await writeFile(file, 'x');
    await assert.rejects(ensurePrivateDir(file));
    assert.deepEqual(await readdir(real), []);
  });
});

test('PF6 a file that exists as a symlink to a file outside the folder is refused: not followed, the outside file neither written nor chmod-ed', { skip: !posix }, async () => {
  await withTmp(async (root) => {
    const dir = join(root, 'store');
    await ensurePrivateDir(dir);
    const outside = join(root, 'outside.txt');
    await writeFile(outside, 'not yours');
    await chmod(outside, 0o644);
    await symlink(outside, join(dir, 'k.key'));
    await assert.rejects(writePrivateFile(join(dir, 'k.key'), 'secret'));
    assert.equal(await readFile(outside, 'utf8'), 'not yours');
    assert.equal(await mode(outside), 0o644);
  });
});

test('PF7 a file that existed 0644 is already 0600 when the new bytes are written, not only after', { skip: !posix }, async () => {
  await withTmp(async (root) => {
    const dir = join(root, 'store');
    await ensurePrivateDir(dir);
    const f = join(dir, 'k.key');
    await writeFile(f, 'old');
    await chmod(f, 0o644);
    const probe = await open(f, 'r');
    const proto = Object.getPrototypeOf(probe) as { writeFile: (this: FileHandle, ...a: unknown[]) => Promise<void> };
    await probe.close();
    const original = proto.writeFile;
    const seen: number[] = [];
    proto.writeFile = async function (this: FileHandle, ...a: unknown[]) {
      seen.push((await this.stat()).mode & 0o777);
      return original.apply(this, a);
    };
    try {
      await writePrivateFile(f, 'new secret');
    } finally {
      proto.writeFile = original;
    }
    assert.deepEqual(seen, [0o600], 'the mode while the bytes went in');
    assert.equal(await readFile(f, 'utf8'), 'new secret');
  });
});

test('PF4 a whole new identity: every file it stores is 0600 and its folder 0700, under umask 022', { skip: !posix, timeout: 120_000 }, async () => {
  await withTmp(async (root) => {
    const dir = join(root, 'soverentity');
    const id = new SoverentityIdentity({ storageDir: dir });
    const { fingerprint } = await id.generateIdentity({ name: 'Test', email: 'test@example.invalid' });
    assert.equal(await mode(dir), 0o700);
    const files = await readdir(dir);
    for (const ext of ['.key', '.pq.key', '.vault', '.device', '.json']) assert.ok(files.includes(`${fingerprint}${ext}`), `stored ${ext}`);
    for (const f of files) assert.equal(await mode(join(dir, f)), 0o600, `${f} is 0600`);
  });
});

test('PF5 the adapter has no write left outside the helper (a new write must use writePrivateFile)', async () => {
  const src = await readFile(join(__dirname, 'core.ts'), 'utf8');
  assert.doesNotMatch(src, /\bwriteFile\s*\(/);
  assert.doesNotMatch(src, /\bmkdir\s*\(/);
  assert.doesNotMatch(src, /\bappendFile\s*\(|createWriteStream\s*\(/);
});
