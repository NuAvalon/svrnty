// Run: npx tsx --test src/lib/sync/cloud/whole-read-guard.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, '..', '..', '..');
const REPO_ROOT = join(SRC, '..');
const FILE_READ = /\.(?:text|arrayBuffer|bytes|stream)\s*\(/;
const FILEREADER = /\breadAs(?:ArrayBuffer|Text|DataURL|BinaryString)\s*\(/;
const NEW_RESPONSE = /\bnew\s+Response\s*\(/;
const NEW_RESPONSE_STRING_BODY = /\bnew\s+Response\s*\(\s*(?:'[^']*'|"[^"]*"|`[^`]*`)\s*[,)]/;
const FORM_DATA = /\.formData\s*\(/;
const DESTRUCTURED_ANSWER_BODY = /\b(?:const|let|var)\s*\{[^}\n]*\bbody\b[^}\n]*\}\s*=\s*(?:res|response|answer)\b/;
const CLOUD_ANSWER_READ = /\.(?:text|json|arrayBuffer|blob)\s*\(/;
const CLOUD_ANSWER_BODY = /\.body\b/;
const CLOUD_REQUEST_BODY_WRITE = /\binit\.body\s*=/;

// The slice-2 conversion debt, pinned by file and count. This list may only
// get shorter as those roads are converted; a new entry or higher count fails.
const SLICE2_WHOLE_READS = new Map<string, number>([
  ['src/components/SoverentityFrontend.tsx', 5],
  ['src/lib/sync/vault.ts', 1],
  ['src/components/ContactManagement.tsx', 0],
  ['src/lib/contacts/book-import.ts', 0],
]);

function stripComments(source: string): string {
  return source.replace(/^\s*\/\/.*$/gm, '');
}

function isTestFile(path: string): boolean {
  return /\.(?:test|selftest)\.tsx?$/.test(path);
}

function* walk(dir: string): Generator<string> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(path);
    else if (/\.tsx?$/.test(entry.name) && !isTestFile(entry.name)) yield path;
  }
}

export function wholeReadSpelling(path: string, line: string): string | null {
  const ownRel = path.replace(/\\/g, '/');
  if (ownRel.endsWith('src/lib/sync/cloud/within.ts')) {
    const allowedInsideHelpers = line.trim() === 'return file.arrayBuffer();' || line.trim() === 'const body = response.body;';
    if (allowedInsideHelpers) return null;
  }
  if (FILEREADER.test(line)) return 'FileReader.readAs*';
  if (NEW_RESPONSE.test(line) && !NEW_RESPONSE_STRING_BODY.test(line)) return 'new Response(...)';
  if (FORM_DATA.test(line)) return 'answer.formData';
  if (FILE_READ.test(line)) {
    // Outside sync/cloud, ordinary non-cloud Response text helpers are not
    // owner-opened Files; random.bytes() is a randomness API, not Blob.bytes().
    if ((!ownRel.includes('src/lib/sync/cloud/') && /\b(?:res|response)\s*\.text\s*\(/.test(line)) || /\brandom\.bytes\s*\(/.test(line)) return null;
    return 'file/blob whole read';
  }
  const rel = path.replace(/\\/g, '/');
  if (rel.includes('src/lib/sync/cloud/') && !rel.endsWith('src/lib/sync/cloud/within.ts')) {
    if (CLOUD_ANSWER_READ.test(line)) return 'cloud answer whole read';
    if (CLOUD_ANSWER_BODY.test(line) && !CLOUD_REQUEST_BODY_WRITE.test(line)) return 'cloud answer .body';
    if (DESTRUCTURED_ANSWER_BODY.test(line)) return 'destructured cloud answer body';
  }
  return null;
}

function scanSrc(): Map<string, number> {
  const counts = new Map<string, number>();
  for (const path of walk(SRC)) {
    const rel = relative(REPO_ROOT, path).replace(/\\/g, '/');
    const lines = stripComments(readFileSync(path, 'utf8')).split('\n');
    let count = 0;
    for (const line of lines) if (wholeReadSpelling(rel, line)) count++;
    if (count > 0) counts.set(rel, count);
  }
  return counts;
}

test('the guard recognizes every whole-read spelling it is responsible for', () => {
  const cases: Array<[string, string]> = [
    ['src/x/a.ts', 'await file.text()'],
    ['src/x/a.ts', 'await blob.arrayBuffer()'],
    ['src/x/a.ts', 'await file.bytes()'],
    ['src/x/a.ts', 'await blob.stream()'],
    ['src/x/a.ts', 'reader.readAsArrayBuffer(file)'],
    ['src/x/a.ts', 'reader.readAsText(blob)'],
    ['src/x/a.ts', 'new Response(file)'],
    ['src/x/a.ts', 'new Response(payload)'],
    ['src/lib/sync/cloud/x.ts', 'await res.formData()'],
    ['src/lib/sync/cloud/x.ts', 'const { body } = res'],
    ['src/lib/sync/cloud/x.ts', 'await res.text()'],
    ['src/lib/sync/cloud/x.ts', 'await response.json()'],
    ['src/lib/sync/cloud/x.ts', 'await res.arrayBuffer()'],
    ['src/lib/sync/cloud/x.ts', 'await answer.blob()'],
    ['src/lib/sync/cloud/x.ts', 'const stream = res.body'],
  ];
  for (const [path, line] of cases) assert.notEqual(wholeReadSpelling(path, line), null, line);
});

test('the guard does not strip block comments, so a comment opener inside a string cannot hide following code', () => {
  const source = 'const opener = "/*";\nawait file.text();\nconst closer = "*/";';
  assert.ok(stripComments(source).includes('await file.text()'), 'the code after the string remains visible to the guard');
  assert.equal(wholeReadSpelling('src/x/a.ts', 'await file.text();'), 'file/blob whole read');
});

test('the guard allows only an obvious string literal Response body; variable bodies are counted', () => {
  assert.equal(wholeReadSpelling('src/x/a.ts', 'new Response("ok")'), null);
  assert.notEqual(wholeReadSpelling('src/x/a.ts', 'new Response(x)'), null);
});

test('GUARD: src has no whole file/cloud-answer read outside openWithin/readWithin, and the slice-2 list only shrinks', () => {
  const actual = scanSrc();
  const unexpected = [...actual.entries()].filter(([path]) => !SLICE2_WHOLE_READS.has(path));
  assert.deepEqual(unexpected, [], `new whole-read entries: ${JSON.stringify(unexpected)}`);
  for (const [path, expected] of SLICE2_WHOLE_READS) {
    assert.ok((actual.get(path) ?? 0) <= expected, `${path} whole-read count grew`);
  }
});
