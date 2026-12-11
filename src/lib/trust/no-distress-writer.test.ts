// Distress is not wired: no path in this app can put a contact in the distress state, so nothing may set `distress_inbound` to anything but
// false. This is a static guard over every non-test source file under src and app, with an EMPTY allow-list. A value that only copies the
// field it reads (the edge projection in contact-edge.ts) is a pass-through, not a writer.
//
// WHEN THIS GOES RED: someone wired the emit path. Before anything claims that Distress works, bring back the DOM-level proof that a contact
// in distress renders ZERO paint (the star ember, the card corner, the caution line), made through that real path and not through a fixture.
// The three source scans (vivre-paint-gate.test.ts, contact-action-card-distress.test.ts, distress.test.ts) pin the gate; they do not render.
//
// Comments: a line that is entirely a comment is ignored; code on the same line as a comment marker is still read.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC = new URL('../../', import.meta.url).pathname;
const APP = new URL('../../../app/', import.meta.url).pathname;

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { sourceFiles(p, out); continue; }
    if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
    out.push(p);
  }
  return out;
}

const WHOLE_LINE_COMMENT = /^\s*(?:\/\/|\/\*(?:(?!\*\/).)*\*\/\s*$|\/\*(?!.*\*\/)|\*(?!\/)|\*\/\s*$)/;
const FIELD = /\bdistress_inbound\b/g;
const FALSE_OR_NULL = /^\s*(?:null|false|undefined)\s*(?=[,;})\n]|$)/;
const TYPE_FORM = /^\s*\??\s*:\s*(?:boolean(?:\s*\|\s*null)?|unknown)\s*(?=[;,}\n]|$)/;
// A value that is only a copy of the same field read off another object: `x.distress_inbound` or the one projection in contact-edge.ts.
const PASS_THROUGH = /^\s*(?:!!\(\s*\w+\.distress_inbound\s*\?\?\s*\w+\.metadata\?\.distress_inbound\s*\)|\w+\.distress_inbound)\s*(?=[,;})\n]|$)/;

/** Every place the field name is written, or may be written, with anything other than false, null, undefined or a copy of itself. */
function violations(text: string): { line: number; text: string }[] {
  const lines = text.split('\n').map((l) => (WHOLE_LINE_COMMENT.test(l) ? '' : l));
  const s = lines.join('\n');
  const out: { line: number; text: string }[] = [];
  for (const m of s.matchAll(FIELD)) {
    const i = m.index as number; const end = i + m[0].length;
    const prev = s.slice(0, i).replace(/\s+$/, ''); const after = s.slice(end, end + 120);
    const last = prev.slice(-1);
    const okValue = (v: string) => FALSE_OR_NULL.test(v) || PASS_THROUGH.test(v);
    let ok: boolean;
    if (last === '.') { // member access (also ?.): a read unless it is assigned
      const a = after.match(/^\s*=(?!=)([\s\S]*)/);
      ok = !a || okValue(a[1]);
    } else if ((last === "'" || last === '"' || last === '`') && after.startsWith(last)) { // a quoted name
      const rest = after.slice(1);
      const a = /\[\s*$/.test(prev.slice(0, -1)) ? rest.match(/^\s*\]\s*=(?!=)([\s\S]*)/) : null; // x['field'] = value
      const k = rest.match(/^\s*:([\s\S]*)/);                                                     // { 'field': value }
      ok = a ? okValue(a[1]) : k ? (okValue(k[1]) || TYPE_FORM.test(rest)) : true; // else a plain string, e.g. a union member
    } else {
      const k = after.match(/^\s*:([\s\S]*)/); const v = after.match(/^\s*=(?!=)([\s\S]*)/);
      ok = k ? (okValue(k[1]) || TYPE_FORM.test(after)) : v ? okValue(v[1]) : TYPE_FORM.test(after);
    }
    if (!ok) { const line = s.slice(0, i).split('\n').length; out.push({ line, text: lines[line - 1].trim() }); }
  }
  return out;
}

const files = [...sourceFiles(SRC), ...sourceFiles(APP)];
const rel = (f: string) => (f.startsWith(SRC) ? 'src/' + f.slice(SRC.length) : 'app/' + f.slice(APP.length));

test('the scanner flags every form of a writer (control: each form alone) and passes the allowed forms', () => {
  const bad = [
    'x.distress_inbound = true;', 'const o = { distress_inbound: true };', 'const o = { distress_inbound };', 'const o = { distress_inbound: sig };',
    "x['distress_inbound'] = true;", 'const o = { distress_inbound: !!sig };', 'const o = { distress_inbound: true || c.distress_inbound };',
    'const o = { distress_inbound: c.distress_inbound || true };', 'const { distress_inbound } = m;', "const o = { 'distress_inbound': true };",
    'x.metadata.distress_inbound = sig;', 'const o = { distress_inbound:\n  sig };', "const u = 'a//b'; const o = { distress_inbound: true };",
    '/* note */ x.distress_inbound = true;', 'x.distress_inbound = sig; // done',
  ];
  for (const code of bad) assert.equal(violations(code).length >= 1, true, `must flag: ${code}`);
  const good = [
    'const o = { distress_inbound: false };', 'x.distress_inbound = false;', 'x.distress_inbound = null;', 'const o = { metadata: { ...m, distress_inbound: false } };',
    'const o = { distress_inbound: !!(c.distress_inbound ?? c.metadata?.distress_inbound) };', 'const o = { distress_inbound: c.distress_inbound };',
    'delete next.distress_inbound;', 'if (source.distress_inbound) return true;', 'const meta = source.metadata?.distress_inbound;',
    'const a = c.distress_inbound === true;', '  distress_inbound?: boolean;', 'delete (out as { distress_inbound?: unknown }).distress_inbound;',
    '): { distress_inbound: false; metadata: Record<string, unknown> } {', '// distress_inbound = true is spelled out in a comment',
    ' * distress_inbound = true is spelled out in a comment', '/* distress_inbound = true */',
  ];
  for (const code of good) assert.deepEqual(violations(code), [], `must pass: ${code}`);
});

test('the guard really scans the source tree (control: it sees the files it must see)', () => {
  assert.ok(files.filter((f) => f.startsWith(SRC)).length > 200, 'expected many files under src');
  assert.ok(files.filter((f) => f.startsWith(APP)).length >= 20, 'expected the files under app');
  const named = files.filter((f) => FIELD.test(readFileSync(f, 'utf8'))).map(rel);
  FIELD.lastIndex = 0;
  assert.ok(named.includes('src/lib/trust/contact-edge.ts'), 'control: the edge projection that reads the field is scanned');
  assert.ok(named.includes('src/lib/trust/types.ts'), 'control: the field type lives in a scanned file');
});

test('NEG: Distress is not wired, so no source file sets distress_inbound to anything but false (the allow-list is empty)', () => {
  const all = files.flatMap((f) => violations(readFileSync(f, 'utf8')).map((v) => `${rel(f)}:${v.line} ${v.text}`));
  assert.deepEqual(
    all,
    [],
    'Distress was wired: a path now sets distress_inbound. Before anything claims that Distress works, bring back the DOM-level proof that a contact in distress renders zero paint, made through that real path.',
  );
});
