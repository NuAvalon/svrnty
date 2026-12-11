// Distress is not wired: no path in this app can put a contact in the distress state, so nothing may set `distress_inbound` to anything but
// false. This is a static guard over every non-test source file under src and app. There is NO allow-list of writers. There is ONE exempt line,
// and it is a read: the edge projection in src/lib/trust/contact-edge.ts, matched by its exact text and only in that file, let through exactly once
// (the count is of the exemption's own hits, in whatever write form it appears). A copy
// of the field off any other object (a message, an envelope, a payload) is a writer and is flagged.
// NOT covered: a static scan cannot see a spread (`{ ...incoming }`), Object.assign from a message, or a computed key.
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
const FIELD_ANY = /\bdistress_inbound\b/; // no `g`: `.test` on a `g` regex carries lastIndex across files
const FALSE_OR_NULL = /^\s*(?:null|false|undefined)\s*(?=[,;})\n]|$)/;
const TYPE_FORM = /^\s*\??\s*:\s*(?:boolean(?:\s*\|\s*null)?|unknown)\s*(?=[;,}\n]|$)/;
// The ONE exempt value, exact text: the projection of a stored contact into an edge. Used only for PROJECTION_FILE, and counted there.
const PROJECTION = /^\s*!!\(\s*c\.distress_inbound\s*\?\?\s*c\.metadata\?\.distress_inbound\s*\)\s*(?=[,;})\n]|$)/;
const PROJECTION_FILE = 'src/lib/trust/contact-edge.ts';

/** Every place the field name is written, or may be written, with anything other than false, null or undefined. With `allowProjection`, the one exact projection value is let through. */
function violations(text: string, allowProjection = false, onExempt?: () => void): { line: number; text: string }[] {
  const lines = text.split('\n').map((l) => (WHOLE_LINE_COMMENT.test(l) ? '' : l));
  const s = lines.join('\n');
  const out: { line: number; text: string }[] = [];
  for (const m of s.matchAll(FIELD)) {
    const i = m.index as number; const end = i + m[0].length;
    const prev = s.slice(0, i).replace(/\s+$/, ''); const after = s.slice(end, end + 120);
    const last = prev.slice(-1);
    const okValue = (v: string) => {
      if (FALSE_OR_NULL.test(v)) return true;
      if (allowProjection && PROJECTION.test(v)) { onExempt?.(); return true; } // the exemption counts its OWN hits, whatever write form let it through
      return false;
    };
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
  const projection = 'const o = { distress_inbound: !!(c.distress_inbound ?? c.metadata?.distress_inbound) };';
  const bad = [
    'x.distress_inbound = true;', 'const o = { distress_inbound: true };', 'const o = { distress_inbound };', 'const o = { distress_inbound: sig };',
    "x['distress_inbound'] = true;", 'const o = { distress_inbound: !!sig };', 'const o = { distress_inbound: true || c.distress_inbound };',
    'const o = { distress_inbound: c.distress_inbound || true };', 'const { distress_inbound } = m;', "const o = { 'distress_inbound': true };",
    'x.metadata.distress_inbound = sig;', 'const o = { distress_inbound:\n  sig };', "const u = 'a//b'; const o = { distress_inbound: true };",
    '/* note */ x.distress_inbound = true;', 'x.distress_inbound = sig; // done',
    // a copy of the field off ANY object is a writer: the most natural wiring copies it off a received message
    'const o = { distress_inbound: msg.distress_inbound };', 'contact.distress_inbound = envelope.distress_inbound;',
    'const o = { metadata: { ...m, distress_inbound: payload.distress_inbound } };', 'const o = { distress_inbound: c.distress_inbound };',
    'const o = { distress_inbound: !!(m.distress_inbound ?? m.metadata?.distress_inbound) };', // the projection under another name
    projection, // the exact projection is a writer too, in any file but the exempt one (no allowProjection)
  ];
  for (const code of bad) assert.equal(violations(code).length >= 1, true, `must flag: ${code}`);
  const good = [
    'const o = { distress_inbound: false };', 'x.distress_inbound = false;', 'x.distress_inbound = null;', 'const o = { metadata: { ...m, distress_inbound: false } };',
    'delete next.distress_inbound;', 'if (source.distress_inbound) return true;', 'const meta = source.metadata?.distress_inbound;',
    'const a = c.distress_inbound === true;', '  distress_inbound?: boolean;', 'delete (out as { distress_inbound?: unknown }).distress_inbound;',
    '): { distress_inbound: false; metadata: Record<string, unknown> } {', '// distress_inbound = true is spelled out in a comment',
    ' * distress_inbound = true is spelled out in a comment', '/* distress_inbound = true */',
  ];
  for (const code of good) assert.deepEqual(violations(code), [], `must pass: ${code}`);
  // The one exemption is exact and only for the exempt file: the projection passes with it, nothing near it does.
  assert.deepEqual(violations(projection, true), [], 'the exact projection passes in the exempt file');
  assert.equal(violations('const o = { distress_inbound: !!(m.distress_inbound ?? m.metadata?.distress_inbound) };', true).length >= 1, true, 'another variable name is not the exempt line');
  assert.equal(violations('const o = { distress_inbound: !!(c.distress_inbound ?? c.metadata?.distress_inbound) || true };', true).length >= 1, true, 'the exempt text with anything added is not the exempt line');
  assert.equal(violations('const o = { distress_inbound: msg.distress_inbound };', true).length >= 1, true, 'the exemption lets no other copy through');
  // The exemption counts its own hits: the key form and the assignment form are both counted.
  let hits = 0;
  violations(`${projection}\nedge.distress_inbound = !!(c.distress_inbound ?? c.metadata?.distress_inbound);`, true, () => { hits++; });
  assert.equal(hits, 2, 'a second copy in the assignment form is counted too');
});

test('the guard really scans the source tree (control: it sees the files it must see)', () => {
  assert.ok(files.filter((f) => f.startsWith(SRC)).length > 200, 'expected many files under src');
  assert.ok(files.filter((f) => f.startsWith(APP)).length >= 20, 'expected the files under app');
  const named = files.filter((f) => FIELD_ANY.test(readFileSync(f, 'utf8'))).map(rel);
  assert.ok(named.includes(PROJECTION_FILE), 'control: the edge projection that reads the field is scanned');
  assert.ok(named.includes('src/lib/trust/types.ts'), 'control: the field type lives in a scanned file');
});

test('NEG: Distress is not wired, so no source file sets distress_inbound to anything but false (one exact read line is exempt, once)', () => {
  let exempted = 0;
  const all = files.flatMap((f) => {
    const exempt = rel(f) === PROJECTION_FILE;
    return violations(readFileSync(f, 'utf8'), exempt, exempt ? () => { exempted++; } : undefined).map((v) => `${rel(f)}:${v.line} ${v.text}`);
  });
  assert.deepEqual(
    all,
    [],
    'Distress was wired: a path now sets distress_inbound. Before anything claims that Distress works, bring back the DOM-level proof that a contact in distress renders zero paint, made through that real path.',
  );
  // The exemption is exact and counted by its own hits: the exempt file lets that projection through exactly once, in any write form (a second copy, or none, is a change to look at).
  assert.equal(exempted, 1, 'the one projection line in contact-edge.ts');
});
