// src/lib/sync/open-leg-counter.test.ts
// Run: npx tsx --test src/lib/sync/open-leg-counter.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { counted, createOpenLegCounter } from './open-leg-counter';
import { dualReadOpener } from './hybrid-dual-read';

test('L1 take() returns the counts since the last take and resets', () => {
  const c = createOpenLegCounter();
  c.bump('hybrid'); c.bump('hybrid'); c.bump('classical');
  assert.deepEqual(c.take(), { hybrid: 2, classical: 1 });
  assert.deepEqual(c.take(), { hybrid: 0, classical: 0 });
});

test('L2 counted(): only NON-NULL results count; null counts nothing; a throw passes through and counts nothing; the value is untouched', async () => {
  const c = createOpenLegCounter();
  const open = counted<{ v: number }>(async (b) => (b === 'ok' ? { v: 7 } : b === 'boom' ? Promise.reject(new Error('x')) : null), 'classical', c);
  assert.deepEqual(await open('ok'), { v: 7 });
  assert.equal(await open('nope'), null);
  await assert.rejects(() => open('boom'), /x/);
  assert.deepEqual(c.take(), { hybrid: 0, classical: 1 });
});

test('L3 a counter that throws never changes what opens', async () => {
  const bad = { bump: () => { throw new Error('counter fault'); }, take: () => ({ hybrid: 0, classical: 0 }) };
  assert.deepEqual(await counted(async () => ({ v: 1 }), 'hybrid', bad)('b'), { v: 1 });
});

test('L4 without a counter the opener is returned as is (legacy callers unchanged)', () => {
  const f = async () => null;
  assert.equal(counted(f, 'hybrid', undefined), f);
});

test('L5 inside dualReadOpener: a hybrid open counts hybrid ONLY (the classical leg is not even tried); a hybrid miss that the classical leg opens counts classical ONLY', async () => {
  const c = createOpenLegCounter();
  let classicalCalls = 0;
  const hybrid = counted(async (b: string) => (b === 'h' ? { v: 'h' } : null), 'hybrid', c);
  const classical = counted(async (b: string) => { classicalCalls++; return b === 'c' ? { v: 'c' } : null; }, 'classical', c);
  const dual = dualReadOpener(hybrid, classical);
  assert.deepEqual(await dual('h'), { v: 'h' });
  assert.equal(classicalCalls, 0);
  assert.deepEqual(c.take(), { hybrid: 1, classical: 0 });
  assert.deepEqual(await dual('c'), { v: 'c' });
  assert.deepEqual(c.take(), { hybrid: 0, classical: 1 });
  assert.equal(await dual('neither'), null);
  assert.deepEqual(c.take(), { hybrid: 0, classical: 0 }, 'an unopenable blob counts as neither');
});

// Static guard: a NEW dualReadOpener call site (or a classical-only opener) that is not counted would silently hide a classical sender.
function walk(dir: string, out: string[] = []): string[] {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n) && !/\.test\.|-fixture\./.test(n)) out.push(p);
  }
  return out;
}
// 2B-4b-2 (450fb9ce) builds the classical leg ONE line above the call, as `const classicalLeg = gate ? REFUSING_LEG : counted(classicalNote, 'classical', legs)`, and passes the NAME. The rule
// still enforces "counted on v1" by TEXT: a name is accepted only when its definition in the same file is EXACTLY a counted classical leg, alone or behind `gate ? REFUSING_LEG :` (on v2 that leg
// opens nothing, so there is nothing to count). Any other definition, or no definition, is an offender.
const COUNTED_CLASSICAL = String.raw`counted(?:<[^>]*>)?\(\s*[A-Za-z_$][\w$.]*\s*,\s*'classical'\s*,\s*[A-Za-z_$][\w$.]*\s*\)`;
function topLevelArgs(inner: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { out.push(inner.slice(from, i)); from = i + 1; }
  }
  const last = inner.slice(from);
  if (last.trim() !== '') out.push(last);
  return out;
}
function classicalArgCounted(arg: string, text: string, at: number = text.length): boolean {
  const a = arg.trim();
  if (/^counted(?:<[^>]*>)?\([\s\S]*?'classical'/.test(a)) return true;
  if (!/^[A-Za-z_$][\w$]*$/.test(a)) return false;
  const name = a.replace(/\$/g, '\\$');
  // The NEAREST definition BEFORE the call: a name defined twice in one file (the note opener and the contact-update twin both say `classicalLeg`) must not be rescued by the other one.
  let from = -1;
  for (const d of text.matchAll(new RegExp(String.raw`\bconst\s+${name}\s*=`, 'g'))) if (d.index! < at) from = d.index!;
  if (from < 0) return false;
  const stmt = text.slice(from, text.indexOf(';', from) + 1).replace(/\s+/g, ' ').trim(); // whitespace collapsed to single spaces
  const refusing = String.raw`(?:REFUSING_LEG|\( ?REFUSING_LEG as [^)]*\))`;
  return new RegExp(String.raw`^const ${name} = (?:gate \? ${refusing} : )?${COUNTED_CLASSICAL};$`).test(stmt);
}
test('L6 static: every dualReadOpener( call site in src passes counted legs, and each file that builds one imports counted', () => {
  // The check can find what it looks for: the forms 2B-4b-2 uses pass, and every uncounted form fails (a check that found nothing must prove it could find something).
  const def = (rhs: string): string => `const classicalLeg = ${rhs};`;
  for (const ok of [
    "counted(classicalNote, 'classical', legs)",
    "gate ? REFUSING_LEG : counted(classicalNote, 'classical', legs)",
    "gate ? (REFUSING_LEG as ReturnType<typeof openpgpEnvelopeDecryptor>) : counted(classicalCU, 'classical', legs)",
  ]) assert.equal(classicalArgCounted('classicalLeg', def(ok)), true, ok);
  for (const bad of [
    'classicalNote',
    'gate ? REFUSING_LEG : classicalNote',
    "counted(classicalNote, 'hybrid', legs)",
    "gate ? REFUSING_LEG : counted(classicalNote, 'hybrid', legs)",
    "makeLeg(counted(classicalNote, 'classical', legs))",
    "counted(classicalNote, 'classical', legs) || classicalNote",
  ]) assert.equal(classicalArgCounted('classicalLeg', def(bad)), false, bad);
  assert.equal(classicalArgCounted('classicalLeg', 'const other = 1;'), false, 'a name with no definition in the file is an offender');
  const twice = `${def('classicalNote')}\nuse(classicalLeg);\n${def("gate ? REFUSING_LEG : counted(classicalNote, 'classical', legs)")}\nuse(classicalLeg);`;
  assert.equal(classicalArgCounted('classicalLeg', twice, twice.indexOf('use(')), false, 'the FIRST site sees the uncounted definition above it, not the counted one below');
  assert.equal(classicalArgCounted('classicalLeg', twice, twice.lastIndexOf('use(')), true, 'the second site sees its own counted definition');
  assert.equal(classicalArgCounted("counted(x, 'classical', legs)", ''), true, 'the inline form still passes');
  assert.equal(classicalArgCounted('classicalNote', ''), false, 'a bare uncounted name is an offender');
  const src = new URL('../..', import.meta.url).pathname; // .../src
  const offenders: string[] = [];
  for (const f of walk(src)) {
    if (f.endsWith('hybrid-dual-read.ts') || f.endsWith('open-leg-counter.ts')) continue;
    const text = readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, (m) => ' '.repeat(m.length)).replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length)); // same offsets, no comments
    const sites = [...text.matchAll(/dualReadOpener(?:<[^>]*>)?\(/g)];
    if (sites.length === 0) continue;
    for (const m of sites) {
      // The balanced argument list of THIS dualReadOpener( call: both legs must be wrapped, a hybrid-only wrapper would hide exactly
      // the classical senders this exists to find.
      let depth = 0;
      let end = m.index! + m[0].length - 1;
      for (let i = end; i < text.length; i++) {
        if (text[i] === '(') depth++;
        else if (text[i] === ')' && --depth === 0) { end = i; break; }
      }
      const args = topLevelArgs(text.slice(m.index! + m[0].length, end));
      if (args.length !== 2 || !/^counted(?:<[^>]*>)?\([\s\S]*?'hybrid'/.test(args[0].trim()) || !classicalArgCounted(args[1], text, m.index!)) offenders.push(`${f}@${m.index}`);
    }
    if (!/\bcounted\b[^\n]*from '@\/lib\/sync\/open-leg-counter'|from '\.\/open-leg-counter'/.test(text)) offenders.push(`${f}: no counted import`);
  }
  assert.deepEqual(offenders, []);
});
