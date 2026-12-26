#!/usr/bin/env node
// qa-test-gate.mjs — the verdict on a gate run. Reads the JSON-lines events written by
// scripts/qa-test-events.mjs and FAILS unless every one of these holds:
//
//  FILES  The files that ran are exactly the gate: every tracked *.test.* file minus qa/quarantine.json,
//       recomputed here from git (scripts/qa-test-files.mjs), NOT taken from the list the runner was
//       given. A file dropped from that list has no summary, so it fails here.
//  SUMMARY Every gated file produced its own summary with 0 failed and 0 cancelled. A file that throws at
//       import, or never ran, has no summary (measured, Node 22.22) and fails, named.
//  TESTS  Every gated file ran at least one test (a file whose tests were all lost passes SUMMARY with
//       "tests 0"), unless its qa/skip-allowlist.json entry says `"tests": 0`.
//  SKIPS  Every skipped or todo test or suite is allowlisted by (file, title) with its EXACT count in
//       qa/skip-allowlist.json. A new skip in an allowlisted file fails; so does an entry whose skip
//       went away (drain it). Entries need owner, reason and an unexpired expires date.
//
// Prints "gate: N of TOTAL tracked test files, M tests" so a drop is visible in every log.
//
// Usage: node scripts/qa-test-gate.mjs verify <events.jsonl>
//        node scripts/qa-test-gate.mjs check            (lint qa/skip-allowlist.json only)
import { readFileSync, existsSync, appendFileSync } from 'node:fs';
import { relative, isAbsolute } from 'node:path';
import { trackedTestFiles, isIsoDate } from './qa-test-files.mjs';

const ALLOW = 'qa/skip-allowlist.json';
const QUARANTINE = 'qa/quarantine.json';
const WARN_DAYS = 14;
const [, , cmd, eventsPath] = process.argv;
const today = new Date().toISOString().slice(0, 10);
const problems = [];
const say = (m) => problems.push(m);
const warnings = [];
const daysUntil = (iso) => Math.round((Date.parse(`${iso}T00:00:00Z`) - Date.parse(`${today}T00:00:00Z`)) / 86400000);

function loadAllowlist(gate) {
  const doc = JSON.parse(readFileSync(ALLOW, 'utf8'));
  const entries = doc.allowlisted_skips;
  if (!Array.isArray(entries)) throw new Error(`${ALLOW}: 'allowlisted_skips' must be an array`);
  const byFile = new Map();
  for (const [i, e] of entries.entries()) {
    const tag = `${ALLOW} entry[${i}] ${e.file || '(no file)'}`;
    for (const k of ['file', 'owner', 'reason', 'expires']) if (!e[k]) say(`${tag}: missing '${k}'`);
    if (e.expires && !isIsoDate(e.expires)) say(`${tag}: 'expires' must be a real date written YYYY-MM-DD, got ${JSON.stringify(e.expires)}`);
    else if (e.expires && e.expires < today) say(`${tag}: EXPIRED ${e.expires} (fix the skip, or renew with a reason)`);
    else if (e.expires && daysUntil(e.expires) <= WARN_DAYS) {
      warnings.push(`allowlist entry for ${e.file} expires in ${daysUntil(e.expires)} days (owner: ${e.owner})`);
    }
    if (e.file && gate && !gate.has(e.file)) say(`${tag}: not a gated test file`);
    if (byFile.has(e.file)) say(`${tag}: duplicate entry for the file`);
    if (!Array.isArray(e.skips)) say(`${tag}: 'skips' must be an array of {title, count}`);
    const want = new Map();
    for (const s of e.skips || []) {
      if (typeof s.title !== 'string' || !s.title || !Number.isInteger(s.count) || s.count < 1) {
        say(`${tag}: each skip needs a non-empty title and an integer count >= 1`);
        continue;
      }
      if (want.has(s.title)) say(`${tag}: title listed twice: ${JSON.stringify(s.title)}`);
      want.set(s.title, s.count);
    }
    if (e.tests !== undefined && !(Number.isInteger(e.tests) && e.tests >= 0)) say(`${tag}: 'tests' must be an integer >= 0`);
    byFile.set(e.file, { want, tests: e.tests });
  }
  return byFile;
}

function expectedGate() {
  const { tests, specs } = trackedTestFiles();
  const quarantined = new Set(JSON.parse(readFileSync(QUARANTINE, 'utf8')).quarantined.map((e) => e.file));
  return { gate: new Set(tests.filter((f) => !quarantined.has(f))), total: tests.length + specs.length, quarantined, specs };
}

const rel = (f) => (f && isAbsolute(f) ? relative(process.cwd(), f) : f);
// node:test marks a skipped test with `skip: true` or the reason string, a todo with `todo`.
const marked = (v) => v !== null && v !== undefined && v !== false;

function verify() {
  const { gate, total, quarantined, specs } = expectedGate();
  for (const f of specs) say(`${f}: tracked test file in neither the gate nor the quarantine (name it *.test.*)`);
  const allow = loadAllowlist(gate);

  if (!eventsPath || !existsSync(eventsPath)) {
    say(`no events file at ${eventsPath}: the runner never reported`);
    return { gate, total, quarantined, ran: 0, tests: 0, skipped: 0 };
  }
  const summaries = new Map();   // file -> counts
  const skips = new Map();       // file -> Map(title -> n)
  const fileLevelFail = new Set();
  for (const [n, line] of readFileSync(eventsPath, 'utf8').split('\n').entries()) {
    if (!line.trim()) continue;
    let e;
    try { e = JSON.parse(line); } catch { say(`${eventsPath}:${n + 1}: unreadable event line`); continue; }
    const file = rel(e.file);
    if (e.type === 'test:summary') {
      if (!file) continue; // the run-wide total; per-file summaries carry their file
      if (summaries.has(file)) say(`${file}: two summaries`);
      summaries.set(file, e.counts || {});
      continue;
    }
    if (e.type === 'test:fail' && e.nesting === 0 && file && e.name && file.endsWith(e.name)) fileLevelFail.add(file);
    if (marked(e.skip) || marked(e.todo)) {
      if (!skips.has(file)) skips.set(file, new Map());
      const m = skips.get(file);
      m.set(e.name, (m.get(e.name) || 0) + 1);
    }
  }

  let tests = 0, skipped = 0;
  for (const f of [...gate].sort()) {
    const c = summaries.get(f);
    if (!c) {
      say(`${f}: no summary (${fileLevelFail.has(f) ? 'threw before or while loading its tests' : 'never ran, or registered no test'})`);
      continue;
    }
    tests += c.tests || 0;
    skipped += c.skipped || 0;
    if ((c.failed || 0) > 0) say(`${f}: ${c.failed} failed`);
    if ((c.cancelled || 0) > 0) say(`${f}: ${c.cancelled} cancelled`);
    const a = allow.get(f);
    if (!(c.tests > 0) && !(a && a.tests === 0)) say(`${f}: ran 0 tests (a gated file must run at least one)`);
    if (a && a.tests !== undefined && a.tests !== c.tests) say(`${f}: ran ${c.tests} tests, allowlist expects ${a.tests}`);
  }
  for (const f of summaries.keys()) if (!gate.has(f)) say(`${f}: ran in the gate but is not a gate file${quarantined.has(f) ? ' (quarantined)' : ''}`);

  // Every skip/todo is allowlisted by (file, title, exact count); every allowlisted skip happened.
  const files = new Set([...skips.keys(), ...allow.keys()]);
  for (const f of files) {
    const got = skips.get(f) || new Map();
    const want = allow.get(f)?.want || new Map();
    for (const [t, n] of got) {
      if (!want.has(t)) say(`${f}: skipped ${JSON.stringify(t)} x${n}: not in ${ALLOW}`);
      else if (want.get(t) !== n) say(`${f}: skipped ${JSON.stringify(t)} x${n}, ${ALLOW} expects x${want.get(t)}`);
    }
    for (const [t, n] of want) if (!got.has(t)) say(`${f}: ${ALLOW} expects ${JSON.stringify(t)} skipped x${n}, but it did not skip (drain the entry)`);
  }
  return { gate, total, quarantined, ran: summaries.size, tests, skipped };
}

// A near expiry warns (it never fails by itself), so the date reminds a person before it fails the gate.
const printWarnings = () => warnings.forEach((w) => console.log(`::warning::${w}`));

if (cmd === 'check') {
  try { loadAllowlist(expectedGate().gate); } catch (err) { say(String(err.message || err)); }
  printWarnings();
  if (problems.length) { problems.forEach((p) => console.error(`qa-test-gate: ${p}`)); process.exit(1); }
  console.log(`qa-test-gate: ${ALLOW} valid (${today})`);
  process.exit(0);
}
if (cmd !== 'verify') {
  console.error("qa-test-gate: usage: verify <events.jsonl> | check");
  process.exit(2);
}

let r;
try { r = verify(); } catch (err) { say(`verify crashed: ${err && err.stack || err}`); r = { gate: new Set(), total: 0, quarantined: new Set(), ran: 0, tests: 0, skipped: 0 }; }
const line = `gate: ${r.ran} of ${r.gate.size} gate files ran (${r.total} tracked test files, ${r.quarantined.size} quarantined), ${r.tests} tests, ${r.skipped} skipped (allowlisted)`;
console.log(line);
printWarnings();
if (process.env.GITHUB_STEP_SUMMARY) {
  const items = [...warnings.map((w) => `- WARNING: ${w}`), ...problems.map((p) => `- ${p}`)];
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Test gate\n\n${line}\n\n${items.join('\n')}\n`);
}
if (problems.length) {
  problems.forEach((p) => console.log(`::error::${p}`));
  console.error(`qa-test-gate: FAIL (${problems.length} problem(s))`);
  process.exit(1);
}
console.log('qa-test-gate: PASS');
