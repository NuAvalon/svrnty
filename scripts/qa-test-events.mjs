// qa-test-events.mjs — node:test reporter for the QA gate. Writes one JSON object per line
// for the events scripts/qa-test-gate.mjs needs, and nothing else: every test/suite result (with its
// skip/todo marker) and every summary. It decides nothing; the verdict is qa-test-gate.mjs's.
//
// Used as a SECOND reporter beside `spec`, so the human log is unchanged:
//   tsx --test --test-reporter=spec --test-reporter-destination=stdout \
//              --test-reporter=./scripts/qa-test-events.mjs --test-reporter-destination=/tmp/gate-events.jsonl ...
//
// Measured on Node 22.22: a file that throws at import emits NO per-file test:summary, only a
// failing nesting-0 test named after the file; a file that registers no test emits NO per-file summary
// either, only a passing nesting-0 placeholder. qa-test-gate.mjs relies on the missing summary.
export default async function* qaTestEvents(source) {
  for await (const event of source) {
    const { type, data } = event;
    if (type !== 'test:pass' && type !== 'test:fail' && type !== 'test:summary') continue;
    yield JSON.stringify({
      type,
      file: data.file ?? null,
      name: data.name ?? null,
      nesting: data.nesting ?? null,
      kind: data.details?.type ?? null, // 'test' | 'suite'
      skip: data.skip ?? null,          // true or the reason string when skipped
      todo: data.todo ?? null,
      counts: data.counts ?? null,      // test:summary only
      success: data.success ?? null,    // test:summary only
    }) + '\n';
  }
}
