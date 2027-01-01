// Shared console capture for the error-text harnesses: everything console.error/warn/log receives,
// serialized as it would read in the log, in order. Installed before anything mounts.
export function installConsoleCapture(w: unknown) {
  const win = w as { __consoleLines: string[] } & { console: Console };
  win.__consoleLines = [];
  const render = (v: unknown): string => {
    if (v instanceof Error) return String(v);
    if (typeof v === 'string') return v;
    try { return JSON.stringify(v) ?? String(v); } catch { return String(v); }
  };
  for (const m of ['error', 'warn', 'log'] as const) {
    const orig = console[m].bind(console);
    console[m] = (...args: unknown[]) => {
      win.__consoleLines.push(args.map(render).join(' '));
      orig(...args);
    };
  }
}
