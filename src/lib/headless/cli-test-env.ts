// src/lib/headless/cli-test-env.ts
// For tests only: the environment a test gives a command it starts.

/** A loopback port nothing listens on: a command that wasn't told its relay fails at once instead of reaching a real one. */
export const NO_RELAY = 'http://127.0.0.1:1/api/relay';
/** A folder that can't exist or be made: a command that wasn't told its agent folder fails at once instead of opening a real agent's keys. */
export const NO_AGENT_DIR = '/dev/null/no-agent-folder';

/**
 * This process's environment without any SVRNTY_ setting, plus the test's own values. A relay list wins over a single relay and a key file wins
 * over an agent folder, so one left over in the shell would silently replace what a test names; and a command told nothing falls back to a live
 * relay and a real agent folder. A value of `undefined` removes that variable.
 */
export function cliTestEnv(own: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('SVRNTY_')) delete env[k];
  Object.assign(env, { SVRNTY_RELAY: NO_RELAY, SVRNTY_AGENT_DIR: NO_AGENT_DIR }, own);
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  return env;
}
