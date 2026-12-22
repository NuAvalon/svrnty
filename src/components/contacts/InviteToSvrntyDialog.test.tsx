import { describe, expect, it, vi } from 'vitest';
import { runSignedInvitePrepare, shouldPrepareInviteOnOpenTransition } from './invite-prepare';

function harness() {
  const events: string[] = [];
  const base = {
    missingCardError: () => new Error('invite-no-key'),
    errorMessage: (error: unknown) => (error instanceof Error ? error.message : String(error)),
    onStart: () => events.push('start'),
    onSuccess: (url: string) => events.push(`success:${url}`),
    onError: (message: string) => events.push(`error:${message}`),
    onSettle: () => events.push('settle'),
  };
  return { events, base };
}

describe('invite open-transition preparation', () => {
  it('fires exactly once on the closed→open transition and not across parent re-renders', () => {
    let wasOpen = false;
    let calls = 0;
    const render = (open: boolean) => {
      const fire = shouldPrepareInviteOnOpenTransition(wasOpen, open);
      wasOpen = open;
      if (fire) calls += 1;
    };

    render(false);
    render(true);
    render(true);
    render(true);
    expect(calls).toBe(1);
  });

  it('fires exactly once again after a real close→reopen transition', () => {
    let wasOpen = false;
    let calls = 0;
    const render = (open: boolean) => {
      if (shouldPrepareInviteOnOpenTransition(wasOpen, open)) calls += 1;
      wasOpen = open;
    };

    render(true);
    render(true);
    render(false);
    render(false);
    render(true);
    render(true);
    expect(calls).toBe(2);
  });
});

describe('runSignedInvitePrepare cancellation and lifecycle', () => {
  it('ignores a stale in-flight relay result after close cancellation', async () => {
    const { events, base } = harness();
    let current = true;
    let resolveRelay!: (value: { url: string }) => void;
    const relayPromise = new Promise<{ url: string }>((resolve) => { resolveRelay = resolve; });
    const pending = runSignedInvitePrepare({
      ...base,
      isCurrent: () => current,
      buildSignedCard: async () => ({ card: true }),
      createRelay: () => relayPromise,
    });

    expect(events).toEqual(['start']);
    await new Promise((resolve) => setTimeout(resolve, 0));
    current = false;
    resolveRelay({ url: 'https://svrnty.is/c/STALE#key' });
    await expect(pending).resolves.toBe('cancelled');
    expect(events).toEqual(['start']);
  });

  it('close→reopen invalidates the old request while exactly one fresh request succeeds', async () => {
    const { events, base } = harness();
    let generation = 0;
    const resolvers: Array<(value: { url: string }) => void> = [];

    const begin = () => {
      const req = ++generation;
      return runSignedInvitePrepare({
        ...base,
        isCurrent: () => generation === req,
        buildSignedCard: async () => ({ card: req }),
        createRelay: () => new Promise((resolve) => { resolvers.push(resolve); }),
      });
    };

    const first = begin();
    generation += 1; // closeInvite invalidates first
    const second = begin();
    await new Promise((resolve) => setTimeout(resolve, 0));
    resolvers[0]({ url: 'https://svrnty.is/c/OLD#key' });
    resolvers[1]({ url: 'https://svrnty.is/c/NEW#key' });

    await expect(first).resolves.toBe('cancelled');
    await expect(second).resolves.toBe('success');
    expect(events).toEqual([
      'start',
      'start',
      'success:https://svrnty.is/c/NEW#key',
      'settle',
    ]);
  });

  it('network failure surfaces an error, and one explicit retry performs exactly one fresh creation that can succeed', async () => {
    const { events, base } = harness();
    const createRelay = vi.fn()
      .mockRejectedValueOnce(new Error('network offline'))
      .mockResolvedValueOnce({ url: 'https://svrnty.is/c/RETRY#key' });

    const run = () => runSignedInvitePrepare({
      ...base,
      isCurrent: () => true,
      buildSignedCard: async () => ({ card: true }),
      createRelay,
    });

    await expect(run()).resolves.toBe('error');
    expect(createRelay).toHaveBeenCalledTimes(1);
    expect(events).toEqual(['start', 'error:network offline', 'settle']);

    await expect(run()).resolves.toBe('success');
    expect(createRelay).toHaveBeenCalledTimes(2);
    expect(events).toEqual([
      'start',
      'error:network offline',
      'settle',
      'start',
      'success:https://svrnty.is/c/RETRY#key',
      'settle',
    ]);
  });

  it('missing signed-card material is an error rather than an invite creation', async () => {
    const { events, base } = harness();
    const createRelay = vi.fn();
    await expect(runSignedInvitePrepare({
      ...base,
      isCurrent: () => true,
      buildSignedCard: async () => null,
      createRelay,
    })).resolves.toBe('error');
    expect(createRelay).not.toHaveBeenCalled();
    expect(events).toEqual(['start', 'error:invite-no-key', 'settle']);
  });
});
