import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_LOCAL_RADIO_PREFS,
  LOCAL_RADIO_PREFS_KEY,
  NEARBY_BLE_TTL_MS,
  applyLocalRadioStopIfOff,
  buildInviteDeepLinks,
  epochConfigForLocalRadioPrefs,
  filterNearbyVisibleContactIds,
  loadLocalRadioPrefs,
  projectActiveNearbyContactIds,
  saveLocalRadioPrefs,
  withoutNearbyFingerprint,
  type LocalRadioPrefs,
} from './local-radio-prefs';
import { createDemoLw2Harness, demoFingerprint } from './local-mesh-session';

function installStorage() {
  const data = new Map<string, string>();
  const listeners = new Map<string, EventListener[]>();
  const fakeWindow = {
    localStorage: {
      getItem: (k: string) => data.get(k) ?? null,
      setItem: (k: string, v: string) => { data.set(k, String(v)); },
      removeItem: (k: string) => { data.delete(k); },
    },
    dispatchEvent: (event: Event) => {
      for (const fn of listeners.get(event.type) ?? []) fn(event);
      return true;
    },
    addEventListener: (type: string, fn: EventListener) => {
      listeners.set(type, [...(listeners.get(type) ?? []), fn]);
    },
  };
  vi.stubGlobal('window', fakeWindow);
  return { data, listeners };
}

describe('local radio prefs', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it('defaults are opt-in off', () => {
    expect(DEFAULT_LOCAL_RADIO_PREFS).toEqual({
      enabled: false,
      posture: 'off',
      transportMode: 'auto',
      loraProfile: 'lora',
    });
    expect(loadLocalRadioPrefs()).toEqual(DEFAULT_LOCAL_RADIO_PREFS);
  });

  it('save/load round-trips and emits the device-local change event', () => {
    const { listeners } = installStorage();
    const seen: unknown[] = [];
    for (const fn of listeners.get('svrnty:local-radio-prefs-changed') ?? []) void fn;
    window.addEventListener('svrnty:local-radio-prefs-changed', (event) => seen.push((event as CustomEvent).detail));
    const next = { enabled: true, posture: 'contacts' as const, transportMode: 'mesh-only' as const, loraProfile: 'ble' as const };
    saveLocalRadioPrefs(next);
    expect(loadLocalRadioPrefs()).toEqual(next);
    expect(seen).toEqual([next]);
  });

  it('falls back closed on corrupted JSON', () => {
    const { data } = installStorage();
    data.set(LOCAL_RADIO_PREFS_KEY, '{"enabled":true,"posture":"contacts"');
    expect(loadLocalRadioPrefs()).toEqual(DEFAULT_LOCAL_RADIO_PREFS);
  });

  it.each([
    { enabled: true, posture: 'everyone', transportMode: 'auto', loraProfile: 'lora' },
    { enabled: true, posture: 'contacts', transportMode: 'always', loraProfile: 'lora' },
    { enabled: true, posture: 'contacts', transportMode: 'auto', loraProfile: 'weekly' },
    { enabled: 'yes', posture: 'contacts', transportMode: 'auto', loraProfile: 'lora' },
  ])('falls back closed on invalid enum/value %#', (value) => {
    const { data } = installStorage();
    data.set(LOCAL_RADIO_PREFS_KEY, JSON.stringify(value));
    expect(loadLocalRadioPrefs()).toEqual(DEFAULT_LOCAL_RADIO_PREFS);
  });
});

describe('filterNearbyVisibleContactIds', () => {
  const rows = [
    { id: 'alice', fingerprint: '11:22 3344' },
    { id: 'blocked-bob', fingerprint: 'aabbccdd', blocked: true },
    { id: 'nofp' },
    { id: 'other', fingerprint: '9999' },
  ];

  it('matches normalized fingerprints', () => {
    expect([...filterNearbyVisibleContactIds(['11 22:33 44'], rows)]).toEqual(['alice']);
  });

  it('excludes blocked contacts even when recognized', () => {
    const out = filterNearbyVisibleContactIds(['aabbccdd'], rows);
    expect(out.has('blocked-bob')).toBe(false);
    expect(out.has('alice')).toBe(false);
  });

  it('ignores contacts without fingerprints', () => {
    expect(filterNearbyVisibleContactIds([''], rows).size).toBe(0);
  });
});

describe('buildInviteDeepLinks', () => {
  const inviteUrl = 'https://svrnty.example/i?card=abc 123&x=<unsafe>';

  it('produces safe sms and mailto links with encoded invite URLs', () => {
    const links = buildInviteDeepLinks({ name: 'Ada', phones: ['+1 (555) 010-2345'], emails: ['ada@example.org'] }, inviteUrl);
    expect(links).toHaveLength(2);
    expect(links[0]).toMatchObject({ kind: 'sms', label: 'SMS +15550102345' });
    expect(links[0].href).toMatch(/^sms:\+15550102345\?body=/);
    expect(links[0].href).toContain(encodeURIComponent(inviteUrl));
    expect(links[1]).toMatchObject({ kind: 'mailto', label: 'Email ada@example.org' });
    expect(links[1].href).toMatch(/^mailto:ada@example\.org\?subject=SVRNTY%20invite&body=/);
    expect(links[1].href).toContain(encodeURIComponent(inviteUrl));
  });

  it('rejects javascript, data, CRLF, whitespace, and scheme-injection inputs', () => {
    const links = buildInviteDeepLinks({
      name: 'hostile',
      phones: ['javascript:alert(1)', 'data:text/html,x', '123\r\n456', '++123'],
      emails: ['javascript:alert(1)@example.com', 'ada@example.com\r\nBcc:x@y.z', 'white space@example.com', 'data@example'],
    }, inviteUrl);
    expect(links).toEqual([]);
  });

  it('keeps only digits and one leading plus in phone targets', () => {
    const links = buildInviteDeepLinks({ name: 'x', phones: [' +44 (0)20-1234 '], emails: [] }, inviteUrl);
    expect(links[0].href.startsWith('sms:+440201234?body=')).toBe(true);
  });
});


describe('radio-off operational enforcement', () => {
  function prefs(patch: Partial<LocalRadioPrefs>): LocalRadioPrefs {
    return { ...DEFAULT_LOCAL_RADIO_PREFS, ...patch };
  }

  it('invokes stopHosting when radio is disabled', async () => {
    let stops = 0;
    const stopped = await applyLocalRadioStopIfOff(prefs({ enabled: false, posture: 'contacts' }), async () => { stops += 1; });
    expect(stopped).toBe(true);
    expect(stops).toBe(1);
  });

  it('invokes stopHosting when posture is off even if master enabled remains true', async () => {
    let stops = 0;
    const stopped = await applyLocalRadioStopIfOff(prefs({ enabled: true, posture: 'off' }), async () => { stops += 1; });
    expect(stopped).toBe(true);
    expect(stops).toBe(1);
  });

  it('does not stop hosting while contacts posture is enabled', async () => {
    let stops = 0;
    const stopped = await applyLocalRadioStopIfOff(prefs({ enabled: true, posture: 'contacts' }), async () => { stops += 1; });
    expect(stopped).toBe(false);
    expect(stops).toBe(0);
  });

  it('swallows non-fatal platform stop failures but still reports cleanup was required', async () => {
    await expect(applyLocalRadioStopIfOff(prefs({ enabled: false }), async () => { throw new Error('already stopped'); })).resolves.toBe(true);
  });
});

describe('epoch profile wiring', () => {
  function prefsFor(loraProfile: LocalRadioPrefs['loraProfile']): LocalRadioPrefs {
    return { ...DEFAULT_LOCAL_RADIO_PREFS, enabled: true, posture: 'event', loraProfile };
  }

  async function harnessFor(loraProfile: LocalRadioPrefs['loraProfile']) {
    return createDemoLw2Harness(
      'epoch-profile-test',
      demoFingerprint('Phone A'),
      demoFingerprint('Phone B'),
      epochConfigForLocalRadioPrefs(prefsFor(loraProfile)),
    );
  }

  async function epochSince(harness: Awaited<ReturnType<typeof harnessFor>>): Promise<number> {
    const snapshot = harness.session.exportState();
    expect(snapshot.epoch).not.toBeNull();
    return snapshot.epoch!.since;
  }

  it('maps each preference to the exact LW2 transport profile', () => {
    expect(epochConfigForLocalRadioPrefs(prefsFor('ble'))).toMatchObject({ deltaTms: 3_600_000, maxMsgs: 50, dualEpoch: true });
    expect(epochConfigForLocalRadioPrefs(prefsFor('lora'))).toMatchObject({ deltaTms: 86_400_000, maxMsgs: 50, dualEpoch: true });
    expect(epochConfigForLocalRadioPrefs(prefsFor('loraSparse'))).toMatchObject({ deltaTms: 7 * 86_400_000, maxMsgs: 50, dualEpoch: true });
  });

  it('ble profile refreshes at two hours', async () => {
    const harness = await harnessFor('ble');
    const t0 = await epochSince(harness);
    await expect(harness.session.tick(t0 + 2 * 3_600_000)).resolves.toBeInstanceOf(Uint8Array);
  });

  it('lora profile does not refresh at two hours but does at 24 hours', async () => {
    const harness = await harnessFor('lora');
    const t0 = await epochSince(harness);
    await expect(harness.session.tick(t0 + 2 * 3_600_000)).resolves.toBeNull();
    await expect(harness.session.tick(t0 + 24 * 3_600_000)).resolves.toBeInstanceOf(Uint8Array);
  });

  it('loraSparse profile does not refresh at two or 24 hours but does at seven days', async () => {
    const harness = await harnessFor('loraSparse');
    const t0 = await epochSince(harness);
    await expect(harness.session.tick(t0 + 2 * 3_600_000)).resolves.toBeNull();
    await expect(harness.session.tick(t0 + 24 * 3_600_000)).resolves.toBeNull();
    await expect(harness.session.tick(t0 + 7 * 24 * 3_600_000)).resolves.toBeInstanceOf(Uint8Array);
  });
});

describe('active nearby projection TTL and removal semantics', () => {
  const row = { id: 'contact-row', fingerprint: 'AA:BB ccdd', blocked: false };
  const fp = 'aabbccdd';
  const t0 = 1_000_000;

  it('shows a fresh non-blocked contact', () => {
    expect([...projectActiveNearbyContactIds(new Map([[fp, t0]]), [row], t0)]).toEqual(['contact-row']);
  });

  it('drops the badge immediately when the contact becomes blocked', () => {
    const seen = new Map([[fp, t0]]);
    expect(projectActiveNearbyContactIds(seen, [{ ...row, blocked: true }], t0).size).toBe(0);
  });

  it('drops the badge immediately when the contact row is removed', () => {
    const seen = new Map([[fp, t0]]);
    expect(projectActiveNearbyContactIds(seen, [], t0).size).toBe(0);
  });

  it('expires an unrefreshed badge after the TTL', () => {
    const seen = new Map([[fp, t0]]);
    expect(projectActiveNearbyContactIds(seen, [row], t0 + NEARBY_BLE_TTL_MS).has('contact-row')).toBe(true);
    expect(projectActiveNearbyContactIds(seen, [row], t0 + NEARBY_BLE_TTL_MS + 1).has('contact-row')).toBe(false);
  });
});


describe('relationship-state nearby presence cleanup primitive', () => {
  const fp = 'AA:BB ccdd';
  const normalized = 'aabbccdd';

  it('purge removes a blocked contact fingerprint immediately', () => {
    const seen = new Map([[normalized, 1000], ['9999', 1000]]);
    const next = withoutNearbyFingerprint(seen, fp);
    expect(next.has(normalized)).toBe(false);
    expect(next.get('9999')).toBe(1000);
    expect(seen.has(normalized)).toBe(true);
  });

  it('supports block → unblock → remove → re-add without residual presence', () => {
    let seen = new Map([[normalized, 1000]]);

    // Block.
    seen = withoutNearbyFingerprint(seen, fp);
    expect(projectActiveNearbyContactIds(seen, [{ id: 'row', fingerprint: fp, blocked: true }], 1000).size).toBe(0);

    // Unblock cannot resurrect presence because the state was purged.
    expect(projectActiveNearbyContactIds(seen, [{ id: 'row', fingerprint: fp, blocked: false }], 1000).size).toBe(0);

    // Remove purges the same person again and the row disappears.
    seen = withoutNearbyFingerprint(seen, fp);
    expect(projectActiveNearbyContactIds(seen, [], 1000).size).toBe(0);

    // Re-add starts clean: no badge appears until a fresh scan writes a new timestamp.
    expect(projectActiveNearbyContactIds(seen, [{ id: 'row-new', fingerprint: fp, blocked: false }], 1000).size).toBe(0);
    seen = new Map(seen).set(normalized, 2000);
    expect([...projectActiveNearbyContactIds(seen, [{ id: 'row-new', fingerprint: fp, blocked: false }], 2000)]).toEqual(['row-new']);
  });

  it('normalizes colon and whitespace forms before purging', () => {
    const seen = new Map([[normalized, 1000]]);
    expect(withoutNearbyFingerprint(seen, 'aa bb:CCDD').size).toBe(0);
  });
});
