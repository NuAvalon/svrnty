import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_LOCAL_RADIO_PREFS,
  LOCAL_RADIO_PREFS_KEY,
  buildInviteDeepLinks,
  filterNearbyVisibleContactIds,
  loadLocalRadioPrefs,
  saveLocalRadioPrefs,
} from './local-radio-prefs';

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
