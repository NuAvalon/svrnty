// src/lib/android/local-radio-prefs.ts — device-local experimental radio settings.
// These preferences are never serialized into cards, relay traffic, PSI payloads,
// exports, or contact records. They configure only this device's opt-in radio PoC.

import { LW2_TRANSPORT_PROFILES, type Lw2EpochCfg } from '@/lib/messaging/lw2-experimental/lw2-session';

export type LocalRadioPosture = 'off' | 'contacts' | 'event';
export type LocalRadioTransportMode = 'auto' | 'mesh-only';
export type LoraEpochProfile = 'ble' | 'lora' | 'loraSparse';

export interface LocalRadioPrefs {
  enabled: boolean;
  posture: LocalRadioPosture;
  transportMode: LocalRadioTransportMode;
  loraProfile: LoraEpochProfile;
}

export const DEFAULT_LOCAL_RADIO_PREFS: LocalRadioPrefs = {
  enabled: false,
  posture: 'off',
  transportMode: 'auto',
  loraProfile: 'lora',
};

export const LOCAL_RADIO_PREFS_KEY = 'svrnty_exp_local_radio_prefs_v1';
export const LOCAL_RADIO_PREFS_EVENT = 'svrnty:local-radio-prefs-changed';

const POSTURES = new Set<LocalRadioPosture>(['off', 'contacts', 'event']);
const TRANSPORT_MODES = new Set<LocalRadioTransportMode>(['auto', 'mesh-only']);
const LORA_PROFILES = new Set<LoraEpochProfile>(['ble', 'lora', 'loraSparse']);

function validPrefs(value: unknown): value is LocalRadioPrefs {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const v = value as Partial<LocalRadioPrefs>;
  return typeof v.enabled === 'boolean'
    && POSTURES.has(v.posture as LocalRadioPosture)
    && TRANSPORT_MODES.has(v.transportMode as LocalRadioTransportMode)
    && LORA_PROFILES.has(v.loraProfile as LoraEpochProfile);
}

export function loadLocalRadioPrefs(): LocalRadioPrefs {
  if (typeof window === 'undefined' || !window.localStorage) return { ...DEFAULT_LOCAL_RADIO_PREFS };
  try {
    const raw = window.localStorage.getItem(LOCAL_RADIO_PREFS_KEY);
    if (!raw) return { ...DEFAULT_LOCAL_RADIO_PREFS };
    const parsed: unknown = JSON.parse(raw);
    if (!validPrefs(parsed)) return { ...DEFAULT_LOCAL_RADIO_PREFS };
    return { ...parsed };
  } catch {
    return { ...DEFAULT_LOCAL_RADIO_PREFS };
  }
}

export function saveLocalRadioPrefs(next: LocalRadioPrefs): void {
  if (typeof window === 'undefined' || !window.localStorage) return;
  const value: LocalRadioPrefs = {
    enabled: next.enabled,
    posture: next.posture,
    transportMode: next.transportMode,
    loraProfile: next.loraProfile,
  };
  window.localStorage.setItem(LOCAL_RADIO_PREFS_KEY, JSON.stringify(value));
  window.dispatchEvent(new CustomEvent(LOCAL_RADIO_PREFS_EVENT, { detail: value }));
}

export function normalizeLocalRadioFingerprint(fingerprint: string): string {
  return fingerprint.replace(/[\s:]/g, '').toLowerCase();
}

/** Projects recognized BLE fingerprints onto contact-row ids. Blocked rows fail
 *  closed even when their fingerprint is recognized over the air. */
export function filterNearbyVisibleContactIds(
  recognizedFingerprints: Iterable<string>,
  rows: Array<{ id: string; fingerprint?: string; blocked?: boolean }>,
): Set<string> {
  const recognized = new Set<string>();
  for (const fp of recognizedFingerprints) recognized.add(normalizeLocalRadioFingerprint(fp));
  const out = new Set<string>();
  for (const row of rows) {
    if (row.blocked === true || !row.fingerprint) continue;
    if (recognized.has(normalizeLocalRadioFingerprint(row.fingerprint))) out.add(row.id);
  }
  return out;
}

function safePhoneTarget(input: string): string | null {
  if (/[A-Za-z\x00-\x1f\x7f]/.test(input)) return null;
  const cleaned = input.replace(/[^+\d]/g, '');
  if (!/\d/.test(cleaned)) return null;
  if ((cleaned.match(/\+/g) ?? []).length > 1 || (cleaned.includes('+') && !cleaned.startsWith('+'))) return null;
  return cleaned;
}

function safeEmailTarget(input: string): string | null {
  const email = input.trim();
  if (/[\x00-\x20<>()"\\]/.test(email)) return null;
  return /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(email) ? email : null;
}

/** Stops local radio hosting whenever the effective posture is off. The stop
 *  operation is best-effort because Android may already have torn down the GATT
 *  server; failure to stop must never leave the settings UI crashed. */
export async function applyLocalRadioStopIfOff(
  prefs: LocalRadioPrefs,
  stopFn: () => Promise<unknown>,
): Promise<boolean> {
  if (prefs.enabled && prefs.posture !== 'off') return false;
  try {
    await stopFn();
  } catch {
    // best-effort radio cleanup only
  }
  return true;
}

/** Maps the device-local radio preference onto the experimental LW2 epoch
 *  transport profile actually passed into Lw2Session. */
export function epochConfigForLocalRadioPrefs(prefs: LocalRadioPrefs): Partial<Lw2EpochCfg> {
  return { ...LW2_TRANSPORT_PROFILES[prefs.loraProfile] };
}

export const NEARBY_BLE_TTL_MS = 60_000;

/** Removes one person's normalized fingerprint from nearby-presence state. A
 *  relationship-state transition must never leave a residual badge behind. */
export function withoutNearbyFingerprint(
  seenAtByFingerprint: ReadonlyMap<string, number>,
  fingerprint: string,
): Map<string, number> {
  const next = new Map(seenAtByFingerprint);
  next.delete(normalizeLocalRadioFingerprint(fingerprint));
  return next;
}

/** Projects only fresh, still-present, non-blocked contacts into Nearby·BLE
 *  badge ids. `seenAtByFingerprint` is keyed by normalized fingerprint. */
export function projectActiveNearbyContactIds(
  seenAtByFingerprint: ReadonlyMap<string, number>,
  rows: Array<{ id: string; fingerprint?: string; blocked?: boolean }>,
  nowMs: number,
  ttlMs = NEARBY_BLE_TTL_MS,
): Set<string> {
  const out = new Set<string>();
  for (const row of rows) {
    if (row.blocked === true || !row.fingerprint) continue;
    const fp = normalizeLocalRadioFingerprint(row.fingerprint);
    const seenAt = seenAtByFingerprint.get(fp);
    if (!Number.isFinite(seenAt) || seenAt === undefined) continue;
    if (nowMs - seenAt > ttlMs) continue;
    out.add(row.id);
  }
  return out;
}

/** Builds only scheme-allowlisted invite actions. Phonebook input is targeting
 *  text only; it is never interpreted as a svrnty identity or contact key. */
export function buildInviteDeepLinks(
  picked: { name: string; phones: string[]; emails: string[] },
  inviteUrl: string,
): Array<{ label: string; href: string; kind: 'sms' | 'mailto' }> {
  const body = encodeURIComponent(`Join me on SVRNTY: ${inviteUrl}`);
  const subject = encodeURIComponent('SVRNTY invite');
  const out: Array<{ label: string; href: string; kind: 'sms' | 'mailto' }> = [];
  for (const raw of picked.phones) {
    const target = safePhoneTarget(String(raw));
    if (!target) continue;
    out.push({ label: `SMS ${target}`, href: `sms:${target}?body=${body}`, kind: 'sms' });
  }
  for (const raw of picked.emails) {
    const target = safeEmailTarget(String(raw));
    if (!target) continue;
    out.push({ label: `Email ${target}`, href: `mailto:${target}?subject=${subject}&body=${body}`, kind: 'mailto' });
  }
  return out;
}
