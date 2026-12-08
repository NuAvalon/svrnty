// src/lib/android/contacts.ts — ANDROID-PORT
// Thin bridge to the native phonebook picker (SvrntyContactsPlugin).
//
// BOUNDARY NOTE: a phone contact is NOT a svrnty contact. This returns
// name/phones/emails for INVITE TARGETING only — the app decides what to do
// with it (typically: generate an invite link and offer to send it by SMS).
// It must never be used to synthesize a contact record (no fingerprint/key
// exists to bind one to).
import { Capacitor, registerPlugin } from '@capacitor/core';

export interface PickedContact {
  cancelled: boolean;
  name: string;
  phones: string[];
  emails: string[];
}

interface SvrntyContactsPlugin {
  pickContact(): Promise<PickedContact>;
}

const plugin = registerPlugin<SvrntyContactsPlugin>('SvrntyContacts');

export function hasNativeContacts(): boolean {
  return Capacitor.isNativePlatform();
}

export async function pickContact(): Promise<PickedContact | null> {
  if (!Capacitor.isNativePlatform()) return null;
  try {
    return await plugin.pickContact();
  } catch {
    return { cancelled: true, name: '', phones: [], emails: [] };
  }
}
