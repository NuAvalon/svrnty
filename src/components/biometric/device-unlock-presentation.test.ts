/**
 * Device-unlock pre-tap honesty (presentation only — no seam body changes).
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isBiometricSeamLive } from './biometric-seam';
import {
  DEVICE_UNLOCK_COMING_SOON,
  DEVICE_UNLOCK_SCREEN_LOCK_WARNING,
  deviceUnlockExplanation,
  lockScreenDeviceUnlockLook,
  settingsDeviceUnlockLook,
} from './device-unlock-presentation';

describe('device-unlock coming-soon copy', () => {
  it('does not claim the feature is live or on', () => {
    assert.equal(DEVICE_UNLOCK_COMING_SOON, 'Device unlock — coming soon');
    assert.doesNotMatch(DEVICE_UNLOCK_COMING_SOON, /\bon\b|unlock with device|enable/i);
  });
});

describe('the settings panel explanation', () => {
  const KEYS = 'Keys stay on this device. Device unlock never sends your passphrase or keys to a server.';

  it('says it is not available yet only while it is off', () => {
    assert.equal(deviceUnlockExplanation(false), `${KEYS} Device unlock isn't available yet. Your passphrase is your unlock.`);
    assert.equal(deviceUnlockExplanation(true), KEYS);
  });

  it('is what the panel draws, and the old text is gone from it', () => {
    const src = readFileSync(new URL('./BiometricSettingsPanel.tsx', import.meta.url), 'utf8');
    assert.equal(src.split('{deviceUnlockExplanation(seamLive)}').length, 2);
    assert.doesNotMatch(src, /When the crypto seam|is not live yet|through WebAuthn/);
    assert.doesNotMatch(src, /isn't available yet/, 'the sentence is never typed into the panel');
    // imported once and used once: only when enabling is refused because the feature is off
    assert.equal(src.split('DEVICE_UNLOCK_NOT_YET').length, 3);
    assert.match(src, /result\.reason === 'stub-not-live'\s*\? DEVICE_UNLOCK_NOT_YET\s*:/);
  });
});

describe('screen-lock warning in the enable form', () => {
  it('says word for word that the screen lock opens svrnty', () => {
    assert.equal(
      DEVICE_UNLOCK_SCREEN_LOCK_WARNING,
      'After this, anyone who can unlock this device (including with its screen-lock PIN) can open svrnty on it.'
    );
  });

  it('is drawn once, always, between the passphrase field and the confirm button', () => {
    const src = readFileSync(new URL('./BiometricSettingsPanel.tsx', import.meta.url), 'utf8');
    const drawn = src.split('{DEVICE_UNLOCK_SCREEN_LOCK_WARNING}');
    assert.equal(drawn.length, 2);
    const field = src.indexOf('data-testid="biometric-enroll-passphrase"');
    const confirm = src.indexOf('data-testid="biometric-enroll-confirm"');
    assert.ok(field > 0 && field < drawn[0].length && drawn[0].length < confirm);
    // nothing conditional between the field and the button: the line can't be hidden behind a state
    assert.doesNotMatch(src.slice(src.indexOf('/>', field), src.lastIndexOf('<button', confirm)), /&&|\?/);
  });
});

describe('lockScreenDeviceUnlockLook', () => {
  it('hides when the parent did not mount chrome', () => {
    assert.equal(lockScreenDeviceUnlockLook({ visible: false, seamLive: false }), 'hidden');
    assert.equal(lockScreenDeviceUnlockLook({ visible: false, seamLive: true }), 'hidden');
  });

  it('is coming-soon while the fleet seam is a stub (today)', () => {
    assert.equal(isBiometricSeamLive(), false);
    assert.equal(
      lockScreenDeviceUnlockLook({ visible: true, seamLive: isBiometricSeamLive() }),
      'coming-soon'
    );
    assert.notEqual(
      lockScreenDeviceUnlockLook({ visible: true, seamLive: isBiometricSeamLive() }),
      'action'
    );
  });

  it('is an unlock action only when the seam is live', () => {
    assert.equal(lockScreenDeviceUnlockLook({ visible: true, seamLive: true }), 'action');
  });
});

describe('settingsDeviceUnlockLook', () => {
  it('never offers enroll while the seam is not live', () => {
    assert.equal(
      settingsDeviceUnlockLook({
        seamLive: false,
        enrolled: false,
        capabilityAvailable: true,
      }),
      'coming-soon'
    );
  });

  it('offers enable only when live + available + not enrolled', () => {
    assert.equal(
      settingsDeviceUnlockLook({
        seamLive: true,
        enrolled: false,
        capabilityAvailable: true,
      }),
      'enable'
    );
  });

  it('shows disable when enrolled (turn-off remains available)', () => {
    assert.equal(
      settingsDeviceUnlockLook({
        seamLive: true,
        enrolled: true,
        capabilityAvailable: true,
      }),
      'disable'
    );
  });

  it('shows nothing extra when the platform authenticator is absent', () => {
    assert.equal(
      settingsDeviceUnlockLook({
        seamLive: false,
        enrolled: false,
        capabilityAvailable: false,
      }),
      'none'
    );
  });
});
