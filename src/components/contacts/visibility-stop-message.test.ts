// One sentence when the tap that saves the visibility choice stops: the stop's own, or null, and then the screen says "couldn't save".
// Run: npx tsx --test src/components/contacts/visibility-stop-message.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ContactRefused, KeyEpochMoved } from '@/lib/identity/client-store';
import { CONTACT_REFUSAL_MESSAGES } from '@/lib/contacts/contact-refusal';
import { PendingVisibilityUnreadable, VisibilityChoiceChanged } from '@/lib/contacts/pending-visibility';
import { DB_UPGRADE_BLOCKED_MESSAGE, DbUpgradeBlocked } from '@/lib/db-upgrade-blocked';
import { errorTag } from '@/lib/error-tag';
import { visibilityStopMessage } from './visibility-stop-message';

const HOSTILE = 'HOSTILE x"\n\u202e<b>Failed to fetch';
const coded = (code: string, reason?: string) => Object.assign(new Error(HOSTILE), { code, reason });
const quiet = (err: unknown): { out: string | null; logged: unknown[][] } => {
  const logged: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { logged.push(a); };
  try { return { out: visibilityStopMessage(err), logged }; } finally { console.error = real; }
};

test('V1 a stop with a sentence of its own shows that one, nothing of the thrower\'s text, and is not logged as unknown', () => {
  const cases: ReadonlyArray<readonly [string, unknown, string]> = [
    ['a card that does not match its keys, the real class', new ContactRefused('binding', HOSTILE), CONTACT_REFUSAL_MESSAGES.importBinding],
    ['the same, by code', coded('contact-refused', 'binding'), CONTACT_REFUSAL_MESSAGES.importBinding],
    ['not verified, the real class', new ContactRefused('verify-before-trust', HOSTILE), CONTACT_REFUSAL_MESSAGES.verifyBeforeTrust],
    ['an update refused', coded('contact-update-refused', 'identity-immutable'), CONTACT_REFUSAL_MESSAGES.identityImmutable],
    ['blocked', coded('trust-refused', 'blocked'), CONTACT_REFUSAL_MESSAGES.blocked],
    ['a blocked upgrade, the real class', new DbUpgradeBlocked(), DB_UPGRADE_BLOCKED_MESSAGE],
    ['the same, by code', { code: 'db-upgrade-blocked' }, DB_UPGRADE_BLOCKED_MESSAGE],
  ];
  for (const [name, err, sentence] of cases) assert.deepEqual(quiet(err), { out: sentence, logged: [] }, name);
});

test('V2 a changed card is worded as a card refusal, with the warning, byte for byte', () => {
  assert.equal(quiet(new ContactRefused('binding', 'x')).out, 'This card could not be verified — its fingerprint does not match its key, so it was not imported. Ask them to send a fresh one. This can mean it was changed after they signed it.');
});

test('V3 everything else has none, also text that looks like a refusal, and is logged once by class name and code only', () => {
  const others = [
    new TypeError(HOSTILE), new Error('fingerprint does not match key'), new Error(CONTACT_REFUSAL_MESSAGES.importBinding), new Error(DB_UPGRADE_BLOCKED_MESSAGE),
    coded('contact-refused', 'novel'), Object.assign(new Error('x'), { reason: 'binding' }), new VisibilityChoiceChanged(), new PendingVisibilityUnreadable(), new KeyEpochMoved(), null, undefined, HOSTILE,
  ];
  for (const err of others) assert.deepEqual(quiet(err), { out: null, logged: [['Visibility choice not saved:', errorTag(err)]] });
});
