// The joiner's sheet and a saved switch entry left behind by an older build. Nothing writes these entries any more (the old "Add to my Gate" tap was their only writer),
// so on the joiner's sheet an entry is only ever a leftover: it is never read as the start, never applied, and the sheet's ONE commit deletes it (discardSaved).
// The Gate's own Admit doesn't pass the flag, so its behaviour with a saved entry is the one the other store tests pin (the controls here say so once more).
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContactFromFile, commitExtra, pendingVisibilityPutOp, pendingVisibilitySettingKey, readPendingVisibilityRecord, type GateArrival } from '@/lib/identity/client-store';
import { admitWithVisibility, recordPendingVisibility, pendingVisibilityFor, savedChoicesRow } from './pending-visibility';
import { readKnowChoice, readVisibility } from './contact-visibility';
import { setContactVisibility } from './set-contact-visibility';
import { joinerVisibilityStart, visibilityStart, type VisibilityStartDeps } from './visibility-start';
import { writeVisibilityDefault } from '@/lib/identity/client-store';
import { readFileSync } from 'node:fs';

let alice: HybridRecipient; let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
const A = () => alice.fingerprint;
// The giver as the joiner's sheet sees them: built from the verified card, never queued at the joiner's Gate.
const giver = (): GateArrival => ({ fingerprint: bob.fingerprint, displayName: 'Giver', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: 'nonce-1', mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'scanned_giver' });
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});
const file = () => addContactFromFile(A(), { name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 } as never);
const contact = () => getContactByFingerprint(A(), bob.fingerprint);
const choice = async () => readKnowChoice((await contact())?.metadata);
const saved = () => pendingVisibilityFor(giver());
const fields = { name: 'Giver', tags: [] as string[], notes: '' };
// A leftover BESIDE a contact, as an older build left it: written straight into the saved-choices record (no app road makes one any more).
const plantBeside = async (on: boolean) => {
  const rec = await readPendingVisibilityRecord(A());
  const map = rec.state === 'ok' ? { ...rec.map } : {};
  map[bob.fingerprint] = { v: on ? 'on' : 'off', at: Date.now() };
  await commitExtra(async () => ({ expects: [{ store: 'settings', key: pendingVisibilitySettingKey(A()), expected: rec.row }], ops: [await pendingVisibilityPutOp(A(), map, rec.state === 'ok' ? rec.lostAt : null)] }));
};

test('J0 the joiner start never reads a saved entry: a saved() that would throw is never called, and the answer is the default', async () => {
  const deps: VisibilityStartDeps = {
    contact: async () => null,
    saved: async () => { throw new Error('the saved entry was read'); },
    defaultState: async () => 'off',
  };
  const s = await joinerVisibilityStart(A(), giver(), deps);
  assert.deepEqual(s, { visible: false, stored: false, expected: 'none', defaultState: 'off' });
  await assert.rejects(visibilityStart(A(), giver(), deps), /the saved entry was read/, 'CONTROL: the Gate start does read it');
});

test('J0b the sheet SHOWS the default before Accept: a leftover "off" and the default "on" draw the switch at "on" (the Gate start, the control, applies the "off")', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await recordPendingVisibility(giver(), false, 'none'); assert.equal(await saved(), 'off', 'PRECONDITION: a leftover "off"');
  const s = await joinerVisibilityStart(A(), giver());
  assert.equal(s.visible, true, 'the sheet starts at the default, never at the leftover');
  assert.equal(s.defaultState, 'on');
  assert.equal((await visibilityStart(A(), giver())).visible, false, 'CONTROL: the Gate start reads the leftover');
  // And the screen draws its switch from exactly that start, before any tap (the switch is off-limits until "Change what they see").
  const screen = readFileSync('src/components/JoinerCeremony.tsx', 'utf8');
  assert.match(screen, /const start = await joinerVisibilityStart\(ownerFp, peer\);[\s\S]*?setSwitchOn\(start\.visible\);/);
  assert.match(screen, /<VisibilitySwitch\s+name=\{peer\.name\}\s+checked=\{switchOn\}/);
});

for (const left of [false, true] as const) {
  const v = left ? 'on' : 'off';
  test(`J1-${v} new person with a leftover '${v}': the sheet starts at the default, "Apply defaults" commits, the contact is never-answered, the entry is gone`, async () => {
    await recordPendingVisibility(giver(), left, 'none'); assert.equal(await saved(), v, 'PRECONDITION');
    const s = await joinerVisibilityStart(A(), giver());
    assert.equal(s.expected, 'none'); assert.notEqual(s.defaultState, undefined);
    await admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, defaultState: s.defaultState, discardSaved: { savedRow: await savedChoicesRow(A()) } });
    assert.equal(await choice(), 'pending', 'never answered: the leftover was not applied');
    assert.equal(await saved(), 'none', 'the leftover went in the same commit');
  });

  test(`J1-${v}-NEG the same without the flag is refused (the Gate's rule, unchanged), and nothing is written`, async () => {
    await recordPendingVisibility(giver(), left, 'none');
    const s = await joinerVisibilityStart(A(), giver());
    await assert.rejects(admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, defaultState: s.defaultState }), (e: { code?: string }) => e?.code === 'choice-changed');
    assert.equal(await contact(), null, 'nobody added'); assert.equal(await saved(), v, 'the entry stays');
  });

  test(`J2-${v} new person with a leftover '${v}', "Change what they see" to shown: shown, answered, entry gone`, async () => {
    await recordPendingVisibility(giver(), left, 'none');
    const s = await joinerVisibilityStart(A(), giver());
    await admitWithVisibility(giver(), true, fields, s.expected, { answered: true, discardSaved: { savedRow: await savedChoicesRow(A()) } });
    assert.equal(readVisibility((await contact())?.metadata), 'visible');
    assert.equal(await saved(), 'none');
  });

  test(`J3-${v} already in the book (never answered) with a leftover '${v}': "Keep as it is" writes no permission, entry gone`, async () => {
    await file(); await plantBeside(left); assert.equal(await saved(), v, 'PRECONDITION: the leftover is beside the contact');
    const before = await choice();
    const s = await joinerVisibilityStart(A(), giver());
    assert.equal(s.savedNo, undefined, 'the leftover is not read as a saved No');
    await admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, kind: s.held, discardSaved: { savedRow: await savedChoicesRow(A()) } });
    assert.equal(await choice(), before, 'no permission changed');
    assert.equal(await saved(), 'none');
  });
}

test('J4 already in the book and private by their own answer, a leftover "on": Keep leaves them private, entry gone', async () => {
  await file(); await setContactVisibility(A(), bob.fingerprint, false); await plantBeside(true);
  assert.equal(await choice(), 'private', 'PRECONDITION'); assert.equal(await saved(), 'on', 'PRECONDITION: the leftover is still there');
  const s = await joinerVisibilityStart(A(), giver());
  await admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, kind: s.held, discardSaved: { savedRow: await savedChoicesRow(A()) } });
  assert.equal(await choice(), 'private');
  assert.equal(await saved(), 'none');
});

test('J5 a flag that would both discard and carry a saved No is refused before anything is read', async () => {
  await assert.rejects(admitWithVisibility(giver(), false, fields, 'none', { answered: false, defaultState: 'off', discardSaved: { savedRow: await savedChoicesRow(A()) }, savedNo: true }), /discardSaved/);
  assert.equal(await contact(), null);
});

test('J7 the saved choices change between the tap and the commit (another tab): nothing is written, the next read commits', async () => {
  await recordPendingVisibility(giver(), false, 'none');
  const s = await joinerVisibilityStart(A(), giver());
  const tapped = await savedChoicesRow(A());
  await plantBeside(true); // written after the tap
  await assert.rejects(admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, defaultState: s.defaultState, discardSaved: { savedRow: tapped } }), (e: { code?: string }) => e?.code === 'choice-changed');
  assert.equal(await contact(), null, 'nobody added'); assert.equal(await saved(), 'on', 'the newer entry stays');
  await admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, defaultState: s.defaultState, discardSaved: { savedRow: await savedChoicesRow(A()) } });
  assert.equal(await saved(), 'none');
});

test('J7b the same for someone already in the book: Keep with a changed record writes nothing', async () => {
  await file(); await plantBeside(false);
  const s = await joinerVisibilityStart(A(), giver());
  const tapped = await savedChoicesRow(A());
  await plantBeside(true);
  await assert.rejects(admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, kind: s.held, discardSaved: { savedRow: tapped } }), (e: { code?: string }) => e?.code === 'choice-changed');
  assert.equal(await saved(), 'on', 'the newer entry stays');
});

test('J6 CONTROL nothing saved: the flag changes nothing (never-answered contact, no entry)', async () => {
  const s = await joinerVisibilityStart(A(), giver());
  await admitWithVisibility(giver(), s.visible, fields, s.expected, { answered: false, defaultState: s.defaultState, discardSaved: { savedRow: await savedChoicesRow(A()) } });
  assert.equal(await choice(), 'pending'); assert.equal(await saved(), 'none');
});
