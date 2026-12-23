import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { readFileSync } from 'node:fs';
import { cardOffersVisibilitySwitch, isClassicalAddressBookContact, isSvrnNetworkContact } from './is-svrn-contact';

describe('isSvrnNetworkContact', () => {
  it('treats keyless / short-fp rows as classical', () => {
    assert.equal(isSvrnNetworkContact({ fingerprint: '', public_key: '' }), false);
    assert.equal(isSvrnNetworkContact({ fingerprint: 'abcd', public_key: 'pk' }), false);
    assert.equal(isClassicalAddressBookContact({ fingerprint: '', public_key: '' }), true);
  });

  it('treats fingerprint+key peers as SVRN network', () => {
    const fp = 'a'.repeat(40);
    assert.equal(isSvrnNetworkContact({ fingerprint: fp, public_key: 'PK' }), true);
    assert.equal(isClassicalAddressBookContact({ fingerprint: fp, public_key: 'PK' }), false);
  });
});

describe('cardOffersVisibilitySwitch (the contact card shows the visibility switch)', () => {
  it('only for a network contact whose id is the savable 64 lowercase hex', () => {
    assert.equal(cardOffersVisibilitySwitch({ fingerprint: 'a'.repeat(64), public_key: 'PK' }), true);
    assert.equal(cardOffersVisibilitySwitch({ fingerprint: 'a'.repeat(40), public_key: 'PK' }), false, 'a 40-hex fingerprint: a network contact, but no switch');
    assert.equal(cardOffersVisibilitySwitch({ fingerprint: 'A'.repeat(64), public_key: 'PK' }), false, 'not the savable form');
    assert.equal(cardOffersVisibilitySwitch({ fingerprint: 'a'.repeat(64), public_key: '' }), false, 'keyless: not a network contact');
  });

  it('the card and this predicate read ONE pattern (SOURCE PIN: ContactVisibilityControl keeps no regex of its own)', () => {
    const control = readFileSync(new URL('../../components/contacts/ContactVisibilityControl.tsx', import.meta.url), 'utf8');
    assert.match(control, /import \{[^}]*\bSAVABLE_CONTACT_ID\b[^}]*\} from '@\/lib\/contacts\/is-svrn-contact';/);
    assert.match(control, /SAVABLE_CONTACT_ID\.test\(props\.contactFp\)/);
    assert.doesNotMatch(control, /\/\^\[0-9a-f\]\{64\}\$\//, 'no second copy of the pattern');
  });
});
