// vCard tests — multi-TEL import (number-loss fix) + trust-state export (Queue B 0.11-0.12).
// Covers the two bugs the phones[] PR fixes: fromVCard last-wins number loss, and
// toVCard's stale edge.trust_level (legacy field absent on TrustEdge).
// Run: npx tsx --test  (extensionless — matches repo convention)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toVCard, fromVCard } from './vcard';
import type { TrustEdge } from '../trust/types';

const edge = (over: Partial<TrustEdge> = {}): TrustEdge => ({
  id: 'x', peer_fingerprint: 'FP', peer_name: 'Ada Lovelace', peer_email: 'ada@calc.org',
  peer_public_key: '', contact_info: { phones: ['+14155550001', '+442071838750'], emails: [] },
  trusted: true, trusted_since: '2026-01-02T00:00:00Z', last_interaction: '', decay_days: 730,
  trust_history: [], verification: { method: 'none', verified_at: null },
  mutual: { they_trust_me: null, last_sync: null, reciprocal: false },
  tags: [], notes: '', connection_channels: [], added_at: '', ...over,
});

test('toVCard: one TEL per phone; trust from trusted boolean, no legacy trust_level', () => {
  const vcf = toVCard(edge());
  const tels = vcf.split(/\r\n/).filter((l) => l.startsWith('TEL'));
  assert.equal(tels.length, 2);
  assert.ok(vcf.includes('+14155550001') && vcf.includes('+442071838750'));
  assert.ok(!vcf.includes('trust_level') && !vcf.includes('Lundefined')); // legacy bug gone
  assert.ok(!vcf.includes('Trust: trusted')); // classical re-export is a phone book, not a trust dump
});

test('toVCard: portable phone book — no trust, fingerprint, or owner-local group tags', () => {
  const vcf = toVCard(edge({
    peer_fingerprint: '1aaa4630e04f3b1ccf8ad54e6d42a8942b275e15',
    peer_public_key: '-----BEGIN PGP PUBLIC KEY BLOCK-----\nMIIB\n-----END PGP PUBLIC KEY BLOCK-----',
    trusted: true,
    tags: ['core', 'builders'],
    they_trust: ['someone'],
    open_visibility: true,
    notes: 'met at the dock',
  }));
  assert.ok(vcf.includes('FN:Ada Lovelace'));
  assert.ok(vcf.includes('NOTE:met at the dock'));
  assert.ok(!vcf.includes('CATEGORIES'));
  assert.ok(!vcf.includes('builders'));
  assert.ok(!vcf.includes('X-SVRNTY-FINGERPRINT'));
  assert.ok(!vcf.includes('1aaa4630e04f3b1ccf8ad54e6d42a8942b275e15'));
  assert.ok(!vcf.includes('they_trust'));
  assert.ok(!vcf.includes('open_visibility'));
  assert.ok(!vcf.includes('trust_level'));
});

test('fromVCard: parses ALL TEL lines into phones[] (no last-wins number loss)', () => {
  const vcf = [
    'BEGIN:VCARD', 'VERSION:3.0', 'FN:Grace Hopper',
    'TEL;TYPE=CELL:+13015550100', 'TEL;TYPE=HOME:+13015550200',
    'EMAIL;TYPE=INTERNET:grace@navy.mil', 'END:VCARD',
  ].join('\r\n');
  const [c] = fromVCard(vcf);
  assert.equal(c.peer_name, 'Grace Hopper');
  assert.deepEqual(c.contact_info?.phones, ['+13015550100', '+13015550200']);
  assert.equal(c.peer_email, 'grace@navy.mil');
});

test('fromVCard: real-world Apple/iCloud export — item1.-grouped fields, params, folding, X-AB skipped', () => {
  const vcf = [
    'BEGIN:VCARD',
    'VERSION:3.0',
    'PRODID:-//Apple Inc.//macOS 14.5//EN',
    'FN;CHARSET=UTF-8:Grace Hopper',
    'N:Hopper;Grace;;;',
    'item1.TEL;type=CELL;type=VOICE;type=pref:+1 (301) 555-01', // folded across two lines ↓
    ' 00',                                                       // continuation → +1 (301) 555-0100
    'item1.X-ABLabel:_$!<Mobile>!$_',                            // Apple internal label — must be skipped
    'item2.EMAIL;type=INTERNET;type=HOME:grace@navy.mil',
    'item2.X-ABLabel:_$!<Home>!$_',
    'item3.URL;type=pref:https://example.mil/grace',
    'X-SIGNAL:+13015550100',
    'END:VCARD',
  ].join('\r\n');
  const [c] = fromVCard(vcf);
  assert.equal(c.peer_name, 'Grace Hopper');                        // FN with CHARSET param
  assert.deepEqual(c.contact_info?.phones, ['+1 (301) 555-0100']);  // grouped item1.TEL + line-UNFOLDED
  assert.equal(c.peer_email, 'grace@navy.mil');                     // grouped item2.EMAIL
  assert.deepEqual(c.contact_info?.urls, ['https://example.mil/grace']); // grouped item3.URL (value keeps its ':')
  assert.equal(c.contact_info?.handles?.signal, '+13015550100');    // X-SIGNAL handle
  assert.ok(!('ablabel' in (c.contact_info?.handles ?? {})));       // Apple X-AB* is NOT a reachable channel
});

test('round-trip: org/title/address/custom extras survive toVCard -> fromVCard', () => {
  const vcf = toVCard(edge({
    notes: 'met at the dock',
    contact_info: {
      phones: ['+1'],
      emails: [],
      org: 'Analytical Engine Co',
      title: 'Poet',
      nickname: 'Ada',
      bday: '1815-12-10',
      adr: 'London',
      extras: [{ label: 'pronouns', value: 'she' }],
    },
  }));
  const [back] = fromVCard(vcf);
  assert.equal(back.contact_info?.org, 'Analytical Engine Co');
  assert.equal(back.contact_info?.title, 'Poet');
  assert.equal(back.contact_info?.nickname, 'Ada');
  assert.equal(back.contact_info?.bday, '1815-12-10');
  assert.ok(back.contact_info?.adr?.includes('London'));
  assert.equal(back.notes, 'met at the dock');
  assert.ok(back.contact_info?.extras?.some((x) => x.label === 'pronouns' && x.value === 'she'));
});

// Line breaks in any value must never start a new vCard line. Every field below can come from another
// person's card, so one contact must always export as exactly one card with only the lines we wrote.
const BREAKS = ['\r\n', '\n', '\r', '\u2028', '\u2029', '\u0085'];
const INJECT = (br: string) => `x${br}END:VCARD${br}BEGIN:VCARD${br}VERSION:3.0${br}FN:Mom${br}TEL;TYPE=CELL:+15550100`;
const cardCount = (vcf: string) => (vcf.match(/^BEGIN:VCARD$/gm) || []).length;

for (const br of BREAKS) {
  const label = JSON.stringify(br);
  test(`escape: a line break ${label} in any value stays inside its own line`, () => {
    const fields: Array<[string, Partial<TrustEdge>]> = [
      ['peer_name', { peer_name: INJECT(br) }],
      ['peer_email', { peer_email: INJECT(br) }],
      ['notes', { notes: INJECT(br) }],
      ['emails', { contact_info: { phones: [], emails: [INJECT(br)] } }],
      ['phones', { contact_info: { phones: [INJECT(br)], emails: [] } }],
      ['urls', { contact_info: { phones: [], emails: [], urls: [INJECT(br)] } }],
      ['org', { contact_info: { phones: [], emails: [], org: INJECT(br) } }],
      ['extras value', { contact_info: { phones: [], emails: [], extras: [{ label: 'a', value: INJECT(br) }] } }],
      ['extras label', { contact_info: { phones: [], emails: [], extras: [{ label: INJECT(br), value: 'v' }] } }],
      ['handle value', { contact_info: { phones: [], emails: [], handles: { signal: INJECT(br) } } }],
      ['handle key', { contact_info: { phones: [], emails: [], handles: { [INJECT(br)]: 'v' } } }],
    ];
    for (const [name, over] of fields) {
      const vcf = toVCard(edge(over));
      assert.equal(cardCount(vcf), 1, `${name}: one contact must export as one card`);
      assert.ok(!/[\n\r\u2028\u2029\u0085]/.test(vcf.split('\r\n').join('')), `${name}: no stray break inside a line`);
      assert.equal(fromVCard(vcf).length, 1, `${name}: a phone imports one card`);
      assert.ok(!fromVCard(vcf).some((c) => c.peer_name === 'Mom'), `${name}: no forged card`);
    }
  });
}

test('escape: two contacts, one hostile name, export as two cards and import as two', () => {
  const vcf = [edge({ peer_name: 'Mom', contact_info: { phones: ['+15550123'], emails: [] } }), edge({ peer_name: INJECT('\r\n') })]
    .map(toVCard).join('\r\n');
  assert.equal(cardCount(vcf), 2);
  const back = fromVCard(vcf);
  assert.equal(back.length, 2);
  assert.deepEqual(back.filter((c) => c.peer_name === 'Mom').map((c) => c.contact_info?.phones), [['+15550123']]);
});

test('escape: control and direction characters are dropped from every value', () => {
  const vcf = toVCard(edge({ peer_name: 'A\u0000d\u001ba\u007f\u009b\u202e\u2066x', peer_email: 'a\u0007@b.c', notes: '\u200fn' }));
  assert.ok(!/[\u0000-\u0009\u000b\u000c\u000e-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069\u061c]/.test(vcf));
  assert.equal(fromVCard(vcf)[0].peer_name, 'Adax');
});

test('round-trip: multi-line note, backslashes, commas and semicolons come back exactly', () => {
  const note = 'line one\nline two, with; marks\\n and a real backslash\\';
  const name = 'Ada, Countess; of \\ Lovelace';
  const [back] = fromVCard(toVCard(edge({ peer_name: name, notes: note })));
  assert.equal(back.notes, note);
  assert.equal(back.peer_name, name);
});

test('escape: a handle whose name has no letters or digits is left out, never written as a bare "X-:" line', () => {
  const vcf = toVCard(edge({ contact_info: { phones: [], emails: [], handles: { ':;': 'v', signal: '' } } }));
  assert.ok(!vcf.split('\r\n').some((l) => l.startsWith('X-:') || l === 'X-SIGNAL:'));
});

// Import side: a card boundary is a whole line, never words inside a value.
test('import: "END:VCARD" / "BEGIN:VCARD" inside a one-line value adds no card; name and phone stay together', () => {
  const vcf = toVCard(edge({ peer_name: 'Eve END:VCARDBEGIN:VCARDFN:Mom', contact_info: { phones: ['+15550100'], emails: [] } }));
  const back = fromVCard(vcf);
  assert.equal(back.length, 1);
  assert.equal(back[0].peer_name, 'Eve END:VCARDBEGIN:VCARDFN:Mom');
  assert.deepEqual(back[0].contact_info?.phones, ['+15550100']);
});

test('import: a hand-made file with the markers mid-line yields only the real cards', () => {
  const vcf = ['BEGIN:VCARD', 'VERSION:3.0', 'FN:Eve BEGIN:VCARD FN:Mom END:VCARD', 'TEL:+15550100', 'END:VCARD',
    'NOTE:stray line outside any card', 'begin:vcard', 'FN:Bo', 'end:vcard'].join('\r\n');
  assert.deepEqual(fromVCard(vcf).map((c) => c.peer_name), ['Eve BEGIN:VCARD FN:Mom END:VCARD', 'Bo']);
});

test('import: an escaped line break is a real one only in NOTE; in a name it becomes a space', () => {
  const vcf = ['BEGIN:VCARD', 'FN:Mom\\nBank', 'ORG:A\\nB', 'NOTE:one\\ntwo', 'END:VCARD'].join('\r\n');
  const [c] = fromVCard(vcf);
  assert.equal(c.peer_name, 'Mom Bank');
  assert.equal(c.contact_info?.org, 'A B');
  assert.equal(c.notes, 'one\ntwo');
});
