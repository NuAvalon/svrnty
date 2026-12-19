// src/lib/sync/block-person-twin-gates.test.ts
// Block per person, at three more readers: the outbound recipient gate (prefix rows), the receipt gate (person mode), and the peer chords (a twin edge).
// Run: npx tsx --test src/lib/sync/block-person-twin-gates.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { recipientGateFromBook, blockedInBook } from '@/lib/sync/contact-update-gate';
import { receiptAllowedNow } from '@/lib/sync/receipt-allowed';
import { witnessedPeerKnowChords, witnessedPeerTrustChords, trustLineChords } from '@/lib/trust/peer-trust-chords';

const ID = 'ab12'.repeat(16);
const OTHER = 'cd34'.repeat(16);
const colon = (fp: string) => fp.toUpperCase().replace(/(..)/g, '$1:').slice(0, -1);

test('outbound gate: a blocked PREFIX row refuses the full-id recipient (and the reverse); under 16 hex stays exact', () => {
  assert.equal(recipientGateFromBook([{ fingerprint: ID }, { fingerprint: ID.slice(0, 16), blocked: true }])(ID), false, 'the prefix row blocks the person');
  assert.equal(recipientGateFromBook([{ fingerprint: ID.slice(0, 20) }, { fingerprint: ID, blocked: true }])(ID.slice(0, 20)), false, 'and the reverse');
  assert.equal(recipientGateFromBook([{ fingerprint: ID }, { fingerprint: ID.slice(0, 15), blocked: true }])(ID), true, 'a 15-hex row is not a prefix match');
  assert.equal(blockedInBook([{ fingerprint: ID.slice(0, 16), blocked: true }])(ID), true);
  assert.equal(recipientGateFromBook([{ fingerprint: ID }, { fingerprint: OTHER, blocked: true }])(ID), true, 'control');
});

test('receipt gate (person mode): a person blocked on a TWIN row gets no receipt; held-staged gets one; the person\'s Delivery choice is the tightest over their rows', async () => {
  const io = (rows: unknown[]) => ({ getContact: async () => { throw new Error('person mode must not read one row'); }, readGlobal: async () => ({ state: 'ok', rec: { value: 'on' } }) as never, getBook: async () => rows });
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: ID }, { fingerprint: colon(ID), blocked: true }])), false);
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: ID }, { fingerprint: colon(ID), blocked: true }]), { frozenStaged: true }), true, 'parity for a held note');
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: ID }, { fingerprint: colon(ID) }])), true);
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: colon(ID), delivery_receipts: 'on' }, { fingerprint: ID, delivery_receipts: 'off' }])), false, 'any row off = off (tightening)');
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: colon(ID), delivery_receipts: 'on' }, { fingerprint: ID }])), true, 'an on with no off = on');
  assert.equal(await receiptAllowedNow('o', ID, io([{ fingerprint: OTHER }])), false, 'a stranger: no receipt');
});

test('peer chords: a person with a blocked TWIN edge draws no Know or Trust chord through their unflagged edge', () => {
  const edge = (fp: string, extra: Record<string, unknown> = {}) => ({ peer_fingerprint: fp, open_visibility: true, trusted: true, mutual: { reciprocal: true }, they_trust: [ID, OTHER], disclosed_circle: [ID, OTHER], ...extra });
  const open = [edge(ID), edge(OTHER)];
  const twinBlocked = [edge(ID), edge(OTHER), edge(colon(ID).toLowerCase(), { blocked: true })];
  const know = (c: unknown[]) => witnessedPeerKnowChords(c as never).length;
  const trust = (c: unknown[]) => witnessedPeerTrustChords(c as never).length;
  // Only meaningful if the open book draws a chord at all: pin that first, so a zero below is the block, not a fixture that draws nothing.
  const base = know(open) + trust(open);
  assert.ok(base > 0, `fixture draws ${base} chord(s) when nobody is blocked`);
  assert.equal(know(twinBlocked) + trust(twinBlocked), 0, 'the twin block removes every chord through the person');
  assert.equal(trustLineChords([{ a: ID, b: OTHER }] as never, twinBlocked as never).length, 0, 'trust lines too');
});


test('outbound gate: a recipient id UNDER 16 hex is matched exactly, never as a prefix of a longer blocked id', () => {
  // The prefix grouping starts at 16 hex on BOTH sides: a short id that happens to start a blocked person's id is a different contact.
  assert.equal(recipientGateFromBook([{ fingerprint: ID.slice(0, 8) }, { fingerprint: ID, blocked: true }])(ID.slice(0, 8)), true, '8-hex recipient: exact only');
  assert.equal(recipientGateFromBook([{ fingerprint: ID.slice(0, 15) }, { fingerprint: ID, blocked: true }])(ID.slice(0, 15)), true, '15-hex recipient: exact only');
  assert.equal(recipientGateFromBook([{ fingerprint: ID.slice(0, 16) }, { fingerprint: ID, blocked: true }])(ID.slice(0, 16)), false, '16-hex recipient: grouped');
});

// Source pins: these three production defaults read the real (browser) contact book, which no unit test can open. A test injects its own
// reader, so dropping a default would leave every behavioural test green while production skipped the person check. Pin the text.
const REPO = join(__dirname, '..', '..', '..');
const src = (f: string) => readFileSync(join(REPO, f), 'utf8');

test('PIN: the Trust tap reads the whole book by default (the person check runs in production)', () => {
  const s = src('src/lib/trust/apply-trust-transition.ts');
  assert.match(s, /getAllContacts as realGetAllContacts\b[^;]*from '@\/lib\/identity\/client-store'/);
  assert.match(s, /const getBook = deps\.getBook \?\? \(deps\.getContact \? undefined : realGetAllContacts\);/);
});

test('PIN: the receipt gate\'s production reader includes the whole book (person mode in production)', () => {
  const s = src('src/lib/sync/receipt-allowed.ts');
  const body = s.slice(s.indexOf('async function realIo('), s.indexOf('\n}\n', s.indexOf('async function realIo(')));
  assert.match(body, /const \{ getAllContacts \} = await import\('@\/lib\/identity\/client-store'\);/);
  assert.match(body, /getBook: \(o\) => getAllContacts\(o\) as never/);
});

test('PIN: the held section freezes EVERY row of a blocked person (the person index, not the row flag)', () => {
  const s = src('src/components/held/held-port.ts');
  const body = s.slice(s.indexOf('frozen: async () => {'), s.indexOf('return out;', s.indexOf('frozen: async () => {')));
  assert.match(body, /const blockedOf = blockedPersonIndex\(rows\);/);
  assert.match(body, /if \(fp && blockedOf\(c\)\) out\.add\(fp\);/);
});
