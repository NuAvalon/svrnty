// Run: npx tsx --test src/components/notes/notes-status.test.ts
//
// Honesty-guard enforcement (Flint [[green-only-if-enforced]], delivered-receipt req #3): "Delivered"
// may render ONLY for a VERIFIED delivered status. Every unverified path stays the floor.

import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { outboundStatus, statusLabel, statusIsHonest, statusIsHonestFloor, storedNoteStatus } from './notes-status.js';
import { NOTES_COPY } from './notes-copy.js';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';

test('outboundStatus: delivered ONLY when the verified flag is true; else the floor', () => {
  assert.equal(outboundStatus(true, false), 'sent-unconfirmed');
  assert.equal(outboundStatus(false, false), 'not-sent');
  assert.equal(outboundStatus(true), 'sent-unconfirmed'); // default delivered=false
  assert.equal(outboundStatus(true, true), 'delivered');
  assert.equal(outboundStatus(false, true), 'delivered');
});

test('statusLabel maps delivered → the delivered copy; floor otherwise', () => {
  assert.equal(statusLabel('delivered'), NOTES_COPY.delivered);
  assert.equal(statusLabel('sent-unconfirmed'), NOTES_COPY.sentToRelay);
  assert.equal(statusLabel('not-sent'), NOTES_COPY.notSent);
  assert.equal(statusLabel('waiting'), NOTES_COPY.waiting);
  assert.equal(statusLabel('not-delivered'), NOTES_COPY.notDelivered.replace('{N}', '5'));
  assert.equal(statusLabel('inbound'), '');
});

test('statusIsHonest: "Delivered" is honest ONLY for the verified delivered status (Flint 3-case)', () => {
  // valid receipt → delivered status + delivered copy → honest
  assert.equal(statusIsHonest('delivered', NOTES_COPY.delivered), true);
  // no-receipt → floor status + floor copy → honest
  assert.equal(statusIsHonest('sent-unconfirmed', NOTES_COPY.sentToRelay), true);
  assert.equal(statusIsHonest('not-sent', NOTES_COPY.notSent), true);
  assert.equal(statusIsHonest('not-delivered', NOTES_COPY.notDeliveredSentAgain), true);
  // forged/unverified trying to show Delivered on a NON-delivered status → DISHONEST (rejected → floor)
  assert.equal(statusIsHonest('sent-unconfirmed', 'Delivered'), false);
  assert.equal(statusIsHonest('sent-unconfirmed', NOTES_COPY.delivered), false);
  assert.equal(statusIsHonest('not-sent', NOTES_COPY.delivered), false);
  // delivered status cannot smuggle Read/Expired or any non-delivered text
  assert.equal(statusIsHonest('delivered', 'Read'), false);
  assert.equal(statusIsHonest('delivered', 'Expired'), false);
  assert.equal(statusIsHonest('delivered', 'Delivered · Read'), false);
});

test('storedNoteStatus: from the row alone; without a mark it claims neither a send nor a refusal', () => {
  const out = (o: Record<string, unknown> = {}) => storedNoteStatus({ direction: 'outbound', ...o });
  assert.equal(out({ relay: 'taken' }), 'sent-unconfirmed');
  assert.equal(out({ relay: 'not-sent' }), 'not-sent');
  assert.equal(out({ relay: 'waiting' }), 'waiting');
  assert.equal(out({ relay: 'not-delivered' }), 'not-delivered');
  assert.equal(out(), 'saved', 'saved before rows carried the mark');
  assert.equal(statusLabel('saved'), 'Saved on this device.');
  for (const relay of [null, true, 1, 'yes', 'TAKEN', {}]) assert.equal(out({ relay }), 'saved', `${JSON.stringify(relay)} is no mark`);
  assert.equal(out({ delivered: true }), 'delivered', 'an old row with a verified receipt');
  assert.equal(out({ relay: 'taken', delivered: true }), 'delivered');
  for (const delivered of [1, 'yes', {}]) assert.equal(out({ delivered }), 'saved', 'strict: only true is delivered');
  assert.equal(storedNoteStatus({ direction: 'inbound', relay: 'taken', delivered: true }), 'inbound');
  assert.equal(statusIsHonest('saved', NOTES_COPY.savedOnly), true);
  assert.equal(statusIsHonest('saved', NOTES_COPY.sentToRelay), false);
  assert.equal(statusIsHonest('saved', NOTES_COPY.notSent), false);
  assert.equal(statusIsHonest('sent-unconfirmed', NOTES_COPY.savedOnly), false);
  assert.equal(statusIsHonestFloor(NOTES_COPY.savedOnly), true);
});

test('no confirmation: only a note the relay took, past the relay\'s hold, unconfirmed, and not to an agent', () => {
  const T0 = Date.parse('2026-11-01T12:00:00.000Z');
  const at = (ms: number, o: Record<string, unknown> = {}, agentContact = false) =>
    storedNoteStatus({ direction: 'outbound', relay: 'taken', sent_at: new Date(T0).toISOString(), ...o }, { nowMs: T0 + ms, agentContact });
  const PAST = RELAY_ENVELOPE_HOLD_MS + 1;
  assert.equal(at(RELAY_ENVELOPE_HOLD_MS), 'sent-unconfirmed', 'the relay may still hold it');
  assert.equal(at(PAST), 'no-confirmation');
  assert.equal(at(-PAST), 'sent-unconfirmed', 'a clock set back says nothing');
  assert.equal(at(PAST, { delivered: true }), 'delivered', 'a late receipt wins');
  assert.equal(at(PAST, {}, true), 'sent-unconfirmed', 'an agent never confirms: its silence means nothing');
  assert.equal(at(PAST, { relay: 'not-sent' }), 'not-sent');
  assert.equal(at(PAST, { relay: undefined }), 'saved', 'a row that cannot say whether the relay took it');
  assert.equal(at(PAST, { direction: 'inbound' }), 'inbound');
  for (const sent_at of [undefined, null, '', 'yesterday', 0, {}]) assert.equal(at(PAST, { sent_at }), 'sent-unconfirmed', `${JSON.stringify(sent_at)} is no date`);
  assert.equal(storedNoteStatus({ direction: 'outbound', relay: 'taken', sent_at: new Date(0).toISOString() }), 'sent-unconfirmed', 'no clock given: the floor');
});


test('R5-3a after a Send again the relay took, the 30-day clock starts at that acceptance, not the first sent_at', () => {
  const T0 = Date.parse('2026-11-01T12:00:00.000Z');
  const PAST = RELAY_ENVELOPE_HOLD_MS + 1;
  const row = {
    direction: 'outbound', relay: 'taken', sent_at: new Date(T0).toISOString(),
    send_again_taken_at: new Date(T0 + PAST - 1000).toISOString(),
  };
  assert.equal(storedNoteStatus(row, { nowMs: T0 + PAST, agentContact: false }), 'sent-unconfirmed', 'the re-send is only one second past the hold here');
  assert.equal(storedNoteStatus({ ...row, send_again_taken_at: new Date(T0).toISOString() }, { nowMs: T0 + PAST, agentContact: false }), 'no-confirmation', 'an old re-send is past the hold');
  assert.equal(storedNoteStatus({ ...row, send_again_taken_at: 'not-a-date' }, { nowMs: T0 + PAST, agentContact: false }), 'sent-unconfirmed', 'an unreadable acceptance date cannot start the clock');
  assert.equal(storedNoteStatus({ ...row, delivered: true }, { nowMs: T0 + PAST, agentContact: false }), 'delivered', 'a verified receipt still wins');
});

test('no confirmation is only drawn: the stored row has no such state, so nothing can start from it', () => {
  const types = readFileSync(new URL('../../lib/messaging/types.ts', import.meta.url), 'utf8');
  const relay = types.match(/relay\?:([^;]+);/)?.[1] ?? '';
  assert.ok(relay.includes("'taken'"), 'the test reads the relay-state union');
  assert.doesNotMatch(relay, /no-confirmation|no_confirmation/);
  assert.doesNotMatch(types, /no-confirmation|no_confirmation/, 'no stored column or payload key carries the view-only state');
  assert.equal('write' in storedNoteStatus || 'save' in storedNoteStatus, false, 'the status reader has no write side');
});

test('no confirmation: its words belong to it alone, claim no failure, and name the relay\'s own number of days', () => {
  assert.equal(statusLabel('no-confirmation'), NOTES_COPY.noConfirmation);
  assert.equal(statusIsHonest('no-confirmation', NOTES_COPY.noConfirmation), true);
  for (const s of ['sent-unconfirmed', 'not-sent', 'saved', 'delivered', 'inbound'] as const) assert.equal(statusIsHonest(s, NOTES_COPY.noConfirmation), false, s);
  for (const t of [NOTES_COPY.sentToRelay, NOTES_COPY.notSent, NOTES_COPY.delivered, '']) assert.equal(statusIsHonest('no-confirmation', t), false, t);
  assert.deepEqual([...NOTES_COPY.noConfirmation.matchAll(/(\d+) days/g)].map((m) => Number(m[1])), [30, 30]);
  assert.equal(RELAY_ENVELOPE_HOLD_MS, 30 * 24 * 60 * 60 * 1000);
  assert.doesNotMatch(NOTES_COPY.noConfirmation, /not delivered|not sent|failed|\b(Delivered|Read|Expired)\b/i);
});

test('statusIsHonestFloor (back-compat): the pure floor still forbids Delivered/Read/Expired', () => {
  assert.equal(statusIsHonestFloor('Delivered'), false);
  assert.equal(statusIsHonestFloor('Read'), false);
  assert.equal(statusIsHonestFloor('Expired'), false);
  assert.equal(statusIsHonestFloor(NOTES_COPY.sentToRelay), true);
  assert.equal(statusIsHonestFloor(NOTES_COPY.notSent), true);
  assert.equal(statusIsHonestFloor(NOTES_COPY.delivered), false); // 'Delivered' rejected by the pure floor
});
